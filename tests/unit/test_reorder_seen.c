/*
 * A path that reorders past three packets. libutp resends a packet once three
 * sent after it are acked (BEP 29). When the original of such a resend arrives,
 * the path reorders, and from then on time alone decides (RFC 8985): a packet
 * is lost when one sent a reorder window after it is acked.
 */
#include "utp_test.h"

// The MTU floor of IPv4: every packet is full-size, and none is an MTU probe.
enum { UDP_MTU = 576, PAYLOAD = UDP_MTU - TEST_HEADER };

// DATA packets with `seq` among those sent from number `from` on.
static int sends_of(size_t from, uint16_t seq)
{
	int n = 0;
	for (size_t i = from; i < test_sent_count; i++) {
		const uint8_t *head = test_sent_nth(i)->head;
		n += test_type_of(head) == TEST_ST_DATA && test_seq_of(head) == seq;
	}
	return n;
}

// The peer takes the three packets after `lost` one by one, an ACK for each.
static void three_past(struct test_conn *c, uint16_t lost)
{
	uint16_t const before = (uint16_t)(lost - 1);
	uint32_t sack = 0;
	for (int i = 1; i <= 3; i++) {
		sack |= test_sack_bit(before, (uint16_t)(lost + i));
		test_conn_sack(c, before, sack);
	}
}

// The peer takes every packet from the one after `hole` to `last`, with one ACK. That makes room for
// a write: the cut for a resend before can leave more in flight than the window. Returns the bits.
static uint32_t all_past(struct test_conn *c, uint16_t hole, uint16_t last)
{
	uint16_t const before = (uint16_t)(hole - 1);
	uint32_t sack = 0;
	for (uint16_t seq = last; seq != hole; seq--) sack |= test_sack_bit(before, seq);
	test_conn_sack(c, before, sack);
	return sack;
}

// The ACK of `ack_nr`, with the selective ACK bits `sack`, that echoes a packet sent at `sent_us`.
// Without this the test peer's ACKs echo the latest send.
static void sack_echoing_us(struct test_conn *c, uint16_t ack_nr, uint32_t sack, uint64_t sent_us)
{
	c->peer_ack = ack_nr;
	struct test_pkt p = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	p.tv_usec = (uint32_t)sent_us + p.reply_micro;
	p.sack = sack;
	p.sack_len = sack ? 4 : 0;
	test_receive_pkt(c->ctx, c->peer, &p);
}

static void sack_echoing(struct test_conn *c, uint16_t ack_nr, uint32_t sack, uint64_t sent_ms)
{
	sack_echoing_us(c, ack_nr, sack, sent_ms * 1000);
}

static void ack_echoing(struct test_conn *c, uint16_t ack_nr, uint64_t sent_ms)
{
	sack_echoing_us(c, ack_nr, 0, sent_ms * 1000);
}

// A connection with a full flight out, sent at `sent_ms`, the first packet of it `first`; 10 ms
// later the peer's first ACK of it is due. Returns the packets in the flight.
static size_t send_flight(const struct test_peer *peer, struct test_conn *c, uint64_t *sent_ms,
	uint16_t *first)
{
	*c = test_connected(peer, UDP_MTU, 10, 1000);
	test_conn_grow(c, 2);
	*sent_ms = test_now_ms;
	size_t const flight = test_conn_fill(c, first);
	test_now_ms += 10;
	return flight;
}

// `original`: the first hole fills from the copy sent before its resend. Else the echo is of a
// packet sent 1 ms before the resend, as of one reordered behind it: no proof of the original.
static void check_resend(const struct test_peer *peer, int original)
{
	struct test_conn c;
	uint64_t sent_ms;
	uint16_t first;
	size_t const flight = send_flight(peer, &c, &sent_ms, &first);
	test_expect(flight >= 12 && flight <= 28, "%s: a flight of 12 to 28 packets, got %zu",
		peer->name, flight);

	size_t from = test_sent_count;
	three_past(&c, first);
	test_expect(sends_of(from, first) == 1, "%s: 3 past it resends the first (BEP 29), got %d",
		peer->name, sends_of(from, first));

	ack_echoing(&c, (uint16_t)(first + 3), original ? sent_ms : test_now_ms - 1);

	uint16_t const held = (uint16_t)(first + 4);
	from = test_sent_count;
	three_past(&c, held);
	if (!original) {
		// The resend was what arrived: the loss was real, and the rule stays.
		test_expect(sends_of(from, held) == 1,
			"%s: after a repaired loss, 3 past it resends, got %d",
			peer->name, sends_of(from, held));
		utp_destroy(c.ctx);
		return;
	}
	test_expect(sends_of(from, held) == 0,
		"%s: the path reorders: 3 past it resends nothing, got %d",
		peer->name, sends_of(from, held));

	// DATA that newer ACKs overtook: its ack_nr is not counted, and it brings no selective ACK
	from = test_sent_count;
	c.peer_ack = (uint16_t)(held - 5);
	test_send_str(&c, TEST_ST_DATA, c.peer_seq++, "x");
	test_expect(sends_of(from, held) == 0,
		"%s: an overtaken DATA packet does not resend on those SACKs, got %d",
		peer->name, sends_of(from, held));

	// A real loss: a packet sent past the reorder window is acked, `held` is not.
	size_t const sent = test_sent_count;
	uint32_t sack = all_past(&c, held, (uint16_t)(first + flight - 1));
	test_now_ms += 10;
	test_expect(utp_write(c.s, test_data, PAYLOAD) == PAYLOAD, "%s: write past the reorder window",
		peer->name);
	uint16_t const before = (uint16_t)(held - 1);
	sack |= test_sack_bit(before, test_seq_of(test_sent));
	test_now_ms += 10;
	test_conn_sack(&c, before, sack);
	test_expect(sends_of(sent, held) == 1, "%s: a lost packet is still resent once, got %d",
		peer->name, sends_of(sent, held));
	utp_destroy(c.ctx);
}

// The ACK that proves reordering can put three packets past a higher hole too: the rule is off
// before that hole goes out.
static void check_same_ack(const struct test_peer *peer)
{
	struct test_conn c;
	uint64_t sent_ms;
	uint16_t first;
	(void)send_flight(peer, &c, &sent_ms, &first);

	// the first two are late
	uint16_t const before = (uint16_t)(first - 1);
	uint16_t const second = (uint16_t)(first + 1);
	uint32_t sack = 0;
	for (int i = 2; i <= 4; i++) sack |= test_sack_bit(before, (uint16_t)(first + i));
	size_t from = test_sent_count;
	test_conn_sack(&c, before, sack);
	test_expect(sends_of(from, second) == 1, "%s: 3 past the second resends it, got %d",
		peer->name, sends_of(from, second));

	// the original of the second arrives, and three packets past a higher hole
	uint16_t const held = (uint16_t)(first + 5);
	sack |= test_sack_bit(before, second);
	for (int i = 1; i <= 3; i++) sack |= test_sack_bit(before, (uint16_t)(held + i));
	from = test_sent_count;
	sack_echoing(&c, before, sack, sent_ms);
	test_expect(sends_of(from, held) == 0,
		"%s: the same ACK proves reordering: the higher hole stays, got %d",
		peer->name, sends_of(from, held));
	utp_destroy(c.ctx);
}

// A peer without selective ACK keeps the duplicate-ACK rule: nothing else
// would resend before the timeout.
static void check_no_sack(const struct test_peer *peer)
{
	struct test_conn c;
	uint64_t sent_ms;
	uint16_t first;
	(void)send_flight(peer, &c, &sent_ms, &first);

	size_t from = test_sent_count;
	for (int i = 0; i < 3; i++) test_conn_ack(&c, (uint16_t)(first - 1));
	test_expect(sends_of(from, first) == 1, "%s: 3 duplicate ACKs resend the first, got %d",
		peer->name, sends_of(from, first));
	ack_echoing(&c, (uint16_t)(first + 3), sent_ms);

	uint16_t const held = (uint16_t)(first + 4);
	from = test_sent_count;
	for (int i = 0; i < 3; i++) test_conn_ack(&c, (uint16_t)(held - 1));
	test_expect(sends_of(from, held) == 1, "%s: without selective ACK the rule stays, got %d",
		peer->name, sends_of(from, held));
	utp_destroy(c.ctx);
}

// After the peer's FIN, an older libutp sends no selective ACK (`sack == 0`), and close wait
// (`CS_GOT_FIN`, or `CS_DESTROY_DELAY` when `closed`) runs no new writes, TLP, or RTO: both
// plain duplicate ACKs and selective ACKs keep the count rule.
static void check_after_fin(const struct test_peer *peer, int sack, int closed)
{
	struct test_conn c;
	uint64_t sent_ms;
	uint16_t first;
	(void)send_flight(peer, &c, &sent_ms, &first);

	three_past(&c, first);
	ack_echoing(&c, (uint16_t)(first + 3), sent_ms);

	uint16_t const held = (uint16_t)(first + 4);
	test_send_str(&c, TEST_ST_FIN, c.peer_seq++, NULL);
	if (closed) utp_close(c.s);
	size_t const from = test_sent_count;
	if (sack)
		three_past(&c, held);
	else
		for (int i = 0; i < 3; i++) test_conn_ack(&c, (uint16_t)(held - 1));
	test_expect(sends_of(from, held) == 1,
		"%s: after FIN (sack=%d closed=%d) the count rule stays, got %d",
		peer->name, sack, closed, sends_of(from, held));
	utp_destroy(c.ctx);
}

// Reordering deferred a 3-SACKed hole while still connected, and then the peer's in-order FIN
// arrives (either plain, or carrying the 3rd SACK itself): entering close wait resends the
// deferred hole right away instead of stalling to UTP_ECONNRESET.
static void check_deferred_then_fin(const struct test_peer *peer, int fin_carries_sack)
{
	struct test_conn c;
	uint64_t sent_ms;
	uint16_t first;
	(void)send_flight(peer, &c, &sent_ms, &first);

	three_past(&c, first);
	ack_echoing(&c, (uint16_t)(first + 3), sent_ms);

	uint16_t const held = (uint16_t)(first + 4);
	uint16_t const before = (uint16_t)(held - 1);
	size_t from = test_sent_count;
	if (!fin_carries_sack) {
		three_past(&c, held);
		test_expect(sends_of(from, held) == 0,
			"%s: deferred then FIN: 3 SACKs defer held while connected, got %d",
			peer->name, sends_of(from, held));
		from = test_sent_count;
		test_send_str(&c, TEST_ST_FIN, c.peer_seq++, NULL);
	} else {
		uint32_t sack = 0;
		for (int i = 1; i <= 3; i++) sack |= test_sack_bit(before, (uint16_t)(held + i));
		c.peer_ack = before;
		struct test_pkt p = test_conn_pkt(&c, TEST_ST_FIN, c.peer_seq++);
		p.sack = sack;
		p.sack_len = 4;
		test_receive_pkt(c.ctx, c.peer, &p);
	}
	test_expect(sends_of(from, held) == 1,
		"%s: entering close wait (fin_sack=%d) resends deferred hole, got %d",
		peer->name, fin_carries_sack, sends_of(from, held));
	// That resend advances fast_resend_seq_nr, so 3 post-FIN plain dupacks do not resend it again.
	from = test_sent_count;
	for (int i = 0; i < 3; i++) test_conn_ack(&c, before);
	test_expect(sends_of(from, held) == 0,
		"%s: post-FIN plain dupacks do not double-resend deferred hole (fin_sack=%d), got %d",
		peer->name, fin_carries_sack, sends_of(from, held));
	utp_destroy(c.ctx);
}

// After an RTO resends a 4-packet tail (`last_send_reported_missing == false`), 3 separate SACKs
// echoing the burst reach sacked_after == 3 while deferred by reordering_seen, so entering close
// wait resends `lost`; a single SACK covering all 3 proves only 1 post-burst arrival and does not.
static void check_deferred_post_rto_fin(const struct test_peer *peer, int single_sack)
{
	struct test_conn c;
	uint64_t sent_ms;
	uint16_t first;
	size_t const flight = send_flight(peer, &c, &sent_ms, &first);

	// Prove reordering and clear the flight before filling a fresh one for RTO recovery.
	three_past(&c, first);
	ack_echoing(&c, (uint16_t)(first + flight - 1), sent_ms);

	uint16_t base;
	size_t const n = test_conn_fill(&c, &base);
	test_expect(n >= 11, "%s: post-RTO FIN: flight >= 11, got %zu", peer->name, n);
	// First check sends the tail loss probe; the second triggers RTO, marking the flight lost
	// with `last_send_reported_missing = false`.
	test_now_ms += 1000;
	utp_check_timeouts(c.ctx);
	test_now_ms += 1000;
	utp_check_timeouts(c.ctx);
	// Acking on ST_DATA reports on no packet past ack_nr + 1, so the flushed burst keeps
	// `last_send_reported_missing = false` on lost+1..lost+3.
	test_now_ms += 10;
	size_t const burst_from = test_sent_count;
	c.peer_ack = base;
	test_send_str(&c, TEST_ST_DATA, c.peer_seq++, "x");
	uint16_t const lost = (uint16_t)(base + 1);
	test_expect(sends_of(burst_from, lost) == 1 && sends_of(burst_from, (uint16_t)(lost + 3)) == 1,
		"%s: post-RTO recovery flushed 4-packet burst from %u (got %d and %d)",
		peer->name, lost, sends_of(burst_from, lost), sends_of(burst_from, (uint16_t)(lost + 3)));

	// SACK lost+1..lost+3 at the same timestamp: deferred while connected, and RACK sees identical
	// send times. With `single_sack`, one SACK covers all 3 and proves only 1 post-burst arrival.
	size_t from = test_sent_count;
	if (single_sack)
		test_conn_sack_lost(&c, lost);
	else
		three_past(&c, lost);
	test_expect(sends_of(from, lost) == 0,
		"%s: post-RTO burst hole deferred while connected (single=%d), got %d",
		peer->name, single_sack, sends_of(from, lost));

	// Plain in-order FIN enters close wait: resend only when 3 separate SACKs proved the loss.
	from = test_sent_count;
	test_send_str(&c, TEST_ST_FIN, c.peer_seq++, NULL);
	int const want = single_sack ? 0 : 1;
	test_expect(sends_of(from, lost) == want,
		"%s: post-RTO FIN (single=%d) resent %d times (want %d)",
		peer->name, single_sack, sends_of(from, lost), want);
	utp_destroy(c.ctx);
}

// An echoed unreported post-RTO resend (`last_send_reported_missing == false`) may only credit
// `oldest` on a duplicate SACK (`dup_ack && v == oldest`), never via a cumulative ACK (`cum_ack`)
// or for a later non-oldest hole (`!cum_ack`), where packets sent before the hole can set the echo.
static void check_unreported_sack_scope(const struct test_peer *peer, int cum_ack)
{
	struct test_conn c = test_connected(peer, UDP_MTU, 10, 1000);
	test_conn_grow(&c, 4);
	uint16_t base;
	size_t const n = test_conn_fill(&c, &base);
	test_expect(n >= 16, "%s: unreported sack scope: flight >= 16, got %zu", peer->name, n);
	test_now_ms += 1000;
	utp_check_timeouts(c.ctx);
	test_now_ms += 1000;
	utp_check_timeouts(c.ctx);

	// Step slow start on ST_DATA until one ACK flushes a burst of >= 8 unreported resends.
	size_t burst_from = 0;
	uint16_t b0 = 0;
	for (int step = 0; step < 3; step++) {
		test_now_ms += 10;
		c.peer_ack = test_seq_of(test_sent);
		burst_from = test_sent_count;
		test_send_str(&c, TEST_ST_DATA, c.peer_seq++, "x");
		b0 = (uint16_t)(c.peer_ack + 1);
	}
	uint16_t const hole = (uint16_t)(b0 + (cum_ack ? 3 : 4));
	test_expect(sends_of(burst_from, b0) == 1 && sends_of(burst_from, (uint16_t)(hole + 3)) == 1,
		"%s: unreported sack scope (cum=%d): flushed burst from %u (got %d and %d)",
		peer->name, cum_ack, b0, sends_of(burst_from, b0),
		sends_of(burst_from, (uint16_t)(hole + 3)));

	uint64_t const burst_ms = test_now_ms;
	test_now_ms += 10;
	size_t const from = test_sent_count;
	if (cum_ack) {
		// Cumulative ACK advances oldest to `hole` while SACKing `hole+1`, followed by only 2
		// duplicate SACKs: `hole` must not reach 3 without `dup_ack` being ignored.
		uint16_t const before = (uint16_t)(hole - 1);
		uint32_t sack = 0;
		for (int j = 1; j <= 3; j++) {
			sack |= test_sack_bit(before, (uint16_t)(hole + j));
			sack_echoing(&c, before, sack, burst_ms);
		}
	} else {
		// Three duplicate SACKs at `b0 - 1` echo `burst_ms`: `b0` (oldest) resends, while the
		// later non-oldest `hole` must not be credited via `b0+1..b0+3`'s echoes.
		uint16_t const before = (uint16_t)(b0 - 1);
		uint32_t sack = 0;
		for (int j = 1; j <= 3; j++) {
			sack |= test_sack_bit(before, (uint16_t)(b0 + j));
			sack |= test_sack_bit(before, (uint16_t)(hole + j));
			sack_echoing(&c, before, sack, burst_ms);
		}
		test_expect(sends_of(from, b0) == 1,
			"%s: unreported dupack SACK still resends oldest, got %d",
			peer->name, sends_of(from, b0));
	}
	test_expect(sends_of(from, hole) == 0,
		"%s: unreported sack scope (cum=%d) does not resend hole, got %d",
		peer->name, cum_ack, sends_of(from, hole));
	utp_destroy(c.ctx);
}

// A packet freshly resent by RACK after 3 earlier packets were already SACKed, followed by 1 new
// SACK and an in-order FIN, has sacked_after == 1 and must not be resent again on entering close
// wait.
static void check_fresh_resend_then_fin(const struct test_peer *peer)
{
	struct test_conn c;
	uint64_t sent_ms;
	uint16_t first;
	size_t const flight = send_flight(peer, &c, &sent_ms, &first);

	three_past(&c, first);
	ack_echoing(&c, (uint16_t)(first + 3), sent_ms);

	uint16_t const hole = (uint16_t)(first + 4);
	uint16_t const before = (uint16_t)(hole - 1);
	three_past(&c, hole);
	uint32_t sack = all_past(&c, hole, (uint16_t)(first + flight - 1));
	// Send a packet past the reorder window so RACK resends `hole` (resetting sacked_after to 0).
	test_now_ms += 10;
	test_expect(utp_write(c.s, test_data, PAYLOAD) == PAYLOAD, "%s: fresh resend write 1",
		peer->name);
	sack |= test_sack_bit(before, test_seq_of(test_sent));
	test_now_ms += 10;
	size_t from = test_sent_count;
	test_conn_sack(&c, before, sack);
	test_expect(sends_of(from, hole) == 1, "%s: RACK resends hole once, got %d",
		peer->name, sends_of(from, hole));

	// One new packet sent after the resend arrives ahead of it, followed by an in-order FIN.
	test_now_ms += 1;
	from = test_sent_count;
	test_expect(utp_write(c.s, test_data, PAYLOAD) == PAYLOAD, "%s: fresh resend write 2",
		peer->name);
	uint16_t const after = test_seq_of(test_sent_nth(from)->head);
	test_conn_sack(&c, before, sack | test_sack_bit(before, after));
	from = test_sent_count;
	test_send_str(&c, TEST_ST_FIN, c.peer_seq++, NULL);
	test_expect(sends_of(from, hole) == 0,
		"%s: freshly resent hole with 1 post-resend SACK not resent on FIN, got %d",
		peer->name, sends_of(from, hole));
	utp_destroy(c.ctx);
}

// A deferred hole that entering close wait resends cuts the window, as any loss does. Not if the lost
// copy was itself resent when the window was last halved (`resent`): that is still one overload.
static void check_deferred_cut(const struct test_peer *peer, int resent)
{
	struct test_conn c;
	uint64_t sent_ms;
	uint16_t first, hole;
	size_t flight = send_flight(peer, &c, &sent_ms, &first);
	three_past(&c, first);
	ack_echoing(&c, (uint16_t)(first + flight - 1), sent_ms);

	// Past the time in which losses share the halving for `first`
	test_now_ms += 200;
	flight = test_conn_fill(&c, &hole);
	uint16_t const before = (uint16_t)(hole - 1);
	uint16_t after = (uint16_t)(hole + 1);
	uint32_t sack = 0;
	if (resent) {
		// A packet sent past the reorder window arrives: RACK halves the window and resends `hole`.
		sack = all_past(&c, hole, (uint16_t)(hole + flight - 1));
		test_now_ms += 10;
		test_expect(utp_write(c.s, test_data, PAYLOAD) == PAYLOAD, "%s: deferred cut: write",
			peer->name);
		sack |= test_sack_bit(before, test_seq_of(test_sent));
		after = (uint16_t)(test_seq_of(test_sent) + 1);
		test_now_ms += 10;
		size_t const from = test_sent_count;
		test_conn_sack(&c, before, sack);
		test_expect(sends_of(from, hole) == 1, "%s: deferred cut: RACK resends the hole, got %d",
			peer->name, sends_of(from, hole));
		for (int i = 0; i < 3; i++)
			test_expect(utp_write(c.s, test_data, PAYLOAD) == PAYLOAD,
				"%s: deferred cut: write %d after the resend", peer->name, i);
		test_now_ms += 200;
	}
	unsigned const cuts = utp_get_stats(c.s)->loss_cuts;
	size_t const from = test_sent_count;
	for (int i = 0; i < 3; i++) {
		sack |= test_sack_bit(before, (uint16_t)(after + i));
		test_conn_sack(&c, before, sack);
	}
	test_expect(sends_of(from, hole) == 0, "%s: deferred cut: held while connected, got %d",
		peer->name, sends_of(from, hole));
	test_send_str(&c, TEST_ST_FIN, c.peer_seq++, NULL);
	test_expect(sends_of(from, hole) == 1, "%s: deferred cut: FIN resends the hole, got %d",
		peer->name, sends_of(from, hole));
	unsigned const got = utp_get_stats(c.s)->loss_cuts - cuts, want = resent ? 0 : 1;
	test_expect(got == want, "%s: that loss (resent=%d) cuts the window %u times, got %u",
		peer->name, resent, want, got);
	utp_destroy(c.ctx);
}

// Fast-resends `first`, echoes `echo_us` on its cumulative ACK, then checks whether 3 SACKs past
// `first + 4` still resend (`want_resend`).
static void expect_after_echo(struct test_conn *c, uint16_t first, uint64_t echo_us, int want_resend,
	const char *what)
{
	size_t from = test_sent_count;
	three_past(c, first);
	test_expect(sends_of(from, first) == 1, "%s: %s: 3 past it resends, got %d",
		c->peer->name, what, sends_of(from, first));
	sack_echoing_us(c, (uint16_t)(first + 3), 0, echo_us);

	uint16_t const held = (uint16_t)(first + 4);
	from = test_sent_count;
	three_past(c, held);
	test_expect(sends_of(from, held) == want_resend, "%s: %s: expected %d resend, got %d",
		c->peer->name, what, want_resend, sends_of(from, held));
}

// After a 0 us handshake (ignored by rtt_hist), two rounds of `rtt_us` set shortest_rtt() to
// `rtt_us` (or 0 when every sample reads 0 us). Checks whether an echo `echo_age_us` older than
// the resend proves reordering (`want_resend == 0`) or keeps the count rule (`want_resend == 1`).
static void check_short_rtt(const struct test_peer *peer, uint64_t rtt_us, uint64_t echo_age_us,
	int want_resend, const char *what)
{
	struct test_conn c = test_connected(peer, UDP_MTU, 0, 1000);
	uint16_t first;
	for (int round = 0; round < 2; round++) {
		(void)test_conn_fill(&c, &first);
		test_now_extra_us += rtt_us;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	(void)test_conn_fill(&c, &first);
	test_now_extra_us += rtt_us;
	uint64_t const resend_us = test_now_ms * 1000 + test_now_extra_us;
	expect_after_echo(&c, first, resend_us - echo_age_us, want_resend, what);
	utp_destroy(c.ctx);
}

// A 0 us handshake must not pin shortest_rtt() at 0 for 13 minutes: after a real 20 ms round trip
// and a queueing spike that inflates the smoothed RTT, a 20 ms-old original proves reordering.
static void check_zero_handshake_queue_spike(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, UDP_MTU, 0, 1000);
	for (int round = 0; round < 2; round++) (void)test_conn_round_trip(&c, 20, 1000);
	// Inflate smoothed RTT well above 2 * 20 ms while true min RTT remains 20 ms.
	for (int round = 0; round < 10; round++) (void)test_conn_round_trip(&c, 120, 1000);
	uint64_t const sent_ms = test_now_ms;
	uint16_t first;
	(void)test_conn_fill(&c, &first);
	test_now_ms += 20;
	expect_after_echo(&c, first, sent_ms * 1000, 0, "0 us handshake + queue spike");
	utp_destroy(c.ctx);
}

// A lone MTU probe that times out after a 0 us handshake (shortest_rtt() == 0) still raises the
// floor and forgives its loss when the original padded probe arrives echoing > rto / 2 earlier.
static void check_lone_probe_zero_rtt(const struct test_peer *peer)
{
	enum { ETH_MTU = 1452 };
	struct test_conn c = test_connected(peer, ETH_MTU, 0, 1000);
	test_expect(utp_setsockopt(c.s, UTP_SNDBUF, ETH_MTU) == 0, "%s: lone probe sndbuf",
		peer->name);
	uint64_t const probe_ms = test_now_ms;
	test_expect(utp_write(c.s, test_data, sizeof test_data) > 0, "%s: lone probe write",
		peer->name);
	test_expect(test_dontfrag_len == ETH_MTU, "%s: lone probe sent at %d, got %zu",
		peer->name, ETH_MTU, test_dontfrag_len);
	uint16_t const probe = test_seq_of(test_dontfrag);
	// Timeout marks the lone probe lost and resends it unpadded at probe_ms + 300 ms.
	test_now_ms += 300;
	utp_check_timeouts(c.ctx);
	test_expect(utp_get_stats(c.s)->mtu_probes_lost == 1,
		"%s: lone probe timed out, lost=%u", peer->name, utp_get_stats(c.s)->mtu_probes_lost);
	// Original padded probe arrives, echoing probe_ms (300 ms > rto / 2 before the resend).
	ack_echoing(&c, probe, probe_ms);
	test_expect(utp_get_stats(c.s)->mtu_guess == ETH_MTU,
		"%s: lone probe after 0 us handshake raises floor to %d, got %u",
		peer->name, ETH_MTU, utp_get_stats(c.s)->mtu_guess);
	utp_destroy(c.ctx);
}

// An MTU probe is a datagram of its own size: a late one does not turn the rule off for data, and
// on a path that reorders data the rule is off for probes too. With `fin`, the peer has sent an
// out-of-order FIN (socket still connected) and two duplicate ACKs without a selective ACK: a
// selective ACK is not the third.
static void check_probes(const struct test_peer *peer, int fin)
{
	enum { ETH_MTU = 1452 };
	// a probe below the ceiling: the search goes on after it
	struct test_conn c = test_probe_out(peer, ETH_MTU, 1000);
	uint64_t const probe_ms = test_now_ms;
	test_now_ms += 50;
	size_t from = test_sent_count;
	uint16_t const probe_flight_end = test_seq_of(test_sent);
	test_conn_sack_lost(&c, c.probe);
	test_expect(sends_of(from, c.probe) == 1, "%s: 3 past a probe resend it, got %d",
		peer->name, sends_of(from, c.probe));
	ack_echoing(&c, probe_flight_end, probe_ms);

	test_conn_grow(&c, 2);
	uint16_t first;
	(void)test_conn_fill(&c, &first);
	uint64_t const flight_ms = test_now_ms;
	test_now_ms += 50;
	// the first of the flight may be the next probe: lose the one after it
	uint16_t const data = (uint16_t)(first + 1);
	from = test_sent_count;
	uint16_t const flight_end = test_seq_of(test_sent);
	test_conn_sack_lost(&c, data);
	test_expect(sends_of(from, data) == 1, "%s: after a late probe, 3 past data resends, got %d",
		peer->name, sends_of(from, data));
	// the original of that data arrives: the path reorders
	ack_echoing(&c, flight_end, flight_ms);
	// the search has ended: a new one starts after 30 minutes, here on a wider path
	test_udp_mtu = 2 * ETH_MTU;
	test_now_ms += 31 * 60 * 1000;

	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_expect(test_dontfrag_len != 0 && (uint16_t)(test_seq_of(test_sent) - c.probe) >= 3,
		"%s: a second probe with 3 packets after it (probe %u, last %u)", peer->name, c.probe,
		test_seq_of(test_sent));
	test_now_ms += 10;
	// the probe is the oldest, so that each SACK after this is a duplicate ACK
	test_conn_ack(&c, (uint16_t)(c.probe - 1));
	if (fin) {
		test_send_str(&c, TEST_ST_FIN, (uint16_t)(c.peer_seq + 1), NULL);
		for (int i = 0; i < 2; i++) test_conn_ack(&c, (uint16_t)(c.probe - 1));
	}
	from = test_sent_count;
	uint32_t const lost = utp_get_stats(c.s)->mtu_probes_lost;
	three_past(&c, c.probe);
	test_expect(sends_of(from, c.probe) == 0,
		"%s: on a reordering path 3 past a probe resend nothing, got %d",
		peer->name, sends_of(from, c.probe));
	test_expect(utp_get_stats(c.s)->mtu_probes_lost == lost,
		"%s: nor count the probe lost, got %u more", peer->name,
		utp_get_stats(c.s)->mtu_probes_lost - lost);
	// the probe was only late: it tried the new ceiling
	test_conn_ack(&c, c.probe);
	test_expect(utp_get_stats(c.s)->mtu_guess == 2 * ETH_MTU,
		"%s: its ACK raises the floor to %d, got %u", peer->name, 2 * ETH_MTU,
		utp_get_stats(c.s)->mtu_guess);
	utp_destroy(c.ctx);
}

// A late MTU probe co-acked in the same cumulative ACK as a genuinely lost, fast-resent data
// packet may have set the ACK's echo timestamp: it must not turn the count rule off for data.
static void check_probe_coacked(const struct test_peer *peer)
{
	enum { ETH_MTU = 1452 };
	struct test_conn c = test_probe_out(peer, ETH_MTU, 1000);
	uint64_t const probe_ms = test_now_ms;
	uint16_t const data = (uint16_t)(c.probe + 1);
	test_expect((uint16_t)(test_seq_of(test_sent) - data) >= 3,
		"%s: probe co-ack: 3 packets after data (probe %u, last %u)", peer->name, c.probe,
		test_seq_of(test_sent));
	uint16_t const probe_flight_end = test_seq_of(test_sent);
	test_now_ms += 50;
	uint16_t const before = (uint16_t)(c.probe - 1);
	uint32_t sack = 0;
	for (int i = 1; i <= 3; i++) sack |= test_sack_bit(before, (uint16_t)(data + i));
	size_t from = test_sent_count;
	test_conn_sack(&c, before, sack);
	test_expect(sends_of(from, c.probe) == 1 && sends_of(from, data) == 1,
		"%s: both probe and data fast-resent, got %d and %d", peer->name,
		sends_of(from, c.probe), sends_of(from, data));
	// One cumulative ACK covers both, echoing the late probe's send time.
	ack_echoing(&c, probe_flight_end, probe_ms);

	test_conn_grow(&c, 2);
	uint16_t first;
	(void)test_conn_fill(&c, &first);
	test_now_ms += 50;
	uint16_t const held = (uint16_t)(first + 1);
	from = test_sent_count;
	test_conn_sack_lost(&c, held);
	test_expect(sends_of(from, held) == 1,
		"%s: co-acked late probe keeps the count rule, got %d", peer->name,
		sends_of(from, held));
	utp_destroy(c.ctx);
}

// A SACK that would bring duplicate_ack to 3 (echoing >= first->time_sent) while simultaneously
// proving reordering on a later fast-resent packet (`second`, resent 10 ms later) sets
// reordering_seen in count_acked() before count_duplicate_ack() runs: neither that ACK nor a
// following overtaken DATA packet resends `first`.
static void check_transition_dupack(const struct test_peer *peer)
{
	struct test_conn c;
	uint64_t sent_ms;
	uint16_t first;
	size_t const flight = send_flight(peer, &c, &sent_ms, &first);

	uint16_t const before = (uint16_t)(first - 1);
	uint16_t const second = (uint16_t)(first + 4);
	// Leave 5 holes (first..first+4) and SACK the rest: selective_ack() caps at 4 resends, so
	// first..first+3 resend at t1 (test_now_ms) while second stays at sacked_after == 3.
	uint64_t const t1_ms = test_now_ms;
	uint32_t sack = 0;
	for (size_t i = 5; i < flight; i++) sack |= test_sack_bit(before, (uint16_t)(first + i));
	size_t from = test_sent_count;
	test_conn_sack(&c, before, sack);
	test_expect(sends_of(from, first) == 1 && sends_of(from, second) == 0,
		"%s: transition dupack: first resent at t1, second deferred, got %d and %d",
		peer->name, sends_of(from, first), sends_of(from, second));

	// Write 3 new packets at t1 (send_nr > first->send_nr, same timestamp as first's resend).
	uint16_t post[3];
	for (int i = 0; i < 3; i++) {
		size_t const idx = test_sent_count;
		test_expect(utp_write(c.s, test_data, PAYLOAD) == PAYLOAD,
			"%s: transition dupack: write %d", peer->name, i);
		post[i] = test_seq_of(test_sent_nth(idx)->head);
	}
	// Advance 10 ms to t2: SACK post[0] brings duplicate_ack to 1 and fast-resends second at t2
	// (second->time_sent == t2, while first->time_sent stays t1). SACK post[1] -> duplicate_ack 2.
	test_now_ms += 10;
	from = test_sent_count;
	sack |= test_sack_bit(before, post[0]);
	test_conn_sack(&c, before, sack);
	test_expect(sends_of(from, second) == 1 && sends_of(from, first) == 0,
		"%s: transition dupack: second resent at t2, first untouched, got %d and %d",
		peer->name, sends_of(from, second), sends_of(from, first));
	sack |= test_sack_bit(before, post[1]);
	test_conn_sack(&c, before, sack);

	// Third SACK acks post[2] and second echoing t1: t1 >= first->time_sent (would raise
	// duplicate_ack to 3) AND t1 < second->time_sent - shortest_rtt()/2 (proves reordering).
	sack |= test_sack_bit(before, post[2]) | test_sack_bit(before, second);
	from = test_sent_count;
	sack_echoing(&c, before, sack, t1_ms);
	test_expect(sends_of(from, first) == 0,
		"%s: transition SACK proves reordering before duplicate_ack reaches 3, got %d",
		peer->name, sends_of(from, first));

	// An overtaken DATA packet must not see a stale duplicate_ack == 3.
	from = test_sent_count;
	c.peer_ack = (uint16_t)(before - 4);
	test_send_str(&c, TEST_ST_DATA, c.peer_seq++, "x");
	test_expect(sends_of(from, first) == 0,
		"%s: overtaken DATA after transition SACK resends nothing, got %d",
		peer->name, sends_of(from, first));
	utp_destroy(c.ctx);
}

static struct test_conn *reentrant_conn;
static uint16_t reentrant_seq;
static uint64_t reentrant_ms;
static int reentrant_sends;
static int reentrant_fin_dupacks;
static int reentrant_fin_in_order;
static int reentrant_send_fin;

// The original of the resend arrives, and its ACK is processed inside the resend's UTP_SENDTO.
static void ack_in_resend(utp_callback_arguments *a)
{
	if (test_data_seq(a) != reentrant_seq)
		return;
	test_sendto_hook = NULL;
	reentrant_sends++;
	ack_echoing(reentrant_conn, (uint16_t)(reentrant_seq + 3), reentrant_ms);
	if (reentrant_send_fin) {
		uint16_t const fin_seq = reentrant_fin_in_order
			? reentrant_conn->peer_seq++
			: (uint16_t)(reentrant_conn->peer_seq + 1);
		test_send_str(reentrant_conn, TEST_ST_FIN, fin_seq, NULL);
		uint16_t const held_before = (uint16_t)(reentrant_seq + 3);
		for (int i = 0; i < reentrant_fin_dupacks; i++)
			test_conn_ack(reentrant_conn, held_before);
	}
}

static void check_reentrant_resend(const struct test_peer *peer, int close_wait_in_hook)
{
	struct test_conn c;
	uint16_t first;
	size_t const flight = send_flight(peer, &c, &reentrant_ms, &first);
	test_expect(flight >= 12, "%s: reentrant resend flight >= 12, got %zu", peer->name, flight);
	reentrant_conn = &c;
	reentrant_seq = first;
	reentrant_sends = 0;
	reentrant_fin_dupacks = 0;
	reentrant_send_fin = close_wait_in_hook;
	reentrant_fin_in_order = close_wait_in_hook;
	test_sendto_hook = ack_in_resend;
	// Queue two holes (first and second): ack_in_resend() proves reordering during first's resend.
	// Without close_wait_in_hook, the drain loop stops without resending second. With
	// close_wait_in_hook, the inner in-order FIN flushes second once and the outer drain loop
	// must not resend it a second time.
	uint16_t const before = (uint16_t)(first - 1);
	uint16_t const second = (uint16_t)(first + 4);
	uint32_t sack = 0;
	for (int i = 1; i <= 3; i++) {
		sack |= test_sack_bit(before, (uint16_t)(first + i));
		sack |= test_sack_bit(before, (uint16_t)(second + i));
	}
	size_t from = test_sent_count;
	test_conn_sack(&c, before, sack);
	test_expect(reentrant_sends == 1, "%s: an ACK inside the resend (cw=%d), got %d",
		peer->name, close_wait_in_hook, reentrant_sends);
	int const want_second = close_wait_in_hook ? 1 : 0;
	test_expect(sends_of(from, second) == want_second,
		"%s: re-entrant drain (cw=%d): second sent %d times (want %d)",
		peer->name, close_wait_in_hook, sends_of(from, second), want_second);
	if (!close_wait_in_hook) {
		uint16_t const held = (uint16_t)(second + 4);
		from = test_sent_count;
		three_past(&c, held);
		test_expect(sends_of(from, held) == 0,
			"%s: that ACK proves reordering: 3 past it resends nothing, got %d",
			peer->name, sends_of(from, held));
	}
	utp_destroy(c.ctx);
}

// Post-FIN non-SACK duplicate ACKs processed inside a re-entrant UTP_SENDTO must neither be wiped
// by the outer SACK nor let the outer SACK bypass fast_resend_seq_nr (whether the FIN is out of
// order or in order into close wait).
static void check_reentrant_fin_dupacks(const struct test_peer *peer, int dupacks, int in_order)
{
	struct test_conn c;
	uint16_t first;
	size_t const flight = send_flight(peer, &c, &reentrant_ms, &first);
	test_expect(flight >= 12, "%s: reentrant resend flight >= 12, got %zu", peer->name, flight);
	reentrant_conn = &c;
	reentrant_seq = first;
	reentrant_sends = 0;
	reentrant_send_fin = 1;
	reentrant_fin_dupacks = dupacks;
	reentrant_fin_in_order = in_order;
	test_sendto_hook = ack_in_resend;
	uint16_t const held = (uint16_t)(first + 4);
	size_t from = test_sent_count;
	three_past(&c, first);
	test_expect(reentrant_sends == 1, "%s: re-entrant fin (%d,%d): ACK inside resend, got %d",
		peer->name, dupacks, in_order, reentrant_sends);
	if (dupacks == 2) {
		test_expect(sends_of(from, held) == 0, "%s: 2 post-FIN dupacks resend nothing, got %d",
			peer->name, sends_of(from, held));
		test_conn_ack(&c, (uint16_t)(held - 1));
		test_expect(sends_of(from, held) == 1,
			"%s: 3rd post-FIN dupack after outer SACK resends held, got %d",
			peer->name, sends_of(from, held));
	} else {
		// 6 non-SACK dupacks resend held once (at #3), then #4..#6 leave duplicate_ack == 3
		// suppressed by fast_resend_seq_nr; outer SACK must not resend held a second time.
		test_expect(sends_of(from, held) == 1,
			"%s: outer SACK (in_order=%d) does not bypass fast_resend_seq_nr, got %d",
			peer->name, in_order, sends_of(from, held));
	}
	utp_destroy(c.ctx);
}

static void check(const struct test_peer *peer)
{
	check_resend(peer, 1);
	check_resend(peer, 0);
	check_short_rtt(peer, 400, 100, 1, "sub-ms 100 us echo");
	check_short_rtt(peer, 0, 1, 1, "0 us RTT 1 us echo");
	check_short_rtt(peer, 1, 1, 1, "1 us RTT 1 us echo");
	check_short_rtt(peer, 1, 2, 0, "1 us RTT 2 us echo");
	check_zero_handshake_queue_spike(peer);
	check_lone_probe_zero_rtt(peer);
	check_same_ack(peer);
	check_no_sack(peer);
	check_after_fin(peer, 0, 0);
	check_after_fin(peer, 1, 0);
	check_after_fin(peer, 1, 1);
	check_deferred_then_fin(peer, 0);
	check_deferred_then_fin(peer, 1);
	check_deferred_post_rto_fin(peer, 0);
	check_deferred_post_rto_fin(peer, 1);
	check_unreported_sack_scope(peer, 1);
	check_unreported_sack_scope(peer, 0);
	check_fresh_resend_then_fin(peer);
	check_deferred_cut(peer, 0);
	check_deferred_cut(peer, 1);
	check_probes(peer, 0);
	check_probes(peer, 1);
	check_probe_coacked(peer);
	check_transition_dupack(peer);
	check_reentrant_resend(peer, 0);
	check_reentrant_resend(peer, 1);
	check_reentrant_fin_dupacks(peer, 2, 0);
	check_reentrant_fin_dupacks(peer, 6, 0);
	check_reentrant_fin_dupacks(peer, 6, 1);
}

int main(void)
{
	return test_each_family(check);
}
