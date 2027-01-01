/*
 * libutp as the sender of BEP 29 DATA: an ack_nr acks every packet up to it;
 * a selective ACK acks packets past it, and three of them past an unacked
 * packet resend it at once, as do three duplicate ACKs; an unacked packet is
 * resent after the timeout, rtt + 4 * rtt_var (at least 250 ms; BEP 29 says
 * 500 ms), which doubles on each resend until a timeout after it reached 16 s
 * fails the connection.
 *
 * A UDP MTU of 576 is also the MTU search's floor: every packet carries 556
 * bytes, and none is an MTU probe.
 */
#include "utp_test.h"

enum { MTU = 576, PAYLOAD = MTU - TEST_HEADER };

// BEP 29 starts seq_nr at 1, but utp_connect() draws it at random. A fixed one
// keeps the test deterministic.
enum { SYN_SEQ = 0x1001 };

// Step the clock in 500 ms ticks of utp_check_timeouts() until a packet is
// sent or `limit_ms` passes; returns the time it was sent, or 0.
static uint64_t next_resend(utp_context *ctx, uint64_t limit_ms)
{
	size_t const before = test_sent_count;
	uint64_t const end = test_now_ms + limit_ms;
	while (test_now_ms < end) {
		test_now_ms += 500;
		utp_check_timeouts(ctx);
		if (test_sent_count != before) return test_now_ms;
	}
	return 0;
}

static void check_cumulative_ack(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	test_conn_grow(&c, 3);
	uint16_t first;
	size_t const n = test_conn_fill(&c, &first);
	test_expect(n >= 6, "cumulative %s: %zu packets in flight", peer->name, n);
	int const writable = test_on_writable;
	test_conn_ack(&c, (uint16_t)(first + 1));
	test_expect(test_on_writable == writable + 1, "cumulative %s: acking two makes room to write", peer->name);
	test_conn_ack(&c, (uint16_t)(first + n - 1));
	test_expect(next_resend(c.ctx, 5000) == 0, "cumulative %s: nothing left to resend", peer->name);
	utp_destroy(c.ctx);
}

// The peer is missing `first`, and has the `sacked` packets after it; the
// oldest it is still missing after `first` is `oldest`.
static void check_sack(const struct test_peer *peer, uint32_t sacked, int resend, int oldest_after)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	test_conn_grow(&c, 3);
	uint16_t first;
	size_t const n = test_conn_fill(&c, &first);
	size_t const before = test_sent_count;
	// bit i is first + 1 + i (ack_nr + 2 + i)
	test_conn_sack(&c, (uint16_t)(first - 1), sacked);
	int const resent = test_sent_count == before + 1 && test_seq_of(test_sent) == first;
	test_expect(resent == resend && test_sent_count == before + (size_t)resend,
		"sack %s: 0x%x after the gap: %s (%zu sent)", peer->name, (unsigned)sacked,
		resend ? "resent at once" : "not resent", test_sent_count - before);
	if (!resend) {
		utp_destroy(c.ctx);
		return;
	}
	// once `first` arrives, the next unacked packet is the oldest; those the
	// selective ACK acked are never resent
	test_now_ms += 10;
	test_conn_ack(&c, first);
	uint16_t const oldest = (uint16_t)(first + oldest_after);
	uint64_t const at = next_resend(c.ctx, 5000);
	test_expect(at != 0 && test_seq_of(test_sent) == oldest,
		"sack %s: 0x%x: the probe resends %u, past the selectively acked (resent %u, %zu in flight)", peer->name,
		(unsigned)sacked, oldest, test_seq_of(test_sent), n);
	utp_destroy(c.ctx);
}

// A connection with a grown window, filled: `first` is the oldest packet in
// flight, and `n` packets are. 10 ms pass, so the peer's ACKs echo the
// timestamps of packets sent then.
static struct test_conn filled(const struct test_peer *peer, uint16_t *first, size_t *n)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	test_conn_grow(&c, 3);
	*n = test_conn_fill(&c, first);
	test_now_ms += 10;
	return c;
}

// The peer acks up to `first - 1` three more times: the third duplicate ACK
// resends `first` once and shrinks the window. With `sack_third`, the third
// also selectively acks the three packets after `first`.
static void check_dup_ack(const struct test_peer *peer, int sack_third)
{
	const char *const what = sack_third ? "dup ack, sack on the third" : "dup ack";
	uint16_t first;
	size_t n;
	struct test_conn c = filled(peer, &first, &n);
	long const grown = test_max_window;
	size_t const before = test_sent_count;
	uint16_t const ack = (uint16_t)(first - 1);
	test_conn_ack(&c, ack);
	test_conn_ack(&c, ack);
	test_expect(test_sent_count == before, "%s %s: two duplicate ACKs resend nothing (%zu sent)", what,
		peer->name, test_sent_count - before);
	test_conn_sack(&c, ack, sack_third ? 0x7 : 0);
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == first,
		"%s %s: the third resends %u (%zu sent, last %u)", what, peer->name, first,
		test_sent_count - before, test_seq_of(test_sent));
	test_conn_ack(&c, ack);
	test_expect(test_sent_count == before + 1, "%s %s: the fourth resends nothing more (%zu sent)", what,
		peer->name, test_sent_count - before);
	// halved, then grown by congestion control, which logs it on this ACK
	test_now_ms += 10;
	test_conn_ack(&c, (uint16_t)(first + n - 1));
	test_expect(test_max_window > 0 && test_max_window < grown,
		"%s %s: max_window %ld after the loss, %ld before", what, peer->name, test_max_window, grown);
	utp_destroy(c.ctx);
}

// A selective ACK may be longer than 32 bits: 8 bytes reach 33 to 35 past
// the gap. Every packet with three acked after it is lost; libutp resends at
// most 4 per selective ACK, oldest first.
static void check_sack_64(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	test_conn_grow(&c, 8);
	uint16_t first;
	size_t const n = test_conn_fill(&c, &first);
	size_t const before = test_sent_count;
	c.peer_ack = (uint16_t)(first - 1);
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.sack = (uint64_t)0x7 << 32;
	p.sack_len = 8;
	test_receive_pkt(c.ctx, c.peer, &p);
	int oldest_first = 1;
	for (size_t i = 0; i < 4; i++)
		if (test_seq_of(test_sent_nth(before + i)->head) != (uint16_t)(first + i)) oldest_first = 0;
	test_expect(n >= 36 && test_sent_count == before + 4 && oldest_first,
		"sack 64 %s: bits 32 to 34 resend %u to %u (%zu in flight, %zu sent)", peer->name, first,
		(uint16_t)(first + 3), n, test_sent_count - before);
	utp_destroy(c.ctx);
}

// The timeout is at least 250 ms and doubles on each resend. From the 1000 ms
// send, the ticks 500 ms apart send a tail loss probe at 1500 in the first
// timeout's place, which restarts it; the timeouts then resend at 2000
// (500 ms timeout), 2500, 3500 and 5500. The connection fails at the first
// timeout after the backoff reached 16 s, about 31 s without an ACK.
static void check_timeout_backoff(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	(void)utp_write(c.s, test_data, 100);
	uint16_t const seq = test_seq_of(test_sent);
	static const uint64_t want[] = { 1500, 2000, 2500, 3500, 5500 };
	for (size_t i = 0; i < sizeof want / sizeof want[0]; i++) {
		uint64_t const at = next_resend(c.ctx, 20000);
		test_expect(at == want[i] && test_seq_of(test_sent) == seq, "backoff %s: resend %zu at %u ms (want %u)",
			peer->name, i + 1, (unsigned)at, (unsigned)want[i]);
	}
	while (test_error < 0 && test_now_ms < 40000) {
		test_now_ms += 500;
		utp_check_timeouts(c.ctx);
	}
	test_expect(test_error == UTP_ETIMEDOUT && test_now_ms == 33500, "backoff %s: UTP_ETIMEDOUT at %u ms",
		peer->name, (unsigned)test_now_ms);
	utp_destroy(c.ctx);
}

// A first RTT of 400 ms gives rtt_var 200 ms and a timeout of 1200 ms. Before it,
// after two round trips and 10 ms (810 ms), a tail loss probe resends the packet
// and restarts the timeout.
static void check_timeout_from_rtt(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 400, SYN_SEQ);
	uint64_t const sent = test_now_ms;
	(void)utp_write(c.s, test_data, 100);
	// the ticks are 500 ms apart: 1000 ms is the first after 810 ms, 2500 ms the first after
	// the probe's 1000 ms + 1200 ms
	uint64_t const probe = next_resend(c.ctx, 5000);
	test_expect(probe - sent == 1000, "rto %s: probe %u ms after sending (want 1000)", peer->name,
		(unsigned)(probe - sent));
	uint64_t const at = next_resend(c.ctx, 5000);
	test_expect(at - sent == 2500, "rto %s: resent %u ms after sending (want 2500)", peer->name,
		(unsigned)(at - sent));
	utp_destroy(c.ctx);
}

// A tail loss probe resends the oldest packet and leaves the window. The
// timeout after it shrinks the window to one packet, so one packet is resent.
static void check_timeout_window(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	test_conn_grow(&c, 3);
	uint16_t first;
	size_t const n = test_conn_fill(&c, &first);
	size_t const before = test_sent_count;
	(void)next_resend(c.ctx, 5000);
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == first,
		"timeout window %s: the probe resends the oldest of %zu (%zu sent)", peer->name, n, test_sent_count - before);
	(void)next_resend(c.ctx, 5000);
	test_expect(test_sent_count == before + 2 && test_seq_of(test_sent) == first,
		"timeout window %s: only the oldest of %zu is resent (%zu sent)", peer->name, n, test_sent_count - before);
	test_expect(test_max_window == PAYLOAD, "timeout window %s: max_window %ld (want %d)", peer->name,
		test_max_window, PAYLOAD);
	utp_destroy(c.ctx);
}

// The packets in flight run from 0xffex past 0: acks and resends wrap too.
static void check_wrap(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, 0xffd8);
	test_conn_grow(&c, 3);
	uint16_t first;
	size_t const n = test_conn_fill(&c, &first);
	uint16_t const last = (uint16_t)(first + n - 1);
	test_expect(last < first, "wrap %s: %zu in flight, %u to %u", peer->name, n, first, last);
	test_conn_ack(&c, (uint16_t)(last - 2));
	uint64_t const at = next_resend(c.ctx, 5000);
	test_expect(at != 0 && test_seq_of(test_sent) == (uint16_t)(last - 1),
		"wrap %s: acked to %u, the probe resends %u (resent %u)", peer->name, (uint16_t)(last - 2),
		(uint16_t)(last - 1), test_seq_of(test_sent));
	test_now_ms += 10;
	test_conn_ack(&c, last);
	test_expect(next_resend(c.ctx, 5000) == 0, "wrap %s: all acked, nothing resent", peer->name);
	utp_destroy(c.ctx);
}

// ACKs of the same ack_nr that open the receive window, as a receiver that
// drains its buffer sends them, are window updates, not duplicate ACKs:
// three of them resend nothing.
static void check_window_updates(const struct test_peer *peer)
{
	uint16_t first;
	size_t n;
	struct test_conn c = filled(peer, &first, &n);
	size_t const before = test_sent_count;
	for (int i = 0; i < 3; i++) {
		test_peer_window += 1000;
		test_conn_ack(&c, (uint16_t)(first - 1));
	}
	test_expect(test_sent_count == before, "window updates %s: resend nothing (%zu sent)", peer->name,
		test_sent_count - before);
	utp_destroy(c.ctx);
}

// Two packets out of order: the selective ACKs of the two after `first` are
// two duplicate ACKs, not three. A third that acks nothing new, as the peer
// sends for a copy of a packet it already acked, is no duplicate ACK either:
// nothing is resent, and the window is not cut.
static void check_reorder_two(const struct test_peer *peer)
{
	uint16_t first;
	size_t n;
	struct test_conn c = filled(peer, &first, &n);
	uint32_t const cuts = utp_get_stats(c.s)->loss_cuts;
	size_t const before = test_sent_count;
	uint16_t const ack = (uint16_t)(first - 1);
	test_conn_sack(&c, ack, 0x1);
	test_conn_sack(&c, ack, 0x3);
	test_conn_sack(&c, ack, 0x3);
	test_expect(test_sent_count == before && utp_get_stats(c.s)->loss_cuts == cuts,
		"reorder two %s: resend nothing (%zu sent, last %u), cut nothing (%u)", peer->name,
		test_sent_count - before, test_seq_of(test_sent), (unsigned)(utp_get_stats(c.s)->loss_cuts - cuts));
	utp_destroy(c.ctx);
}

// A burst loses `first` and the 30 packets after it, and the peer holds
// packets past them: its selective ACK has no bit set, as send_ack() fills
// only 30. Three such duplicate ACKs resend `first`.
static void check_dup_ack_burst(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	test_conn_grow(&c, 4);
	uint16_t first;
	size_t const n = test_conn_fill(&c, &first);
	test_now_ms += 10;
	test_expect(n > 31, "dup ack burst %s: %zu packets in flight", peer->name, n);
	size_t const before = test_sent_count;
	c.peer_ack = (uint16_t)(first - 1);
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.sack_len = 4; // and p.sack 0: no bit set
	for (int i = 0; i < 3; i++)
		test_receive_pkt(c.ctx, c.peer, &p);
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == first,
		"dup ack burst %s: the third resends %u (%zu sent, last %u)", peer->name, first,
		test_sent_count - before, test_seq_of(test_sent));
	utp_destroy(c.ctx);
}

// The resend on the third duplicate ACK reports the delay measured on that
// ACK: 7 ms here, after two ACKs that showed none.
static void check_dup_ack_reply_micro(const struct test_peer *peer)
{
	uint16_t first;
	size_t n;
	struct test_conn c = filled(peer, &first, &n);
	uint16_t const ack = (uint16_t)(first - 1);
	test_conn_ack(&c, ack);
	test_conn_ack(&c, ack);
	struct test_pkt third = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	third.tv_usec = (uint32_t)(test_now_ms * 1000 - 7000);
	test_receive_pkt(c.ctx, c.peer, &third);
	uint32_t const reply = test_reply_micro_of(test_sent);
	test_expect(test_seq_of(test_sent) == first && reply == 7000,
		"dup ack reply_micro %s: the resend of %u reports %u us (want 7000)", peer->name,
		test_seq_of(test_sent), (unsigned)reply);
	utp_destroy(c.ctx);
}

// The peer acks up to `ack_nr`, 2 ms after the packet sent at `sent_ms`:
// its timestamps echo that packet.
static void ack_echoing(struct test_conn *c, uint16_t ack_nr, uint64_t sent_ms)
{
	c->peer_ack = ack_nr;
	struct test_pkt p = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	p.tv_usec = (uint32_t)((sent_ms + 2) * 1000);
	test_receive_pkt(c->ctx, c->peer, &p);
}

// The peer ACKs a copy of `first` it already holds, one of our resends:
// three such ACKs keep ack_nr and the window, but answer no packet in
// flight, so they resend nothing and cut nothing.
// With `sack`, a selective ACK resent `first`, the originals up to
// `first + 3` arrived, and 200 ms later the ACKs of the copy carry no
// selective ACK, which this peer adds while it holds packets past a hole.
// Without, the tail loss probe resent `first`, the peer acked all the
// originals, more packets went out, and the ACKs echo the copy's timestamp,
// from before them.
static void check_dup_ack_of_own_resend(const struct test_peer *peer, int sack)
{
	const char *const what = sack ? "dup ack of own resend, sack" : "dup ack of own resend";
	uint16_t first;
	size_t n;
	struct test_conn c = filled(peer, &first, &n);
	uint64_t const sent_ms = test_now_ms - 10; // filled() waits 10 ms
	uint16_t ack;
	if (sack) {
		test_conn_sack_lost(&c, first);
		ack = (uint16_t)(first + 3);
	} else {
		(void)next_resend(c.ctx, 5000);
		ack = (uint16_t)(first + n - 1);
	}
	uint64_t const copy_ms = test_now_ms;
	test_expect(test_seq_of(test_sent) == first, "%s %s: %u resent (last %u)", what, peer->name, first,
		test_seq_of(test_sent));
	if (sack) {
		// More than MAX_WINDOW_DECAY (100 ms) after the cut, so a wrong cut shows in loss_cuts.
		test_now_ms += 200;
		ack_echoing(&c, ack, sent_ms);
	} else {
		test_now_ms += 10;
		test_conn_ack(&c, ack);
		uint16_t more;
		(void)test_conn_fill(&c, &more);
		// More than MAX_WINDOW_DECAY (100 ms) after the last cut, so a wrong cut shows in loss_cuts.
		test_now_ms += 200;
	}
	uint32_t const cuts = utp_get_stats(c.s)->loss_cuts;
	size_t const before = test_sent_count;
	for (int i = 0; i < 3; i++)
		ack_echoing(&c, ack, copy_ms);
	test_expect(test_sent_count == before && utp_get_stats(c.s)->loss_cuts == cuts,
		"%s %s: resend nothing (%zu sent, last %u), cut nothing (%u)", what, peer->name, test_sent_count - before,
		test_seq_of(test_sent), (unsigned)(utp_get_stats(c.s)->loss_cuts - cuts));
	utp_destroy(c.ctx);
}

// A peer adds a selective ACK while it holds packets past a hole only until
// it sends its FIN. After its FIN, its plain duplicate ACKs count again: the
// third resends `first`.
static void check_dup_ack_after_fin(const struct test_peer *peer)
{
	uint16_t first;
	size_t n;
	struct test_conn c = filled(peer, &first, &n);
	uint16_t const ack = (uint16_t)(first - 1);
	test_conn_sack(&c, ack, 0x1);
	struct test_pkt fin = test_conn_pkt(&c, TEST_ST_FIN, c.peer_seq++);
	test_receive_pkt(c.ctx, c.peer, &fin);
	size_t const before = test_sent_count;
	for (int i = 0; i < 3; i++)
		test_conn_ack(&c, ack);
	int resent = 0;
	for (size_t i = before; i < test_sent_count; i++)
		if (test_seq_of(test_sent_nth(i)->head) == first) resent = 1;
	test_expect(resent, "dup ack after fin %s: the third resends %u (%zu sent)", peer->name, first,
		test_sent_count - before);
	utp_destroy(c.ctx);
}

// DATA packets of a two-way transfer repeat the ack_nr, `first - 1`, while
// the peer writes: three of them are not duplicate ACKs, and resend nothing.
static void check_dup_ack_data(const struct test_peer *peer)
{
	uint16_t first;
	size_t n;
	struct test_conn c = filled(peer, &first, &n);
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq);
	p.data = test_data;
	p.len = 100;
	size_t const before = test_sent_count;
	for (int i = 0; i < 3; i++, p.seq_nr++)
		test_receive_pkt(c.ctx, c.peer, &p);
	int resent = 0;
	for (size_t i = before; i < test_sent_count; i++)
		if (test_seq_of(test_sent_nth(i)->head) == first) resent = 1;
	test_expect(!resent, "dup ack data %s: %u not resent (%zu sent)", peer->name, first, test_sent_count - before);
	utp_destroy(c.ctx);
}

// The peer acks all but the last packet sent, which leaves the socket
// writable, then the last with a window below a full packet: a short write
// and the FIN after it wait unsent, two of them, so no ACK flushes the write
// as the last packet. Three duplicate ACKs before the oldest went out are
// not about it, and send nothing.
static void check_dup_ack_unsent(const struct test_peer *peer)
{
	uint16_t first;
	size_t n;
	struct test_conn c = filled(peer, &first, &n);
	uint16_t const ack = (uint16_t)(first + n - 1);
	test_conn_ack(&c, (uint16_t)(ack - 1));
	test_peer_window = 200;
	test_conn_ack(&c, ack);
	size_t const before = test_sent_count;
	test_expect(utp_write(c.s, test_data, 100) == 100, "dup ack unsent %s: 100 bytes written", peer->name);
	utp_close(c.s);
	for (int i = 0; i < 3; i++)
		test_conn_ack(&c, ack);
	test_expect(test_sent_count == before, "dup ack unsent %s: nothing sent (%zu sent, last %u)", peer->name,
		test_sent_count - before, test_seq_of(test_sent));
	utp_destroy(c.ctx);
}

static void check_all(const struct test_peer *peer)
{
	check_cumulative_ack(peer);
	check_sack(peer, 0x7, 1, 4);
	check_sack(peer, 0x3, 0, 0);
	check_sack(peer, 0x15, 1, 2); // three, not in a row
	check_sack_64(peer);
	check_dup_ack(peer, 0);
	check_dup_ack(peer, 1);
	check_window_updates(peer);
	check_reorder_two(peer);
	check_dup_ack_burst(peer);
	check_dup_ack_reply_micro(peer);
	check_dup_ack_of_own_resend(peer, 1);
	check_dup_ack_of_own_resend(peer, 0);
	check_dup_ack_data(peer);
	check_dup_ack_after_fin(peer);
	check_dup_ack_unsent(peer);
	check_timeout_backoff(peer);
	check_timeout_from_rtt(peer);
	check_timeout_window(peer);
	check_wrap(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
