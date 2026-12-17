#include "utp_test.h"

#include <string.h>

enum { HEADER = 20, UDP_MTU = 576, DATA_SIZE = UDP_MTU - HEADER, RTT_MS = 20 };

static struct test_conn connect_with_rtt(void)
{
	// A fixed ISN, so every run checks the same seq_nrs.
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, RTT_MS, 0x9000);
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send RTT sample");
	test_now_ms += RTT_MS;
	test_conn_ack(&c, test_seq_of(test_sent));
	return c;
}

// 18 round trips of one packet, each ACKed a round trip later.
static void grow_window(struct test_conn *c)
{
	for (unsigned i = 0; i < 18; ++i) {
		test_expect(utp_write(c->s, test_data, DATA_SIZE) == DATA_SIZE, "grow the send window");
		test_now_ms += RTT_MS;
		test_conn_ack(c, test_seq_of(test_sent));
	}
}

// A connection whose window has grown to `grown` bytes.
static struct test_conn connect_grown(long *grown)
{
	struct test_conn c = connect_with_rtt();
	grow_window(&c);
	*grown = test_max_window;
	return c;
}

// Two packets in flight. Returns the first.
static uint16 send_two(struct test_conn *c)
{
	test_expect(utp_write(c->s, test_data, DATA_SIZE) == DATA_SIZE, "send first packet");
	uint16 const first = test_seq_of(test_sent);
	test_expect(utp_write(c->s, test_data, DATA_SIZE) == DATA_SIZE, "send second packet");
	return first;
}

// The peer acks `ack_nr`, and echoes a copy of ours sent at `copy_sent_ms`.
static void ack_echoing(struct test_conn *c, uint16 ack_nr, uint64 copy_sent_ms)
{
	struct test_pkt ack = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	ack.ack_nr = ack_nr;
	ack.reply_micro = (uint32)((test_now_ms - copy_sent_ms) * 1000);
	test_receive_pkt(c->ctx, c->peer, &ack);
}

static void check_tail_loss(uint64 wait_ms)
{
	struct test_conn c = connect_with_rtt();
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send tail packet");

	size_t const before = test_sent_count;
	uint16 const tail = test_seq_of(test_sent);
	test_now_ms += wait_ms;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == tail,
		"recover the tail after %llu ms", (unsigned long long)wait_ms);

	test_now_ms += RTT_MS;
	test_conn_ack(&c, tail);
	test_now_ms += 300;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before + 1, "ACK stops retransmission");
	utp_destroy(c.ctx);
}

static void check_selective_ack(void)
{
	struct test_conn c = connect_with_rtt();
	uint16 const ack = test_seq_of(test_sent);
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send first packet");
	uint16 const missing = test_seq_of(test_sent);
	test_now_ms += 10; // More than a quarter RTT.
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send later packet");
	uint16 const received = test_seq_of(test_sent);
	test_expect(received == (uint16)(ack + 2), "later DATA is the first SACK bit");

	size_t const before = test_sent_count;
	test_now_ms += RTT_MS;
	test_conn_sack(&c, ack, 1);
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == missing,
		"SACK of one later packet triggers time-based recovery");
	utp_destroy(c.ctx);
}

// `timeouts`: how many timeouts the spike lasts.
static void check_spurious_timeout(int repeat_sack, int timeouts)
{
	struct test_conn c = connect_with_rtt();
	if (repeat_sack) {
		// Grow past three packets before leaving a gap and SACKing the tail.
		grow_window(&c);
	}
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send first packet");
	uint16 const first = test_seq_of(test_sent);
	uint64 const first_sent_ms = test_now_ms;
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send second packet");

	uint16 const prior_ack = (uint16)(first - 1);
	uint32 const sack = test_sack_bit(prior_ack, (uint16)(first + 2));
	if (repeat_sack) {
		test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send third packet");
		test_now_ms += RTT_MS;
		test_conn_sack(&c, prior_ack, sack);
	}

	size_t const before = test_sent_count;
	test_now_ms += 300;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == first,
		"tail loss probe resends the first packet");
	test_now_ms += 300;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before + 2 && test_seq_of(test_sent) == first,
		"timeout retransmits the first packet");
	if (timeouts > 1) {
		test_now_ms += 600; // the backed-off timeout
		utp_check_timeouts(c.ctx);
		test_expect(test_sent_count == before + 3 && test_seq_of(test_sent) == first,
			"second timeout retransmits the first packet");
	}
	if (repeat_sack)
		test_conn_sack(&c, prior_ack, sack);

	test_now_ms += 1;
	// A delay spike: the original arrived just now. The peer's reply_micro is its delay since we
	// sent it, so the ACK echoes a copy sent before the probe.
	struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	ack.ack_nr = first;
	ack.reply_micro = (uint32)((test_now_ms - first_sent_ms) * 1000);
	test_receive_pkt(c.ctx, c.peer, &ack);
	size_t const resends = before + 1 + (size_t)timeouts;
	test_expect(test_sent_count == resends,
		"ACK of the original packet leaves the second one in flight");
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE &&
		test_sent_count == resends + 1 && test_seq_of(test_sent) == (uint16)(first + 2 + repeat_sack),
		"restored window sends new DATA without resending the second packet");
	utp_destroy(c.ctx);
}

// A tail loss probe, then the timeout, resend the first packet. An ACK just after the timeout's
// resend comes a round trip after the probe's: it answers the probe, the original was lost, and the
// window stays cut.
static void check_probe_then_timeout(void)
{
	long grown;
	struct test_conn c = connect_grown(&grown);
	uint16 const first = send_two(&c);

	size_t const before = test_sent_count;
	test_now_ms += 100;
	utp_check_timeouts(c.ctx);
	uint64 const probe_sent_ms = test_now_ms;
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == first,
		"tail loss probe resends the first packet");
	test_now_ms += 300; // The probe restarted the 250 ms timeout.
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before + 2 && test_seq_of(test_sent) == first,
		"timeout resends the first packet");

	test_now_ms += 1; // Soon after the timeout's resend, but a round trip after the probe.
	// The probe arrived just now: the peer's reply_micro is its delay since we sent it.
	struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	ack.ack_nr = first;
	ack.reply_micro = (uint32)((test_now_ms - probe_sent_ms) * 1000);
	test_receive_pkt(c.ctx, c.peer, &ack);
	// The timeout left one packet, and slow start doubles that on this ACK. grow_window() sends
	// one packet per round trip, so slow start, which grows only while half the window is in
	// flight, left it at a few packets. An undo would restore exactly that.
	test_expect(test_max_window > 0 && test_max_window < grown,
		"the ACK of the probe keeps the timeout: window %ld, %ld before", test_max_window, grown);
	utp_destroy(c.ctx);
}

// A selective ACK resends the first packet, the tail loss probe resends it again, then the
// timeout. An ACK of the first resend echoes a copy sent before the probe, but not the original:
// the timeout was no delay spike, and its cut stays.
static void check_no_undo_after_two_resends(void)
{
	long grown;
	struct test_conn c = connect_grown(&grown);
	uint16 first;
	// Slow start leaves grow_window()'s window at a few packets: grow it until the fill sends the
	// four packets the selective ACK names.
	test_conn_grow(&c, 2);
	(void)test_conn_fill(&c, &first);
	test_now_ms += RTT_MS;
	size_t const before = test_sent_count;
	test_conn_sack_lost(&c, first);
	test_expect(test_sent_count > before && test_seq_of(test_sent_nth(before)->head) == first,
		"the selective ACK resends the first packet");
	uint64 const resent_ms = test_now_ms;
	size_t sent = test_sent_count;
	test_now_ms += 100;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == sent + 1 && test_seq_of(test_sent) == first,
		"tail loss probe resends the first packet");
	sent = test_sent_count;
	test_now_ms += 300;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == sent + 1 && test_seq_of(test_sent) == first,
		"timeout resends the first packet");

	unsigned const cuts = utp_get_stats(c.s)->loss_cuts;
	test_now_ms += 1;
	struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	ack.ack_nr = first;
	ack.reply_micro = (uint32)((test_now_ms - resent_ms) * 1000);
	test_receive_pkt(c.ctx, c.peer, &ack);
	test_expect(utp_get_stats(c.s)->loss_cuts == cuts, "an ACK of the first of two resends keeps the "
		"timeout's cut: %u cuts, %u before", utp_get_stats(c.s)->loss_cuts, cuts);
	utp_destroy(c.ctx);
}

// After utp_close() no tail loss probe goes out: the timeout's resend is the first. The peer echoes
// the last packet it took, not the one that filled the gap, so a packet of ours reordered behind
// that resend makes its ACK echo an older copy. That proves no delay spike: the cut stays.
static void check_no_undo_single_send(void)
{
	long grown;
	struct test_conn c = connect_grown(&grown);
	uint16 const first = send_two(&c);
	utp_close(c.s);
	size_t const before = test_sent_count;
	test_now_ms += 300;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == first,
		"after close, the timeout resends the first packet");
	unsigned const cuts = utp_get_stats(c.s)->loss_cuts;

	uint64 const resent_ms = test_now_ms;
	test_now_ms += RTT_MS;
	ack_echoing(&c, first, resent_ms - 1); // a packet sent 1 ms before the resend
	test_expect(utp_get_stats(c.s)->loss_cuts == cuts, "an echo older than the only resend keeps "
		"the cut: %u cuts, %u before", utp_get_stats(c.s)->loss_cuts, cuts);
	utp_destroy(c.ctx);
}

// After utp_close() no tail loss probe goes. Five packets lost, three after them arrive: the
// selective ACK resends four of the lost packets and cuts the window. The timeout comes and cuts to
// one packet, then the same selective ACK again resends the fifth lost packet. That cuts nothing: the
// packet was sent before the first cut, and the timeout has already queued it. Only drop_mtu can
// show a wrong cut here, as an ICMP report lowers mtu_floor in between: without it, the window is
// one packet, which no loss cuts. With drop_mtu, a second timeout cuts to the smaller packet size.
// An ACK echoing the original of the oldest packet shows the timeout was spurious: the undo
// restores the pre-timeout window and cuts.
static void check_undo_restores_cuts(int drop_mtu)
{
	struct test_conn c = drop_mtu ? test_done_at_ceiling(&test_ipv4) : connect_with_rtt();
	size_t const payload = drop_mtu ? 1452 - HEADER : DATA_SIZE;
	test_conn_grow(&c, 6);
	uint64 const sent_ms = test_now_ms;
	test_expect(utp_write(c.s, test_data, 8 * payload) == (ssize_t)(8 * payload), "send eight packets");
	uint16 const first = (uint16)(test_seq_of(test_sent) - 7), before = (uint16)(first - 1);
	utp_close(c.s);
	uint32 const sack = test_sack_bit(before, (uint16)(first + 5)) | test_sack_bit(before, (uint16)(first + 6))
		| test_sack_bit(before, (uint16)(first + 7));
	test_now_ms += RTT_MS;
	test_conn_sack(&c, before, sack);
	unsigned const cuts = utp_get_stats(c.s)->loss_cuts;
	uint64 const cut_bytes = utp_get_stats(c.s)->loss_cut_bytes;
	long const window = test_max_window;

	size_t const sent = test_sent_count;
	test_now_ms += 300;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == sent + 1 && test_seq_of(test_sent) == first,
		"after close, the timeout resends the first packet");
	if (drop_mtu) {
		test_expect(utp_process_icmp_fragmentation(c.ctx, test_sent, test_sent_len,
			(const struct sockaddr *)&c.peer->ss, c.peer->len, UDP_MTU) == 1,
			"ICMP report lowers mtu_floor below the timeout's one-packet window");
	}
	size_t const after_timeout = test_sent_count;
	test_now_ms += 1;
	test_conn_sack(&c, before, sack);
	test_expect(test_sent_count == after_timeout + 1 && test_seq_of(test_sent) == (uint16)(first + 4)
		&& utp_get_stats(c.s)->loss_cuts == cuts + 1,
		"repeated selective ACK (drop_mtu=%d) resends fifth packet without cutting: %u cuts, want %u (%u before)",
		drop_mtu, utp_get_stats(c.s)->loss_cuts, cuts + 1, cuts);
	if (drop_mtu) {
		size_t const before_second = test_sent_count;
		test_now_ms += 600;
		utp_check_timeouts(c.ctx);
		test_expect(test_sent_count == before_second + 1 && test_seq_of(test_sent) == first
			&& utp_get_stats(c.s)->loss_cuts == cuts + 2,
			"second timeout after ICMP MTU drop cuts again: %u cuts, want %u (%u before)",
			utp_get_stats(c.s)->loss_cuts, cuts + 2, cuts);
	}

	test_now_ms += 1;
	ack_echoing(&c, first, sent_ms);
	test_expect(utp_get_stats(c.s)->loss_cuts == cuts && utp_get_stats(c.s)->loss_cut_bytes == cut_bytes,
		"the undo restores pre-timeout cuts (drop_mtu=%d): %u cuts, %u before",
		drop_mtu, utp_get_stats(c.s)->loss_cuts, cuts);
	test_expect(window > (long)(4 * payload) && test_max_window >= window,
		"the undo restores the pre-timeout window (drop_mtu=%d): %ld, %ld before",
		drop_mtu, test_max_window, window);
	utp_destroy(c.ctx);
}

// How many packets fill the window after `idle_ms` without an ACK, nothing in flight.
static size_t fill_after_idle(uint64 idle_ms)
{
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, RTT_MS, 1000);
	// Slow start doubles the window each round. After four it still fits in one test_conn_fill()
	// write (64 KiB, 45 packets), so all of it is ACKed and a decay shows in the fill.
	test_conn_grow(&c, 4);
	test_now_ms += idle_ms;
	utp_check_timeouts(c.ctx);
	uint16 first;
	size_t const n = test_conn_fill(&c, &first);
	utp_destroy(c.ctx);
	return n;
}

static void check_idle_decay(void)
{
	size_t const busy = fill_after_idle(0);
	size_t const pause = fill_after_idle(300);
	size_t const idle = fill_after_idle(1100);
	test_expect(pause == busy, "a 300 ms pause keeps the window: %zu packets, %zu before", pause, busy);
	test_expect(idle < busy, "1.1 s idle shrinks the window: %zu packets, %zu before", idle, busy);
}

// GSO sends a burst as one datagram, so the link loses it whole. Of the packets in flight, the
// receiver gets only a tail past its 32-bit selective ACK. The ACK for the timeout's resend comes
// back sooner than the round trips measured while the window was full, as on a host's loopback,
// but its timestamps show it answers the resend: the loss is real, so each ACK resends the next
// lost packet.
static void check_lost_burst(void)
{
	enum { LOST = 64 }; // a GSO batch
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, RTT_MS, 1000);
	test_conn_grow(&c, 40);
	size_t const before_fill = test_sent_count;
	while (utp_write(c.s, test_data, sizeof test_data) == (ssize_t)sizeof test_data) {}
	test_expect(test_sent_count - before_fill > LOST, "fill the window past the lost burst");

	size_t const before_timeout = test_sent_count;
	test_now_ms += 500;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before_timeout + 1, "tail loss probe resends the oldest packet");
	test_now_ms += 300;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before_timeout + 2, "timeout resends the oldest packet");
	uint16 const first = test_seq_of(test_sent);
	size_t const after_timeout = test_sent_count;

	for (uint16 i = 0; i < 4; ++i) {
		size_t const before = test_sent_count;
		test_now_ms += 1;
		// the receiver holds packets past the selective ACK, so it sends one, all zeros
		struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
		p.ack_nr = (uint16)(first + i);
		p.sack_len = 4;
		test_receive_pkt(c.ctx, c.peer, &p);
		// The next packet goes out again by this ACK at the latest. Slow start can open the window
		// for flush_packets() to resend it on an earlier ACK, and then the fast timeout-retry
		// skips it (#19).
		uint16 const next = (uint16)(first + i + 1);
		int resent = 0;
		for (size_t n = after_timeout; n < test_sent_count; ++n)
			if (test_seq_of(test_sent_nth(n)->head) == next) resent = 1;
		test_expect(test_sent_count > before && resent, "ACK %u of the burst resends the next packet", (unsigned)i);
	}
	utp_destroy(c.ctx);
}

// The window of `c` grows, and all of it is lost: the tail loss probe resends the oldest packet.
// Returns its seq_nr, at the probe. lost_window_size holds how many packets the window held.
static size_t lost_window_size;
static uint16 lose_grown_window(struct test_conn *c)
{
	test_conn_grow(c, 4);
	// Slow start doubles the window each round: four leave it at 48 packets, so the window limits
	// the flight. The halved window after the loss holds only part of it, and once a selective ACK
	// of 28 packets drains it, it has room for the packets that ACK reports lost.
	uint16 first, second;
	size_t const n = test_conn_fill(c, &first) + test_conn_fill(c, &second);
	test_expect(n > 40, "fill a window of more than 40 packets (%zu)", n);
	lost_window_size = n;
	size_t const before = test_sent_count;
	test_now_ms += 100;
	utp_check_timeouts(c->ctx);
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_DATA,
		"tail loss probe resends the oldest packet");
	return test_seq_of(test_sent);
}

// A new connection, its window grown and lost: see lose_grown_window().
static uint16 lose_window(struct test_conn *c)
{
	*c = test_connected(&test_ipv4, UDP_MTU, RTT_MS, 0x9000);
	return lose_grown_window(c);
}

// The peer's packet `p` acks the probe of `first`. Returns how many DATA packets went out, and in
// `last` the offset from `first` of the latest one.
static size_t resends_after(struct test_conn *c, struct test_pkt *p, uint16 first, unsigned *last)
{
	size_t const before = test_sent_count;
	p->ack_nr = first;
	test_receive_pkt(c->ctx, c->peer, p);
	size_t n = 0;
	*last = 0;
	for (size_t i = before; i < test_sent_count; ++i) {
		const byte *h = test_sent_nth(i)->head;
		if (test_type_of(h) != TEST_ST_DATA) continue;
		++n;
		unsigned const off = (uint16)(test_seq_of(h) - first);
		if (off > *last) *last = off;
	}
	return n;
}

// Which packets an ACK reports on, after a lost window. RACK resends a packet sent before the
// probe only if the ACK says it did not arrive: the first at once, the rest, oldest first, as
// the halved window holds them.
static void check_reported(void)
{
	struct test_conn c;
	unsigned last;

	// An ST_STATE without a selective ACK, a round trip after the probe: nothing past it arrived.
	uint16 first = lose_window(&c);
	test_now_ms += RTT_MS;
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	size_t n = resends_after(&c, &p, first, &last);
	test_expect(n > 16 && n == last && n < lost_window_size, "plain STATE: resend the next packets "
		"within the halved window (%zu of %zu, up to +%u)", n, lost_window_size, last);
	utp_destroy(c.ctx);

	// DATA reports only on the packet after its ack_nr.
	first = lose_window(&c);
	test_now_ms += RTT_MS;
	p = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq);
	p.data = test_data;
	p.len = 10;
	n = resends_after(&c, &p, first, &last);
	test_expect(n == 1 && last == 1, "DATA: resend only the next packet (%zu, up to +%u)", n, last);
	utp_destroy(c.ctx);

	// Once the peer has sent its FIN, its ST_STATE leaves out the selective ACK.
	first = lose_window(&c);
	test_now_ms += RTT_MS;
	p = test_conn_pkt(&c, TEST_ST_FIN, c.peer_seq);
	test_receive_pkt(c.ctx, c.peer, &p);
	p = test_conn_pkt(&c, TEST_ST_STATE, (uint16)(c.peer_seq + 1));
	n = resends_after(&c, &p, first, &last);
	test_expect(n == 1 && last == 1, "STATE after the peer's FIN: resend only the next packet "
		"(%zu, up to +%u)", n, last);
	utp_destroy(c.ctx);

	// A 4-byte selective ACK reports on 30 packets: +2 to +29 arrived, +1, +30 and +31 did not.
	first = lose_window(&c);
	test_now_ms += RTT_MS;
	p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.sack = (1u << 28) - 1;
	p.sack_len = 4;
	n = resends_after(&c, &p, first, &last);
	test_expect(n == 3 && last == 31, "SACK: resend +1, +30, +31, none past (%zu, up to +%u)", n, last);

	// A reordered ST_STATE from before that ACK, without a selective ACK: the peer had nothing out
	// of order then. It says nothing of the packets past the selective ACK now.
	test_now_ms += 1;
	p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	n = resends_after(&c, &p, (uint16)(first - 1), &last);
	test_expect(n == 0, "reordered STATE: resend none (%zu, up to +%u)", n, last);
	utp_destroy(c.ctx);
}

// A lost window, then an ACK with an empty selective ACK: it marks +1 to +31 lost, and the halved
// window leaves the last of them queued. Returns the offset of the last one resent.
static unsigned queue_resends(struct test_conn *c, uint16 *first)
{
	*first = lose_window(c);
	test_now_ms += RTT_MS;
	struct test_pkt p = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	p.sack_len = 4;
	unsigned resent;
	(void)resends_after(c, &p, *first, &resent);
	test_expect(resent > 2 && resent < 28, "the halved window resends +1 to +%u of +31", resent);
	return resent;
}

// A second ACK with an empty selective ACK acks past where the resends stopped, and marks +32 on
// lost: the queued packets before +32 still go first.
static void check_queued_before_new_loss(void)
{
	struct test_conn c;
	uint16 first;
	unsigned const resent = queue_resends(&c, &first);
	struct test_pkt p;

	test_now_ms += RTT_MS;
	p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.ack_nr = (uint16)(first + resent + 1);
	p.sack_len = 4;
	size_t const before = test_sent_count;
	test_receive_pkt(c.ctx, c.peer, &p);
	uint16 const queued = (uint16)(first + resent + 2);
	int found = 0;
	for (size_t i = before; i < test_sent_count; ++i)
		found |= test_seq_of(test_sent_nth(i)->head) == queued;
	test_expect(found, "second ACK resends the queued +%u", resent + 2);
	utp_destroy(c.ctx);
}

// An ACK of the resent packets opens the window, and reports only on a packet already queued: RACK
// finds nothing new lost, and the queued resends go out with the ACK, not at the next timer check.
static void check_ack_flushes_queued(void)
{
	struct test_conn c;
	uint16 first;
	unsigned const resent = queue_resends(&c, &first);
	test_now_ms += RTT_MS;
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq);
	p.data = test_data;
	p.len = 10;
	p.ack_nr = (uint16)(first + resent);
	size_t const before = test_sent_count;
	test_receive_pkt(c.ctx, c.peer, &p);
	uint16 const queued = (uint16)(first + resent + 1);
	int found = 0;
	for (size_t i = before; i < test_sent_count; ++i)
		found |= test_seq_of(test_sent_nth(i)->head) == queued;
	test_expect(found, "the ACK sends the queued +%u", resent + 1);
	utp_destroy(c.ctx);
}

// RACK resends a burst of lost packets, and the resend of one of them is lost too, while those
// after it arrive. They were resent together, so RACK cannot tell; three selective ACKs past it
// resend it again.
static void check_lost_resend(void)
{
	struct test_conn c;
	uint16 first;
	unsigned const resent = queue_resends(&c, &first);
	test_expect(resent >= 8, "resend at least +1 to +8 (+%u)", resent);
	uint16 const ack = (uint16)(first + 4);
	uint32 const sack = test_sack_bit(ack, (uint16)(first + 6)) | test_sack_bit(ack, (uint16)(first + 7))
		| test_sack_bit(ack, (uint16)(first + 8));
	size_t const before = test_sent_count;
	test_now_ms += RTT_MS;
	test_conn_sack(&c, ack, sack);
	int found = 0;
	for (size_t i = before; i < test_sent_count; ++i)
		found |= test_seq_of(test_sent_nth(i)->head) == (uint16)(first + 5);
	test_expect(found, "the lost resend of +5 goes again");
	utp_destroy(c.ctx);
}

// RACK found +1 to +31 lost, and the halved window leaves some queued. After utp_close() no tail
// loss probe goes: the oldest packet was sent twice when the timeout comes. Then an ACK that shows
// it was spurious: it echoes a copy of the oldest packet sent before RACK's resend. The undo must
// not take back the losses RACK found: the queued packets still go out.
static void check_undo_keeps_rack_losses(void)
{
	struct test_conn c;
	uint16 first;
	unsigned const resent = queue_resends(&c, &first);
	uint64 const resent_ms = test_now_ms;
	uint16 const oldest = (uint16)(first + 1);
	utp_close(c.s);
	size_t const before_timeout = test_sent_count;
	test_now_ms += 1000;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before_timeout + 1 && test_seq_of(test_sent) == oldest,
		"timeout resends the oldest packet +1");

	// DATA reports only on the packet after its ack_nr: RACK cannot find the others lost again.
	test_now_ms += 1;
	struct test_pkt ack = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq++);
	ack.data = test_data;
	ack.len = 10;
	ack.ack_nr = oldest;
	// the copy sent 50 ms before RACK's resend, the original: the timeout was spurious
	ack.reply_micro = (uint32)((test_now_ms - resent_ms + 50) * 1000);
	size_t const before = test_sent_count;
	test_receive_pkt(c.ctx, c.peer, &ack);
	// The peer acks each resend as it comes, 5 ms later, for 100 ms: less than the timeout.
	uint16 const queued = (uint16)(first + resent + 1);
	int found = 0;
	size_t seen = before;
	for (int i = 0; i < 20 && !found; ++i) {
		uint16 acked = oldest;
		for (; seen < test_sent_count; ++seen) {
			const byte *h = test_sent_nth(seen)->head;
			if (test_type_of(h) != TEST_ST_DATA) continue;
			acked = test_seq_of(h);
			found |= acked == queued;
		}
		test_now_ms += 5;
		ack = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq++);
		ack.data = test_data;
		ack.len = 10;
		ack.ack_nr = acked;
		test_receive_pkt(c.ctx, c.peer, &ack);
	}
	test_expect(found, "the queued +%u goes out before the next timeout", resent + 1);
	utp_destroy(c.ctx);
}

// An MTU probe goes out alone, and RACK finds it lost: the peer acks a packet sent after it. A lost
// probe says nothing about congestion (RFC 8899, section 3): the window stays.
static void check_rack_probe_loss(void)
{
	// The peer's window holds three packets, too few for a probe with followers: the probe goes
	// alone. Two round trips of one packet first open our window for a packet after the probe.
	struct test_conn c = test_connected(&test_ipv4, 1000, RTT_MS, 0x9000);
	for (int round = 0; round < 2; ++round) {
		test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send one packet a round trip");
		test_now_ms += RTT_MS;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	test_peer_window = 3 * DATA_SIZE;
	uint16 const probe = test_write_until_probe(&c, DATA_SIZE, 1);
	long const before = test_max_window;
	test_now_ms += 10; // More than a quarter RTT.
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send a packet after the probe");
	uint16 const after = test_seq_of(test_sent);
	test_now_ms += RTT_MS;
	size_t const sent = test_sent_count;
	test_conn_sack(&c, (uint16)(probe - 1), test_sack_bit((uint16)(probe - 1), after));
	test_expect(test_sent_count > sent && test_seq_of(test_sent_nth(sent)->head) == probe &&
		test_sent_nth(sent)->len <= UDP_MTU,
		"RACK resends the probe unpadded (%zu bytes)", test_sent_nth(sent)->len);
	// Read the window after the ACK of the resend and of a packet after it.
	test_now_ms += RTT_MS;
	test_conn_ack(&c, probe);
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send a packet after the resend");
	test_now_ms += RTT_MS;
	test_conn_ack(&c, test_seq_of(test_sent));
	test_expect(test_max_window >= before, "a lost probe keeps the window: %ld, %ld before",
		test_max_window, before);
	utp_destroy(c.ctx);
}

// An MTU probe goes out alone on a 10 ms path, and its ACK comes `late_ms` late, before or after
// the timeout. The tail loss probe leaves it to the timeout. The ACK echoes the padded copy: it
// raises the floor to the probe's size, also when the timeout has resent the probe unpadded.
static void check_late_lone_probe(uint64 late_ms)
{
	struct test_conn c = test_connected(&test_ipv4, 1452, 10, 0x9000);
	// The peer's window holds three packets, too few for a probe with followers.
	test_peer_window = 3 * DATA_SIZE;
	uint16 const probe = test_write_until_probe(&c, DATA_SIZE, 1);
	uint64 const sent_ms = test_now_ms;
	test_expect(test_seq_of(test_sent) == probe && test_dontfrag_len == 1452, "a lone probe of 1452 bytes");
	for (uint64 waited = 0; waited < late_ms; waited += 10) {
		test_now_ms += 10;
		utp_check_timeouts(c.ctx);
	}
	ack_echoing(&c, probe, sent_ms);
	struct test_mtu const m = test_last_mtu("ACK");
	test_expect(m.seen && m.floor == 1452, "an ACK %llu ms late raises the floor to 1452 (%d)",
		(unsigned long long)late_ms, m.floor);
	utp_destroy(c.ctx);
}

// A lone probe is lost for its size and the timeout resends it unpadded. The ACK of the resend
// echoes a packet sent 50 ms before the resend (reordered, or a peer whose ACK clock lags): that
// is not the padded copy, so the floor stays.
static void check_resend_echo_reordered(void)
{
	struct test_conn c = test_connected(&test_ipv4, 1452, 10, 0x9000);
	uint16 const probe = test_write_until_probe(&c, DATA_SIZE, 1);
	test_expect(test_seq_of(test_sent) == probe && test_dontfrag_len == 1452, "a lone probe of 1452 bytes");
	size_t const sent = test_sent_count;
	while (test_sent_count == sent) {
		test_now_ms += 10;
		utp_check_timeouts(c.ctx);
	}
	test_expect(test_seq_of(test_sent) == probe && test_sent_len <= UDP_MTU,
		"the timeout resends the probe unpadded (%zu bytes)", test_sent_len);
	uint64 const resent_ms = test_now_ms;
	test_now_ms += 10;
	ack_echoing(&c, probe, resent_ms - 50);
	struct test_mtu const m = test_last_mtu("ACK");
	test_expect(!m.seen || m.floor < 1452, "an echo 50 ms before the resend keeps the floor (%d)",
		m.floor);
	utp_destroy(c.ctx);
}

// On a 30 ms path (RTO 250 ms), the ACK of each lone probe comes 400 ms late, after the timeout.
// The search still ends at the path's MTU.
static void check_late_lone_probes_search(void)
{
	struct test_conn c = test_connected(&test_ipv4, 1452, 30, 0x9000);
	for (int round = 0; round < 30; ++round) {
		uint16 const probe = test_write_until_probe(&c, DATA_SIZE, 1);
		if (test_dontfrag_len == 0) break;
		uint64 const sent_ms = test_now_ms;
		for (int i = 0; i < 40; ++i) {
			test_now_ms += 10;
			utp_check_timeouts(c.ctx);
		}
		ack_echoing(&c, test_seq_of(test_sent), sent_ms);
		(void)probe;
	}
	struct test_mtu const m = test_last_mtu("DONE");
	test_expect(m.seen && m.floor == 1452, "late ACKs: the search ends at 1452 (%d)", m.floor);
	utp_destroy(c.ctx);
}

// The search's first probe, at the ceiling, is lost, and its resend is the oldest packet. Every
// packet after it is acked, and new ones fill the window, the next MTU probe among them. Returns
// that probe, the oldest packet in `oldest`, and the first new one in `first`.
static uint16 probe_behind_oldest(struct test_conn *c, uint16 *oldest, uint16 *first)
{
	*c = test_connected(&test_ipv4, 1452, RTT_MS, 0x9000);
	uint16 const ceiling = test_write_until_probe(c, sizeof test_data, 1);
	uint32 sack = 0;
	for (uint16 seq = (uint16)(ceiling + 1); seq != (uint16)(test_seq_of(test_sent) + 1); ++seq)
		sack |= test_sack_bit((uint16)(ceiling - 1), seq);
	test_now_ms += RTT_MS;
	test_conn_sack(c, (uint16)(ceiling - 1), sack);
	size_t const probes = test_dontfrag_count;
	(void)test_conn_fill(c, first);
	test_expect(test_dontfrag_count == probes + 1 && test_seq_of(test_dontfrag) != ceiling,
		"the next probe goes behind the oldest packet");
	*oldest = ceiling;
	return test_seq_of(test_dontfrag);
}

// A tail loss probe resends the oldest packet, and the ACK of the whole flight comes after it: the
// MTU probe behind the oldest packet arrived, and raises the floor.
static void check_probe_behind_tail_loss_probe(void)
{
	struct test_conn c;
	uint16 oldest, first;
	(void)probe_behind_oldest(&c, &oldest, &first);
	int const size = (int)test_dontfrag_len;
	uint16 const last = test_seq_of(test_sent);
	test_now_ms += 100;
	utp_check_timeouts(c.ctx);
	test_expect(test_last_mtu("PROBE").current == size, "the tail loss probe leaves the MTU probe");
	test_expect(test_seq_of(test_sent) == oldest, "the tail loss probe resends the oldest packet");
	test_now_ms += RTT_MS;
	test_conn_ack(&c, last);
	struct test_mtu const m = test_last_mtu("ACK");
	test_expect(m.seen && m.floor == size, "the MTU probe's ACK raises the floor to %d (%d)", size, m.floor);
	utp_destroy(c.ctx);
}

// The whole flight is lost: the ACK of the tail loss probe makes RACK resend the rest, the MTU
// probe among them. It was lost with the flight, not for its size.
static void check_flight_lost_with_probe(void)
{
	struct test_conn c;
	uint16 oldest, first;
	uint16 const probe = probe_behind_oldest(&c, &oldest, &first);
	unsigned const lost = utp_get_stats(c.s)->mtu_probes_lost;
	test_now_ms += 100;
	utp_check_timeouts(c.ctx);
	test_expect(test_seq_of(test_sent) == oldest, "the tail loss probe resends the oldest packet");
	test_now_ms += RTT_MS;
	size_t const before = test_sent_count;
	test_conn_ack(&c, (uint16)(first - 1));
	int resent = 0;
	for (size_t i = before; i < test_sent_count; ++i)
		resent |= test_seq_of(test_sent_nth(i)->head) == probe;
	test_expect(resent, "RACK resends the MTU probe");
	test_expect(utp_get_stats(c.s)->mtu_probes_lost == lost, "the probe is not lost for its size (%u, %u before)",
		utp_get_stats(c.s)->mtu_probes_lost, lost);
	utp_destroy(c.ctx);
}

// Send one packet, the only one in flight, and let the tail loss probe resend it. Returns it.
static uint16 probe_tail(struct test_conn *c)
{
	test_expect(utp_write(c->s, test_data, DATA_SIZE) == DATA_SIZE, "send the tail packet");
	uint16 const tail = test_seq_of(test_sent);
	size_t const sent = test_sent_count;
	test_now_ms += 100;
	utp_check_timeouts(c->ctx);
	test_expect(test_sent_count == sent + 1 && test_seq_of(test_sent) == tail,
		"tail loss probe resends the tail packet");
	return tail;
}

static int delay_sample_ms;
static uint64 on_delay_sample(utp_callback_arguments *a)
{
	delay_sample_ms = a->sample_ms;
	return 0;
}

// An ACK of only a resent packet gives no round trip (Karn's rule), and so no bound on the delay
// sample. The peer's ACKs so far had a reply_micro of 1 ms, the delay base: one INT_MAX above it
// must not reach the congestion control unbounded.
static void check_resent_only_ack(void)
{
	struct test_conn c = connect_with_rtt();
	utp_set_callback(c.ctx, UTP_ON_DELAY_SAMPLE, on_delay_sample);
	uint16 const tail = probe_tail(&c);
	test_now_ms += RTT_MS;
	struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	ack.reply_micro = 1000u + 0x7fffffffu;
	// The delay is the least of the last few samples: duplicate ACKs fill them first.
	ack.ack_nr = (uint16)(tail - 1);
	for (int i = 0; i < 4; ++i)
		test_receive_pkt(c.ctx, c.peer, &ack);
	ack.ack_nr = tail;
	delay_sample_ms = -1;
	test_receive_pkt(c.ctx, c.peer, &ack);
	test_expect(delay_sample_ms >= 0 && delay_sample_ms <= RTT_MS,
		"an ACK of only the resend, delay INT_MAX: the sample is capped at the round trip (%d ms)",
		delay_sample_ms);
	utp_destroy(c.ctx);
}

// A timeout resends the tail packet, and the ACK of it acks the timeout's flight: fast
// timeout-retry ends. Later RACK finds a window lost, and the halved window leaves resends queued:
// an ACK that opens the window sends them with it, not one for each ACK.
static void check_flush_after_timeout(void)
{
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, RTT_MS, 0x9000);
	test_conn_grow(&c, 4);
	uint16 const tail = probe_tail(&c);
	size_t const sent = test_sent_count;
	test_now_ms += 300;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == sent + 1 && test_seq_of(test_sent) == tail, "timeout resends the tail packet");
	test_now_ms += RTT_MS;
	test_conn_ack(&c, tail);

	// The timeout set ssthresh to two packets, as only one was in flight: the window grows
	// linearly from there. Four rounds more bring it to the 48 packets lose_grown_window() fills
	// on a new connection.
	test_conn_grow(&c, 4);
	uint16 const first = lose_grown_window(&c);
	test_now_ms += RTT_MS;
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.sack_len = 4;
	unsigned resent;
	(void)resends_after(&c, &p, first, &resent);
	test_expect(resent > 2 && resent < 28, "the halved window resends +1 to +%u of +31", resent);

	test_now_ms += RTT_MS;
	p = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq);
	p.data = test_data;
	p.len = 10;
	unsigned last;
	size_t const n = resends_after(&c, &p, (uint16)(first + resent), &last);
	test_expect(n > 1, "the ACK sends %zu queued resends, want more than one", n);
	utp_destroy(c.ctx);
}

// An ACK sooner than a round trip after the probe: its timestamps tell which copy it answers.
static void check_soon_ack(void)
{
	struct test_conn c;
	unsigned last;

	// It echoes the probe: the original was lost, and so were the packets sent with it.
	uint16 first = lose_window(&c);
	uint64 const probe_ms = test_now_ms;
	test_now_ms += 1;
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.reply_micro = (uint32)((test_now_ms - probe_ms) * 1000);
	size_t n = resends_after(&c, &p, first, &last);
	test_expect(n > 16 && n == last && n < lost_window_size, "ACK 1 ms after the probe, echoing it: "
		"resend the lost packets the halved window holds (%zu of %zu)", n, lost_window_size);
	utp_destroy(c.ctx);

	// It echoes the original, sent 100 ms before the probe: nothing is known lost.
	first = lose_window(&c);
	test_now_ms += 1;
	p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.reply_micro = 101 * 1000;
	n = resends_after(&c, &p, first, &last);
	test_expect(n == 0, "ACK 1 ms after the probe, echoing the original: resend none (%zu)", n);
	utp_destroy(c.ctx);

	// A delay spike: the same ACK, but a round trip after the probe. Its timestamps still show it
	// answers the original.
	first = lose_window(&c);
	test_now_ms += RTT_MS;
	p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.reply_micro = 101 * 1000;
	n = resends_after(&c, &p, first, &last);
	test_expect(n == 0, "ACK a round trip after the probe, echoing the original: resend none (%zu)", n);
	utp_destroy(c.ctx);
}

// The peer acks `ack_nr`, a round trip after the probe, with `reply_micro`. Returns the window
// after it and the ACK of one more packet.
static long window_after_probe_ack(struct test_conn *c, uint16 ack_nr, uint32 reply_micro)
{
	test_now_ms += RTT_MS;
	struct test_pkt ack = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	ack.ack_nr = ack_nr;
	ack.reply_micro = reply_micro;
	test_receive_pkt(c->ctx, c->peer, &ack);
	test_expect(utp_write(c->s, test_data, DATA_SIZE) == DATA_SIZE, "send a packet after the probe");
	test_now_ms += RTT_MS;
	test_conn_ack(c, test_seq_of(test_sent));
	return test_max_window;
}

// One packet in flight, and no ACK for it: the tail loss probe resends it. No other packet shows
// the loss, so the probe's ACK has to cut the window. When only the original's ACK was lost, the
// peer drops the duplicate as old and ACKs again with the original's reply_micro, its one-way
// delay as the probe's would be: the ACK is the same, and the window is cut then too.
static void check_probe_repair(void)
{
	long grown;
	struct test_conn c = connect_grown(&grown);
	uint16 const tail = probe_tail(&c);
	long const window = window_after_probe_ack(&c, tail, RTT_MS / 2 * 1000);
	test_expect(window < grown * 3 / 4, "the probe's ACK cuts the window: %ld, %ld before", window, grown);
	utp_destroy(c.ctx);
}

// The ACK of the tail packet is held past the tail loss probe: it echoes the original, and repairs
// nothing. The window stays.
static void check_held_ack_after_probe(void)
{
	long grown;
	struct test_conn c = connect_grown(&grown);
	uint64 const sent_ms = test_now_ms;
	uint16 const tail = probe_tail(&c);
	long const window = window_after_probe_ack(&c, tail, (uint32)((test_now_ms + RTT_MS - sent_ms) * 1000));
	test_expect(window >= grown, "a held ACK of the original keeps the window: %ld, %ld before", window, grown);
	utp_destroy(c.ctx);
}

// Two packets, the first lost: the tail loss probe resends it. Returns it.
static uint16 probe_first_of_two(struct test_conn *c)
{
	test_expect(utp_write(c->s, test_data, DATA_SIZE) == DATA_SIZE, "send the lost packet");
	uint16 const lost = test_seq_of(test_sent);
	test_expect(utp_write(c->s, test_data, DATA_SIZE) == DATA_SIZE, "send the packet after it");
	size_t const sent = test_sent_count;
	test_now_ms += 100;
	utp_check_timeouts(c->ctx);
	test_expect(test_sent_count == sent + 1 && test_seq_of(test_sent) == lost,
		"tail loss probe resends the lost packet");
	return lost;
}

// Two packets, the first lost. The tail loss probe resends it, and a selective ACK of the second,
// sent before the probe arrived, comes first. The probe's ACK still repairs a loss: it cuts the
// window.
static void check_probe_repair_after_sack(void)
{
	long grown;
	struct test_conn c = connect_grown(&grown);
	uint16 const lost = probe_first_of_two(&c);
	test_now_ms += 1;
	test_conn_sack(&c, (uint16)(lost - 1), test_sack_bit((uint16)(lost - 1), (uint16)(lost + 1)));
	long const window = window_after_probe_ack(&c, (uint16)(lost + 1), RTT_MS / 2 * 1000);
	test_expect(window < grown * 3 / 4, "the probe's ACK after a SACK cuts the window: %ld, %ld before",
		window, grown);
	utp_destroy(c.ctx);
}

// Two packets, the first lost. The tail loss probe and then the timeout resend it, and the timeout
// cuts the window. A selective ACK of the second comes next, then the ACK of the first: the timeout
// already responded to the loss, so the ACK cuts nothing more.
static void check_probe_timeout_then_sack(void)
{
	long grown;
	struct test_conn c = connect_grown(&grown);
	uint16 const lost = probe_first_of_two(&c);
	size_t const sent = test_sent_count;
	test_now_ms += 300;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == sent + 1 && test_seq_of(test_sent) == lost,
		"timeout resends the lost packet");
	test_now_ms += 1;
	test_conn_sack(&c, (uint16)(lost - 1), test_sack_bit((uint16)(lost - 1), (uint16)(lost + 1)));
	test_now_ms += RTT_MS;
	test_conn_ack(&c, (uint16)(lost + 1));
	unsigned const cuts = utp_get_stats(c.s)->loss_cuts;
	test_expect(cuts == 1, "probe, timeout, SACK, ACK: one loss cut (%u)", cuts);
	utp_destroy(c.ctx);
}

// Five packets, the first two lost: a selective ACK of the other three resends both, and cuts the
// window. No ACK for 100 ms: the tail loss probe resends the first. Then a selective ACK of the
// second's resend, delayed on the way back: that loss was answered when it was resent, so it cuts
// nothing more. `first_resend_lost`: the first's resend was lost too, and the ACK of the probe's
// copy repairs that second loss, one more cut; else the ACK answers that resend, and repairs nothing.
static void check_probe_repair_other_resend(int first_resend_lost)
{
	long grown;
	struct test_conn c = connect_grown(&grown);
	// Slow start leaves grow_window()'s window at a few packets: grow it until it holds the five.
	test_conn_grow(&c, 1);
	test_expect(utp_write(c.s, test_data, 5 * DATA_SIZE) == 5 * DATA_SIZE, "send five packets");
	uint16 const last = test_seq_of(test_sent);
	uint16 const first = (uint16)(last - 4), before = (uint16)(first - 1);
	uint32 const later = test_sack_bit(before, (uint16)(first + 2)) | test_sack_bit(before, (uint16)(first + 3))
		| test_sack_bit(before, (uint16)(first + 4));
	unsigned const cuts = utp_get_stats(c.s)->loss_cuts;

	test_now_ms += RTT_MS;
	uint64 const resent_ms = test_now_ms;
	test_conn_sack(&c, before, later);
	test_expect(utp_get_stats(c.s)->loss_cuts == cuts + 1, "the selective ACK resends both, one cut");
	test_now_ms += 100;
	utp_check_timeouts(c.ctx);
	uint64 const probe_ms = test_now_ms;
	test_expect(test_seq_of(test_sent) == first, "tail loss probe resends the first packet");

	test_now_ms += 1;
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.sack = later | test_sack_bit(before, (uint16)(first + 1));
	p.sack_len = 4;
	p.reply_micro = (uint32)((test_now_ms - resent_ms) * 1000);
	test_receive_pkt(c.ctx, c.peer, &p);

	test_now_ms += first_resend_lost ? 109 : 1;
	p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.ack_nr = last;
	p.reply_micro = (uint32)((test_now_ms - (first_resend_lost ? probe_ms : resent_ms)) * 1000);
	test_receive_pkt(c.ctx, c.peer, &p);
	unsigned const got = utp_get_stats(c.s)->loss_cuts - cuts;
	test_expect(got == 1u + (unsigned)first_resend_lost, "probe, then a SACK of another resend%s: %u cuts",
		first_resend_lost ? ", first resend lost" : "", got);
	utp_destroy(c.ctx);
}

// IPv6 with a UDP MTU of 1452: the search starts at the ceiling. Four packets are lost, the MTU
// probe among them, and a fifth, sent after them, arrives. The search stays open, and the halved
// window wants a lone probe next: RACK's resends still go out as the window holds them, without
// waiting for the window to drain.
static void check_resends_skip_lone_probe(void)
{
	enum { PAYLOAD = 1232 - HEADER };
	struct test_conn c = test_connected(&test_ipv6, 1452, RTT_MS, 0x9000);
	test_expect(utp_write(c.s, test_data, 1000) == 1000, "send RTT sample");
	for (int i = 0; i < 2; ++i) {
		uint16 grow;
		test_now_ms += RTT_MS;
		test_conn_ack(&c, test_seq_of(test_sent));
		(void)test_conn_fill(&c, &grow);
	}
	test_now_ms += RTT_MS;
	test_conn_ack(&c, test_seq_of(test_sent));
	size_t const probes = test_dontfrag_count;
	test_expect(utp_write(c.s, test_data, 4 * PAYLOAD) == 4 * PAYLOAD, "send the packets to lose");
	uint16 const first = (uint16)(test_seq_of(test_sent) - 3);
	test_expect(test_dontfrag_count == probes + 1, "the MTU probe is among them");
	test_now_ms += 10; // More than a quarter RTT.
	test_expect(utp_write(c.s, test_data, PAYLOAD) == PAYLOAD, "send the packet that arrives");
	uint16 const last = test_seq_of(test_sent);
	test_expect(last == (uint16)(first + 4), "five packets in flight");

	test_now_ms += RTT_MS;
	size_t const before = test_sent_count;
	test_conn_sack(&c, (uint16)(first - 1), test_sack_bit((uint16)(first - 1), last));
	size_t const resent = test_sent_count - before;
	test_expect(resent >= 2, "RACK resends %zu of the 4 lost packets at once, want 2 or more", resent);
	utp_destroy(c.ctx);
}

// A 150 ms path: once the RTT settles, the timeout is its 250 ms floor, sooner than two round
// trips. The tail loss probe goes when the timeout would, in its place, and leaves the window.
static void check_long_path_probe(void)
{
	enum { LONG_RTT = 150 };
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, LONG_RTT, 0x9000);
	for (int i = 0; i < 8; ++i) {
		uint16 first;
		(void)test_conn_fill(&c, &first);
		test_now_ms += LONG_RTT;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	unsigned const cuts = utp_get_stats(c.s)->loss_cuts;
	// The last ACK opened the window past the rest of the last write, which went out then: the
	// oldest packet in flight is the one after that ACK.
	uint16 const oldest = (uint16)(c.peer_ack + 1);
	uint16 first;
	(void)test_conn_fill(&c, &first);
	size_t const before = test_sent_count;
	while (test_sent_count == before && test_now_ms < 5000) {
		test_now_ms += 100;
		utp_check_timeouts(c.ctx);
	}
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == oldest,
		"long path: the probe resends the oldest packet");
	test_expect(utp_get_stats(c.s)->loss_cuts == cuts, "long path: the probe leaves the window (%u cuts, "
		"%u before)", utp_get_stats(c.s)->loss_cuts, cuts);
	utp_destroy(c.ctx);
}

int main(void)
{
	check_tail_loss(100); // Tail-loss probe after two 20 ms RTTs.
	check_tail_loss(300); // No check before the timeout: the probe goes in its place.
	check_selective_ack();
	check_spurious_timeout(0, 1);
	check_spurious_timeout(1, 1);
	check_spurious_timeout(0, 2);
	check_probe_then_timeout();
	check_no_undo_after_two_resends();
	check_no_undo_single_send();
	check_undo_restores_cuts(0);
	check_undo_restores_cuts(1);
	check_idle_decay();
	check_lost_burst();
	check_reported();
	check_queued_before_new_loss();
	check_ack_flushes_queued();
	check_rack_probe_loss();
	check_late_lone_probe(120);
	check_late_lone_probe(600);
	check_late_lone_probes_search();
	check_resend_echo_reordered();
	check_probe_behind_tail_loss_probe();
	check_flight_lost_with_probe();
	check_lost_resend();
	check_undo_keeps_rack_losses();
	check_resent_only_ack();
	check_flush_after_timeout();
	check_soon_ack();
	check_probe_repair();
	check_probe_repair_after_sack();
	check_probe_timeout_then_sack();
	check_probe_repair_other_resend(0);
	check_probe_repair_other_resend(1);
	check_held_ack_after_probe();
	check_resends_skip_lone_probe();
	check_long_path_probe();
	return test_result();
}
