// Unit tests for the loss-cut congestion window floor in maybe_decay_win().
#include "utp_test.h"

enum {
	EXTRA_BYTES = 123, // less than a packet
	RTT_MS = 20,
	HIGH_RTT_MS = 350,
	HIGH_DELAY_US = 301000,
	SYN_SEQ = 0x2001
};

static size_t full_payload(const struct test_peer *peer)
{
	return (size_t)test_family_floor(peer) - TEST_HEADER;
}

static void receive_state(struct test_conn *c, uint16 ack_nr, uint32 sack, uint32 reply_micro)
{
	c->peer_ack = ack_nr;
	struct test_pkt p = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	p.reply_micro = reply_micro;
	p.sack = sack;
	p.sack_len = sack ? 4 : 0;
	test_receive_pkt(c->ctx, c->peer, &p);
}

// ACK up to `ack_nr` a round trip later, with a queuing delay that adds nothing to the window.
static void ack_high_delay(struct test_conn *c, uint16 ack_nr)
{
	test_now_ms += HIGH_RTT_MS;
	receive_state(c, ack_nr, 0, HIGH_DELAY_US);
}

static void expect_window(const struct test_conn *c, size_t want, const char *what)
{
	test_expect(test_max_window == (long)want, "%s %s: max_window %ld (want %zu)",
		what, c->peer->name, test_max_window, want);
}

static void expect_cuts(const struct test_conn *c, uint32 cuts, uint64 bytes, const char *what)
{
	utp_socket_stats const *st = utp_get_stats(c->s);
	test_expect(st->loss_cuts == cuts && st->loss_cut_bytes == bytes,
		"%s %s: %u loss cuts, %llu bytes (want %u, %llu)", what, c->peer->name,
		st->loss_cuts, (unsigned long long)st->loss_cut_bytes, cuts, (unsigned long long)bytes);
}

// `wait_ms` from now, three duplicate ACKs show that `lost`, the oldest packet in flight, is lost.
static void lose_by_dupacks(struct test_conn *c, uint16 lost, uint64 wait_ms, uint32 reply_micro, const char *what)
{
	test_now_ms += wait_ms;
	size_t const before = test_sent_count;
	for (int i = 0; i < 3; ++i)
		receive_state(c, (uint16)(lost - 1), 0, reply_micro);
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == lost,
		"%s %s: duplicate ACKs resend the lost packet", what, c->peer->name);
}

static void set_sndbuf(struct test_conn *c, size_t bytes)
{
	test_expect(utp_setsockopt(c->s, UTP_SNDBUF, (int)bytes) == 0, "set UTP_SNDBUF to %zu", bytes);
}

// Set UTP_SNDBUF to `sndbuf`; the ACK of `ack_nr` then clamps max_window to it.
static void clamp_window(struct test_conn *c, size_t sndbuf, uint16 ack_nr, size_t want, const char *what)
{
	set_sndbuf(c, sndbuf);
	ack_high_delay(c, ack_nr);
	expect_window(c, want, what);
}

// With nothing in flight, a window of `packets` full packets and less than one more sends them all
// at once, without an RTO. Returns the seq_nr of the last.
static uint16 expect_full_packets(struct test_conn *c, size_t packets, const char *what)
{
	size_t const payload = full_payload(c->peer);
	size_t const before = test_sent_count;
	ssize_t const written = utp_write(c->s, test_data, packets * payload);
	test_expect(written == (ssize_t)(packets * payload) && test_sent_count == before + packets
		&& test_type_of(test_sent) == TEST_ST_DATA && test_sent_len == payload + TEST_HEADER,
		"%s %s: immediately sends %zu full packets (%zd bytes written, %zu packets, the last of %zu bytes)",
		what, c->peer->name, packets, written, test_sent_count - before, test_sent_len);
	test_expect(utp_write(c->s, test_data, payload) == 0,
		"%s %s: the window holds no more than %zu full packets", what, c->peer->name, packets);
	return test_seq_of(test_sent);
}

// Grow the window in slow start, then shrink it with high queuing delay down
// to LEDBAT's 2-packet floor, leaving queuing delay above UTP_TARGET_DELAY.
static struct test_conn conn_at_delay_floor(const struct test_peer *peer)
{
	size_t const payload = full_payload(peer);
	struct test_conn c = test_connected(peer, payload + TEST_HEADER, RTT_MS, SYN_SEQ);
	test_conn_grow(&c, 4);
	test_expect(test_max_window >= (long)(8 * payload),
		"delay floor %s: grown max_window %ld >= %zu", peer->name, test_max_window, 8 * payload);

	for (int i = 0; i < 16 && test_max_window > (long)(2 * payload); ++i)
		(void)test_conn_round_trip(&c, HIGH_RTT_MS, HIGH_DELAY_US);

	expect_window(&c, 2 * payload, "delay floor");
	expect_cuts(&c, 0, 0, "delay floor");
	return c;
}

// A connection with high queuing delay, `in_flight` packets in flight and max_window clamped to
// `window`, less than 5 packets. Sets `acked` to the seq_nr of the last packet ACKed.
static struct test_conn conn_clamped(const struct test_peer *peer, size_t window, size_t in_flight,
	uint16 *acked, const char *what)
{
	size_t const payload = full_payload(peer);
	size_t const len = (in_flight + 1) * payload;
	struct test_conn c = test_connected(peer, payload + TEST_HEADER, RTT_MS, SYN_SEQ);
	test_conn_grow(&c, 4);
	for (int i = 0; i < 3; ++i)
		(void)test_conn_round_trip(&c, HIGH_RTT_MS, HIGH_DELAY_US);

	test_expect(utp_write(c.s, test_data, len) == (ssize_t)len, "%s %s: send %zu packets",
		what, peer->name, in_flight + 1);
	*acked = (uint16)(test_seq_of(test_sent) - in_flight);
	clamp_window(&c, window, *acked, window, what);
	set_sndbuf(&c, 8 * payload);
	return c;
}

// RACK finds the first of two packets lost, by the selective ACK of the second, at a window just
// above 2 packets: the cut stops at 2 packets, both writable once the flight drains.
static void check_rack_cuts_to_floor(const struct test_peer *peer)
{
	size_t const payload = full_payload(peer);
	uint16 acked;
	struct test_conn c = conn_clamped(peer, 2 * payload + EXTRA_BYTES, 0, &acked, "rack 2.x->2");

	test_expect(utp_write(c.s, test_data, payload) == (ssize_t)payload,
		"rack 2.x->2 %s: send first packet", peer->name);
	uint16 const first = test_seq_of(test_sent);
	// Space the second packet past RACK's quarter-RTT reorder window.
	test_now_ms += 100;
	test_expect(utp_write(c.s, test_data, payload) == (ssize_t)payload,
		"rack 2.x->2 %s: send second packet", peer->name);
	uint16 const second = test_seq_of(test_sent);
	test_expect(utp_write(c.s, test_data, payload) == 0,
		"rack 2.x->2 %s: the window is full", peer->name);
	int const writable_before = test_on_writable;

	test_now_ms += HIGH_RTT_MS;
	size_t const sent_before = test_sent_count;
	receive_state(&c, acked, test_sack_bit(acked, second), HIGH_DELAY_US);
	test_expect(test_sent_count == sent_before + 1 && test_seq_of(test_sent) == first,
		"rack 2.x->2 %s: resends the lost packet", peer->name);
	expect_window(&c, 2 * payload, "rack 2.x->2");
	expect_cuts(&c, 1, EXTRA_BYTES, "rack 2.x->2");
	test_expect(test_on_writable == writable_before + 1,
		"rack 2.x->2 %s: writable again, with one packet in flight", peer->name);

	ack_high_delay(&c, second);
	(void)expect_full_packets(&c, 2, "rack 2.x->2");
	utp_destroy(c.ctx);
}

// Two 3-dupack losses more than 100 ms apart at the 2-packet delay floor: neither cuts the window.
static void check_dupacks_at_delay_floor(const struct test_peer *peer)
{
	size_t const payload = full_payload(peer);
	struct test_conn c = conn_at_delay_floor(peer);

	for (int i = 0; i < 2; ++i) {
		uint16 const second = expect_full_packets(&c, 2, "dupack 2->2");
		lose_by_dupacks(&c, (uint16)(second - 1), HIGH_RTT_MS, HIGH_DELAY_US, "dupack 2->2");
		expect_cuts(&c, 0, 0, "dupack 2->2");
		ack_high_delay(&c, second);
		expect_window(&c, 2 * payload, "dupack 2->2 drained");
	}

	(void)expect_full_packets(&c, 2, "dupack 2->2 after");
	utp_destroy(c.ctx);
}

// Fresh connection starting at max_window == get_packet_size() with no prior
// loss cuts: a tail loss probe's repair of the first packet calls
// maybe_decay_win(), which ends slow start. The ACK then leaves the window at
// 1 packet instead of doubling it (LEDBAT adds nothing either: is_full() held
// back no write in the last second), and a full packet still goes out at once.
static void check_initial_window_tlp_loss(const struct test_peer *peer)
{
	size_t const payload = full_payload(peer);
	struct test_conn c = test_connected(peer, payload + TEST_HEADER, RTT_MS, SYN_SEQ);

	test_expect(utp_write(c.s, test_data, payload) == (ssize_t)payload,
		"initial 1-pkt %s: send first packet", peer->name);
	uint16 const first = test_seq_of(test_sent);

	// Advance past probe_timeout (2 * RTT_MS + 10 = 50 ms) while below MIN_RTO (250 ms)
	// so the tail loss probe fires cleanly before any RTO.
	size_t const before_probe = test_sent_count;
	test_now_ms += 100;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before_probe + 1 && test_seq_of(test_sent) == first,
		"initial 1-pkt %s: tail loss probe resends first packet", peer->name);

	test_now_ms += RTT_MS;
	test_conn_ack(&c, first);
	expect_window(&c, payload, "initial 1-pkt");
	expect_cuts(&c, 0, 0, "initial 1-pkt");

	(void)expect_full_packets(&c, 1, "initial 1-pkt");
	utp_destroy(c.ctx);
}

// A loss at the 1-packet window a timeout leaves cuts nothing, but still ends slow
// start and sets ssthresh to max_window.
static void check_loss_after_timeout_updates_cc_state(void)
{
	enum { JUMBO_MTU = 9000, JUMBO_PAYLOAD = JUMBO_MTU - TEST_HEADER };
	struct test_conn c = test_connected(&test_ipv4, JUMBO_MTU, RTT_MS, SYN_SEQ);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_now_ms += RTT_MS;
	test_conn_ack(&c, test_seq_of(test_sent));
	test_expect_mtu("jumbo ceiling", &test_ipv4, "DONE", JUMBO_MTU, JUMBO_MTU, JUMBO_MTU);

	test_expect(utp_write(c.s, test_data, JUMBO_PAYLOAD) == JUMBO_PAYLOAD,
		"cc state: send one jumbo packet before RTO");
	uint16 const rto_pkt = test_seq_of(test_sent);

	// TLP + RTO cuts max_window to JUMBO_PAYLOAD (8980) with slow_start = true, ssthresh = 2 * 8980.
	test_now_ms += 500;
	utp_check_timeouts(c.ctx);
	test_now_ms += 500;
	utp_check_timeouts(c.ctx);
	uint32 const cuts = utp_get_stats(c.s)->loss_cuts;
	uint64 const cut_bytes = utp_get_stats(c.s)->loss_cut_bytes;

	// ACK rto_pkt with reply_micro = 0 so apply_ccontrol() is skipped, draining
	// the flight while preserving max_window == JUMBO_PAYLOAD and slow_start == true.
	test_now_ms += RTT_MS;
	receive_state(&c, rto_pkt, 0, 0);

	// Send a fresh jumbo packet (requesting 2 packets so is_full() records
	// last_maxed_out_window) and lose it.
	test_expect(utp_write(c.s, test_data, 2 * JUMBO_PAYLOAD) == JUMBO_PAYLOAD,
		"cc state: send jumbo packet at 1-packet slow-start window");
	uint16 const floor_pkt = test_seq_of(test_sent);
	lose_by_dupacks(&c, floor_pkt, 150, 1000, "cc state 1->1");
	expect_cuts(&c, cuts, cut_bytes, "cc state 1->1");

	// ACK floor_pkt at 1 ms delay: with slow_start and ssthresh as the RTO left them, max_window
	// would double to 17960. The loss changed both, and either is enough: only LEDBAT grows
	// the window (<= 3000).
	test_now_ms += RTT_MS;
	test_conn_ack(&c, floor_pkt);
	test_expect(test_max_window > JUMBO_PAYLOAD && test_max_window <= JUMBO_PAYLOAD + 3000,
		"cc state: slow start ended at 1-packet window (max_window %ld, want in (%d, %d])",
		test_max_window, JUMBO_PAYLOAD, JUMBO_PAYLOAD + 3000);

	// With nothing in flight, decay back to JUMBO_PAYLOAD on the first idle timeout, then
	// enter the idle-restart branch on the second (it keeps ssthresh and sets slow_start = true):
	// ACKing 1 jumbo packet while last_maxed_out_window is >1 s old (0 LEDBAT gain)
	// doubles max_window unless ssthresh <= JUMBO_PAYLOAD.
	test_now_ms += 1100;
	utp_check_timeouts(c.ctx);
	test_now_ms += 600;
	utp_check_timeouts(c.ctx);
	test_expect(utp_write(c.s, test_data, JUMBO_PAYLOAD) == JUMBO_PAYLOAD,
		"cc state: send one jumbo packet after idle restart");
	test_now_ms += RTT_MS;
	test_conn_ack(&c, test_seq_of(test_sent));
	expect_window(&c, JUMBO_PAYLOAD, "cc state: ssthresh at 1-packet window");

	utp_destroy(c.ctx);
}

// A loss that cuts nothing still starts the MAX_WINDOW_DECAY limit: once the window has grown
// past 2 packets, another loss within 100 ms does not cut it.
static void check_uncut_loss_limits_next_cut(const struct test_peer *peer)
{
	size_t const payload = full_payload(peer);
	struct test_conn c = test_connected(peer, payload + TEST_HEADER, RTT_MS, SYN_SEQ);

	// Offer more than the window holds, so that LEDBAT grows it.
	test_expect(utp_write(c.s, test_data, 2 * payload) == (ssize_t)payload,
		"decay limit %s: fill the 1-packet window", peer->name);
	uint16 const first = test_seq_of(test_sent);
	lose_by_dupacks(&c, first, RTT_MS, 1000, "decay limit, first loss");
	test_now_ms += RTT_MS;
	test_conn_ack(&c, first);
	test_expect(test_max_window > (long)(2 * payload), "decay limit %s: max_window %ld grew past %zu",
		peer->name, test_max_window, 2 * payload);

	uint16 second;
	(void)test_conn_fill(&c, &second);
	lose_by_dupacks(&c, second, RTT_MS, 1000, "decay limit, second loss");
	expect_cuts(&c, 0, 0, "decay limit");
	utp_destroy(c.ctx);
}

// UTP_SNDBUF < get_packet_size(): apply_ccontrol() clamps max_window below
// get_packet_size(); a loss cut must neither grow max_window nor underflow
// loss_cut_bytes.
static void check_small_sndbuf(const struct test_peer *peer, size_t sndbuf, size_t expected_window)
{
	size_t const payload = full_payload(peer);
	struct test_conn c = conn_at_delay_floor(peer);

	// Put two packets in flight before lowering UTP_SNDBUF: ACKing the first
	// runs apply_ccontrol() and clamps max_window to max(sndbuf, MIN_WINDOW_SIZE)
	// while the second remains in flight to suffer a 3-dupack loss cut.
	test_expect(utp_write(c.s, test_data, 2 * payload) == (ssize_t)(2 * payload),
		"small sndbuf(%zu) %s: put two packets in flight", sndbuf, peer->name);
	uint16 const second = test_seq_of(test_sent);
	clamp_window(&c, sndbuf, (uint16)(second - 1), expected_window, "small sndbuf");
	lose_by_dupacks(&c, second, HIGH_RTT_MS, HIGH_DELAY_US, "small sndbuf");
	expect_cuts(&c, 0, 0, "small sndbuf");

	// Raise UTP_SNDBUF above get_packet_size() before ACKing `second` so
	// apply_ccontrol() logs the max_window that maybe_decay_win() left, unclamped.
	set_sndbuf(&c, 4 * payload);
	ack_high_delay(&c, second);
	expect_window(&c, expected_window, "small sndbuf after loss");

	utp_destroy(c.ctx);
}

// A loss that a 3-packet SACK shows in selective_ack() at a window of `packets` full packets and
// EXTRA_BYTES more, where half the window is below 2 packets: from above 2 packets it cuts to
// exactly 2, and from below it leaves the window alone.
static void check_three_sack_near_floor(const struct test_peer *peer, size_t packets)
{
	const char *const what = packets == 2 ? "3-sack 2.x" : "3-sack 1.x";
	size_t const payload = full_payload(peer);
	size_t const window = packets * payload + EXTRA_BYTES;
	size_t const cut = packets == 2 ? EXTRA_BYTES : 0;
	uint16 p0;
	struct test_conn c = conn_clamped(peer, window, 4, &p0, what);

	// SACK p2, p3, p4 so selective_ack() marks p1 lost.
	uint32 const sack = test_sack_bit(p0, (uint16)(p0 + 2))
		| test_sack_bit(p0, (uint16)(p0 + 3))
		| test_sack_bit(p0, (uint16)(p0 + 4));
	test_now_ms += HIGH_RTT_MS;
	size_t const sent_before = test_sent_count;
	receive_state(&c, p0, sack, HIGH_DELAY_US);
	test_expect(test_sent_count >= sent_before + 1
		&& test_seq_of(test_sent_nth(sent_before)->head) == (uint16)(p0 + 1),
		"%s %s: resends the lost packet", what, peer->name);
	expect_window(&c, window - cut, what);
	expect_cuts(&c, cut != 0, cut, what);

	ack_high_delay(&c, (uint16)(p0 + 4));
	(void)expect_full_packets(&c, packets, what);

	utp_destroy(c.ctx);
}

// Custom UTP_GET_UDP_MTU returning 24 (get_packet_size() == 4 < MIN_WINDOW_SIZE == 10):
// maybe_decay_win() neither drops max_window below MIN_WINDOW_SIZE when before >= 10
// nor grows max_window / underflows loss_cut_bytes when an RTO set before == 4 < 10.
static void check_tiny_mtu_min_window_floor(void)
{
	enum { TINY_MTU = 24, TINY_PAYLOAD = TINY_MTU - TEST_HEADER, MIN_WIN = 10 };
	struct test_conn c = test_connected(&test_ipv4, TINY_MTU, RTT_MS, SYN_SEQ);
	for (int i = 0; i < 3; ++i)
		(void)test_conn_round_trip(&c, HIGH_RTT_MS, HIGH_DELAY_US);

	test_expect(utp_write(c.s, test_data, 4 * TINY_PAYLOAD) == 4 * TINY_PAYLOAD,
		"tiny mtu: send 4 packets of 4 bytes");
	uint16 const p3 = test_seq_of(test_sent);
	uint16 const p0 = (uint16)(p3 - 3);

	// Clamp max_window to 16 (> MIN_WIN), restore UTP_SNDBUF, then lose p1 via 3 dupacks:
	// half the window and 2 packets are both 8 < MIN_WIN, so maybe_decay_win() must stop at MIN_WIN (10).
	clamp_window(&c, 16, p0, 16, "tiny mtu clamped");
	set_sndbuf(&c, 1000);
	lose_by_dupacks(&c, (uint16)(p0 + 1), HIGH_RTT_MS, HIGH_DELAY_US, "tiny mtu 16->10");
	expect_cuts(&c, 1, 6, "tiny mtu 16->10");

	// Another loss at max_window == MIN_WIN (10) leaves max_window at 10 without cutting.
	ack_high_delay(&c, p3);
	expect_window(&c, MIN_WIN, "tiny mtu drained at MIN_WIN");
	test_expect(utp_write(c.s, test_data, TINY_PAYLOAD) == TINY_PAYLOAD, "tiny mtu: send packet at MIN_WIN");
	uint16 const p4 = test_seq_of(test_sent);
	lose_by_dupacks(&c, p4, HIGH_RTT_MS, HIGH_DELAY_US, "tiny mtu at MIN_WIN");
	expect_cuts(&c, 1, 6, "tiny mtu at MIN_WIN");

	// TLP + RTO sets max_window = TINY_PAYLOAD (4 < MIN_WIN); drain with reply_micro = 0
	// so max_window stays 4, then lose a packet there.
	ack_high_delay(&c, p4);
	test_expect(utp_write(c.s, test_data, TINY_PAYLOAD) == TINY_PAYLOAD, "tiny mtu: send packet for RTO");
	uint16 const p5 = test_seq_of(test_sent);
	test_now_ms += 2000;
	utp_check_timeouts(c.ctx);
	test_now_ms += 2000;
	utp_check_timeouts(c.ctx);
	expect_cuts(&c, 2, 12, "tiny mtu RTO 10->4");
	test_now_ms += RTT_MS;
	receive_state(&c, p5, 0, 0);

	test_expect(utp_write(c.s, test_data, 2 * TINY_PAYLOAD) == TINY_PAYLOAD,
		"tiny mtu: RTO window holds 1 tiny packet (4 bytes)");
	uint16 const p6 = test_seq_of(test_sent);
	lose_by_dupacks(&c, p6, 150, 0, "tiny mtu at 4 bytes");
	expect_cuts(&c, 2, 12, "tiny mtu at 4 bytes");
	test_now_ms += RTT_MS;
	receive_state(&c, p6, 0, 0);
	test_expect(utp_write(c.s, test_data, 2 * TINY_PAYLOAD) == TINY_PAYLOAD,
		"tiny mtu: max_window stayed 4 bytes after loss cut (did not grow to MIN_WIN)");

	utp_destroy(c.ctx);
}

static void check_family(const struct test_peer *peer)
{
	check_rack_cuts_to_floor(peer);
	check_dupacks_at_delay_floor(peer);
	check_three_sack_near_floor(peer, 2);
	check_three_sack_near_floor(peer, 1);
	check_initial_window_tlp_loss(peer);
	check_uncut_loss_limits_next_cut(peer);
	check_small_sndbuf(peer, 200, 200);
	check_small_sndbuf(peer, 4, 10); // below MIN_WINDOW_SIZE (10)
}

int main(void)
{
	(void)test_each_family(check_family);
	check_loss_after_timeout_updates_cc_state();
	check_tiny_mtu_min_window_floor();
	return test_result();
}
