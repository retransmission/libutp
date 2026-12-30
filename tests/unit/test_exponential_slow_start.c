#include "utp_test.h"

#include <stdlib.h>
#include <string.h>

// The MTU search floor: packets go out at their full size, and no MTU probe is sent.
enum { HEADER = 20, UDP_MTU = 576, DATA_SIZE = UDP_MTU - HEADER };

static struct test_conn open_connection(void)
{
	return test_connected(&test_ipv4, UDP_MTU, 0, 1000);
}

static struct test_conn accept_connection(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, 0x2000, 300);
	test_udp_mtu = UDP_MTU;
	test_send_str(&c, TEST_ST_DATA, c.peer_seq++, "hello");
	utp_issue_deferred_acks(c.ctx);
	return c;
}

// Check every 100 ms, as often as utp_check_timeouts() runs (TIMEOUT_CHECK_INTERVAL), until
// `expiries` timers have each resent the oldest packet.
static void expire(utp_context *ctx, size_t expiries)
{
	size_t const before = test_sent_count;
	for (int check = 0; check < 100 && test_sent_count < before + expiries; ++check) {
		test_now_ms += 100;
		utp_check_timeouts(ctx);
	}
	test_expect(test_sent_count == before + expiries, "%zu expiries resend the oldest packet (sent %zu)",
		expiries, test_sent_count - before);
}

// The first expiry sends a tail loss probe, two round trips after the last ACK; the timeout
// comes one RTO later.
static void probe_then_timeout(utp_context *ctx)
{
	expire(ctx, 2);
}

static void check_timeout_flush(int sack_tail)
{
	enum { FLIGHT = 6 };
	struct test_conn c = open_connection();

	for (size_t flight = 1; flight <= 4; flight *= 2) {
		test_expect(utp_write(c.s, test_data, flight * DATA_SIZE) == (ssize_t)(flight * DATA_SIZE),
			"grow the send window to fit the timeout test");
		test_now_ms += 20;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	uint16_t const prior_ack = test_seq_of(test_sent);
	uint16_t const oldest = (uint16_t)(prior_ack + 1);
	size_t const before = test_sent_count;
	test_expect(utp_write(c.s, test_data, FLIGHT * DATA_SIZE) == FLIGHT * DATA_SIZE &&
		test_sent_count == before + FLIGHT, "send a six-packet flight");
	if (sack_tail)
		test_conn_sack(&c, prior_ack, test_sack_bit(prior_ack, test_seq_of(test_sent)));

	probe_then_timeout(c.ctx);
	test_expect(test_seq_of(test_sent) == oldest, "the timeout resends the oldest packet");
	test_now_ms += 20;
	test_conn_ack(&c, oldest);
	test_expect(test_sent_count == before + FLIGHT + 4 && test_seq_of(test_sent) == (uint16_t)(oldest + 2),
		"ACK flushes two retransmissions with %s tail", sack_tail ? "a selectively acknowledged" : "an outstanding");

	utp_destroy(c.ctx);
}

static void check_idle_keeps_ssthresh(void)
{
	struct test_conn c = open_connection();

	for (size_t flight = 1; flight <= 8; flight *= 2) {
		test_expect(utp_write(c.s, test_data, flight * DATA_SIZE) == (ssize_t)(flight * DATA_SIZE),
			"grow the send window before idling");
		test_now_ms += 20;
		test_conn_ack(&c, test_seq_of(test_sent));
	}

	// Idle with nothing in flight. Each RTO doubles, and each one decays the
	// window until it is one packet; the timeouts after that find it there.
	for (unsigned i = 0; i < 10; ++i) {
		test_now_ms += 1000u << (i + 1);
		utp_check_timeouts(c.ctx);
	}

	for (size_t flight = 1; flight <= 8; flight *= 2) {
		size_t const before = test_sent_count;
		ssize_t written = utp_write(c.s, test_data, flight * DATA_SIZE);
		test_expect(written == (ssize_t)(flight * DATA_SIZE) && test_sent_count == before + flight,
			"idle: slow start after idle sends a full %zu-packet flight (sent %zu)",
			flight, test_sent_count - before);
		test_now_ms += 20;
		test_conn_ack(&c, test_seq_of(test_sent));
	}

	utp_destroy(c.ctx);
}

// A connection whose flight doubled each round trip up to `largest` packets, each flight ACKed.
static struct test_conn open_grown(size_t largest)
{
	struct test_conn c = open_connection();
	for (size_t flight = 1; flight <= largest; flight *= 2) {
		test_expect(utp_write(c.s, test_data, flight * DATA_SIZE) == (ssize_t)(flight * DATA_SIZE),
			"grow the send window to %zu packets", flight);
		test_now_ms += 20;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	return c;
}

// Large enough that half of it, the ssthresh a timeout sets, is past where LEDBAT's 3000 bytes a
// round trip keep up with doubling the window: 556-byte packets, the IPv4 MTU floor's.
enum { REPEAT_FLIGHT = 64 };

// A flight of REPEAT_FLIGHT packets times out twice, with a selective ACK in between of the
// farthest packet one reports on (32 bits). The SACK clears retransmit_count, so a probe goes before the second timeout too.
// Returns the ACK before the flight; `sent_ms` is when the flight went out.
static uint16_t repeat_timeout(struct test_conn *c, uint64_t *sent_ms)
{
	uint16_t const prior_ack = test_seq_of(test_sent);
	uint16_t const last = (uint16_t)(prior_ack + REPEAT_FLIGHT);
	*sent_ms = test_now_ms;
	test_expect(utp_write(c->s, test_data, REPEAT_FLIGHT * DATA_SIZE) == REPEAT_FLIGHT * DATA_SIZE &&
		test_seq_of(test_sent) == last, "repeat: send a %d-packet flight", REPEAT_FLIGHT);
	probe_then_timeout(c->ctx);
	test_now_ms += 20;
	test_conn_sack(c, prior_ack, test_sack_bit(prior_ack, (uint16_t)(prior_ack + 33)));
	probe_then_timeout(c->ctx);
	return prior_ack;
}

// A selective ACK between two timeouts of one flight clears retransmit_count.
// The second timeout still keeps the ssthresh of the first: half the flight.
static void check_repeat_timeout_keeps_ssthresh(void)
{
	enum { FLIGHT = REPEAT_FLIGHT };
	struct test_conn c = open_grown(FLIGHT);
	uint64_t sent_ms;
	uint16_t const prior_ack = repeat_timeout(&c, &sent_ms);
	uint16_t const last = (uint16_t)(prior_ack + FLIGHT);
	test_expect(test_seq_of(test_sent) == (uint16_t)(prior_ack + 1), "repeat: a second timeout resends the oldest packet");
	test_now_ms += 20;
	test_conn_ack(&c, last);

	// From the one packet the timeout left, slow start doubles the window each round trip up to
	// half the flight. Had the second timeout cut ssthresh to two packets, LEDBAT's 3000 bytes a
	// round trip would fall behind.
	for (size_t sent = 1; sent < FLIGHT / 2;) {
		size_t const before = test_sent_count;
		(void)utp_write(c.s, test_data, FLIGHT * DATA_SIZE);
		size_t const now = test_sent_count - before;
		size_t const want = 2 * sent < FLIGHT / 2 ? 2 * sent : FLIGHT / 2;
		test_expect(now >= want, "repeat: slow start doubles the flight to at least %zu packets (sent %zu)",
			want, now);
		if (now <= sent) break;
		sent = now;
		test_now_ms += 20;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	utp_destroy(c.ctx);
}

// An accepted connection has no round trip sample for its first data, and the round trip is past
// the 1 s initial timeout. The timeout shows no loss, so slow start goes on after it: past ssthresh
// the window would grow by at most 3000 bytes a round trip. For IPv6, UDP_MTU (576) is below the
// 1232-byte IPv6 floor, exercising mtu_reset() shrinking mtu.floor on the first write.
static void check_timeout_before_first_sample(const struct test_peer *peer)
{
	enum { RTT = 1500, ROUNDS = 4 };
	struct test_conn c = accept_connection(peer);
	uint16_t first;
	size_t const n = test_conn_fill(&c, &first);
	expire(c.ctx, 1);
	test_expect(test_seq_of(test_sent) == first,
		"no sample %s: the timeout resends the first data", peer->name);
	test_now_ms += RTT - 1000;
	test_conn_ack(&c, (uint16_t)(first + n - 1));

	long const before = test_conn_round_trip(&c, RTT, 1000);
	long window = 0;
	for (int i = 0; i < ROUNDS; i++) window = test_conn_round_trip(&c, RTT, 1000);
	test_expect(window > before + ROUNDS * 3000,
		"no sample %s: slow start grows the window from %ld to %ld in %d round trips",
		peer->name, before, window, ROUNDS);
	utp_destroy(c.ctx);
}

// A timeout before the first RTT sample does not set ssthresh and must not mark the oldest packet
// timed out: once a SACK gives an RTT sample, a later timeout of that packet still cuts ssthresh.
static void check_later_timeout_after_first_sample(void)
{
	enum { ROUNDS = 6 };
	struct test_conn c = accept_connection(&test_ipv4);
	uint16_t first;
	size_t const n = test_conn_fill(&c, &first);
	test_expect(n == 4, "post-sample timeout: 4 packets in initial flight (%zu)", n);
	expire(c.ctx, 1);
	test_now_ms += 200;
	// SACK packets 1..3 so got_rtt becomes true while packet 0 stays oldest.
	test_conn_sack(&c, (uint16_t)(first - 1), 0x7);
	uint32_t rtt = 0;
	test_expect(utp_get_rtt(c.s, &rtt) == 0, "post-sample timeout: SACK gives an RTT sample");
	(void)utp_write(c.s, test_data, DATA_SIZE);
	uint16_t const last = test_seq_of(test_sent);
	// Tail loss probe, then a post-sample timeout of packet 0: sets ssthresh to 2 packets.
	probe_then_timeout(c.ctx);
	test_now_ms += 20;
	test_conn_ack(&c, last);

	long window = 0;
	for (int i = 0; i < ROUNDS; i++) window = test_conn_round_trip(&c, 20, 1000);
	// Past a 2-packet ssthresh, LEDBAT adds at most 3000 bytes per round trip.
	test_expect(window <= 2 * DATA_SIZE + ROUNDS * 3000 + DATA_SIZE,
		"post-sample timeout: linear growth after ssthresh cut (%ld bytes)", window);
	utp_destroy(c.ctx);
}

// A clock or arrival timestamp behind time_sent gives no RTT sample, so congestion control stays
// paused until a valid sample arrives and the window cannot grow past the initial window without
// one.
static void check_clock_back_no_growth(void)
{
	enum { ROUNDS = 4 };
	struct test_conn c = accept_connection(&test_ipv4);
	test_now_ms = 5000;
	for (int i = 0; i < ROUNDS; i++) {
		uint16_t first;
		size_t const n = test_conn_fill(&c, &first);
		test_expect(n == 4, "clock back: round %d stays at initial 4-packet window (%zu)", i, n);
		test_received_us = (test_now_ms - 1) * 1000;
		test_conn_ack(&c, (uint16_t)(first + n - 1));
		test_received_us = 0;
		test_now_ms += 20;
	}
	uint32_t rtt = 0;
	test_expect(utp_get_rtt(c.s, &rtt) == -1, "clock back: still no RTT sample");
	utp_destroy(c.ctx);
}

// A repeat timeout before the first RTT sample (retransmit_count > 0) must not clobber the Eifel
// spurious-timeout undo state armed on the first timeout after a non-SACK fast resend.
static void check_pre_sample_repeat_timeout_keeps_undo(void)
{
	struct test_conn c = accept_connection(&test_ipv4);
	uint16_t first;
	size_t const n = test_conn_fill(&c, &first);
	test_expect(n == 4, "pre-sample undo: 4 packets sent (%zu)", n);
	uint64_t const orig_ms = test_now_ms;
	test_now_ms += 20;
	for (int i = 0; i < 3; i++) test_conn_ack(&c, (uint16_t)(first - 1));
	test_expect(test_seq_of(test_sent) == first, "pre-sample undo: 3 dupACKs resend packet 0");
	uint32_t const cuts_before = utp_get_stats(c.s)->loss_cuts;
	// Two timeouts of the same delay spike before any ACK arrives.
	expire(c.ctx, 2);
	test_expect(utp_get_stats(c.s)->loss_cuts == cuts_before + 1,
		"pre-sample undo: timeout recorded a loss cut");
	// Delayed ACK echoing the original packet 0 (before the fast resend) must still undo it.
	test_now_ms += 1;
	c.peer_ack = first;
	struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	ack.reply_micro = (uint32_t)((test_now_ms - orig_ms) * 1000);
	test_receive_pkt(c.ctx, c.peer, &ack);
	test_expect(utp_get_stats(c.s)->loss_cuts == cuts_before,
		"pre-sample undo: delayed ACK still undoes the timeout (%u cuts, want %u)",
		utp_get_stats(c.s)->loss_cuts, cuts_before);
	utp_destroy(c.ctx);
}

// A connection whose MTU probe is the only packet in flight. The peer's window holds two packets,
// too few for a probe and the packets after it: the probe goes as the oldest packet, alone
// (mtu_probe_size_wanted()). Slow start goes on.
static struct test_conn lone_probe(const char *what)
{
	struct test_conn c = test_connected(&test_ipv4, 1352, 20, 1000);
	test_dontfrag_len = 0;
	for (int round = 0; round < 10 && test_dontfrag_len == 0; ++round) {
		test_now_ms += 20;
		c.peer_ack = test_seq_of(test_sent);
		struct test_pkt narrow = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
		narrow.window = 2 * DATA_SIZE;
		test_receive_pkt(c.ctx, c.peer, &narrow);
		(void)utp_write(c.s, test_data, DATA_SIZE);
	}
	c.probe = test_seq_of(test_dontfrag);
	test_expect(test_dontfrag_len != 0 && test_seq_of(test_sent) == c.probe,
		"%s: the MTU probe is the only packet in flight", what);
	return c;
}

// Past ssthresh, congestion avoidance adds at most MAX_CWND_INCREASE_BYTES_PER_RTT (3000 bytes)
// per round trip, and slow start would double the window. Count bytes: acked MTU probes raise the
// packet size on the way, up to the 1352-byte route.
static void expect_linear_growth(struct test_conn *c, const char *what)
{
	size_t sent = 0;
	for (int round = 0; round < 4; ++round) {
		size_t const before = test_sent_bytes;
		test_now_ms += 20;
		test_conn_ack(c, test_seq_of(test_sent));
		(void)utp_write(c->s, test_data, sizeof test_data);
		size_t const now = test_sent_bytes - before;
		test_expect(now > 0 && (round == 0 || now <= sent || now - sent < 3000 + 1352),
			"%s: the window grows linearly after the timeout (%zu, then %zu bytes)", what, sent, now);
		sent = now;
	}
}

// An MTU probe's timeout is not congestion and leaves ssthresh. A real timeout
// of the resent probe, before any ACK, sets it: the next slow start ends at two
// packets.
static void check_timeout_after_probe_timeout(void)
{
	struct test_conn c = lone_probe("probe");
	// The first timeout settles the MTU probe as lost for its size, and resends it; then two
	// timeouts of that resend.
	expire(c.ctx, 3);
	test_expect(test_seq_of(test_sent) == c.probe, "probe: the timeouts resend the probe");
	expect_linear_growth(&c, "probe");
	utp_destroy(c.ctx);
}

// The timeout settles the MTU probe as lost for its size and resends it unpadded: that resend
// is no response to congestion. The timeout after it is the first congestion resend. The probe
// was not resent before it, so an ACK echoing the unpadded resend can't tell a delay spike from
// a real loss: the cut stays.
static void check_probe_resend_timeout_kept(void)
{
	struct test_conn c = lone_probe("kept");
	expire(c.ctx, 1);
	uint64_t const unpadded_ms = test_now_ms;
	uint32_t const cuts = utp_get_stats(c.s)->loss_cuts;
	expire(c.ctx, 1);
	test_expect(utp_get_stats(c.s)->loss_cuts == cuts + 1, "kept: the timeout cuts the window");
	test_now_ms += 1;
	c.peer_ack = c.probe;
	struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	ack.reply_micro = (uint32_t)((test_now_ms - unpadded_ms) * 1000);
	test_receive_pkt(c.ctx, c.peer, &ack);
	test_expect(utp_get_stats(c.s)->loss_cuts == cuts + 1, "kept: an ACK of the unpadded resend keeps the cut (%u cuts, %u before)",
		utp_get_stats(c.s)->loss_cuts, cuts);
	utp_destroy(c.ctx);
}

// As above, but a packet after the probe goes out, and its selective ACK lets a tail loss probe
// resend the probe once more before the timeout. An ACK echoing a copy sent before that resend
// shows the timeout was spurious: the undo takes back its cut.
static void check_probe_resend_timeout_undone(void)
{
	struct test_conn c = lone_probe("undo");
	expire(c.ctx, 1);
	uint64_t const unpadded_ms = test_now_ms;
	uint32_t const cuts = utp_get_stats(c.s)->loss_cuts;
	// Open the peer's window for the packet after the probe.
	c.peer_ack = (uint16_t)(c.probe - 1);
	struct test_pkt wide = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	test_receive_pkt(c.ctx, c.peer, &wide);
	size_t const before = test_sent_count;
	(void)utp_write(c.s, test_data, DATA_SIZE);
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == (uint16_t)(c.probe + 1),
		"undo: the packet after the probe goes out");
	test_now_ms += 20;
	test_conn_sack(&c, c.peer_ack, test_sack_bit(c.peer_ack, (uint16_t)(c.probe + 1)));
	expire(c.ctx, 1);
	test_expect(test_seq_of(test_sent) == c.probe && utp_get_stats(c.s)->loss_cuts == cuts,
		"undo: the tail loss probe resends the probe, without a cut");
	expire(c.ctx, 1);
	test_expect(test_seq_of(test_sent) == c.probe && utp_get_stats(c.s)->loss_cuts == cuts + 1,
		"undo: the timeout resends the probe and cuts the window");
	test_now_ms += 1;
	c.peer_ack = (uint16_t)(c.probe + 1);
	struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	ack.reply_micro = (uint32_t)((test_now_ms - unpadded_ms) * 1000);
	test_receive_pkt(c.ctx, c.peer, &ack);
	test_expect(utp_get_stats(c.s)->loss_cuts == cuts, "undo: an ACK of the unpadded resend takes the cut back (%u cuts, %u before)",
		utp_get_stats(c.s)->loss_cuts, cuts);
	utp_destroy(c.ctx);
}

// While the peer's window is closed no tail loss probe goes, and the timeout settles the MTU
// probe itself. Lost for its size, the probe is not marked timed out, so the timeout of its
// resend is the first of that packet, and sets ssthresh.
static void check_probe_timeout_in_closed_window(void)
{
	struct test_conn c = lone_probe("closed");
	c.peer_ack = (uint16_t)(c.probe - 1);
	struct test_pkt closed = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	closed.window = 0;
	test_receive_pkt(c.ctx, c.peer, &closed);
	// The probe's timeout, then the timeout of its resend.
	expire(c.ctx, 2);
	test_expect(test_seq_of(test_sent) == c.probe && test_last_mtu("PROBE-TIMEOUT").seen,
		"closed: the timeout settles the MTU probe, and the timeouts resend it");
	expect_linear_growth(&c, "closed");
	utp_destroy(c.ctx);
}

// A timeout that the first ACK shows was spurious restores the state it replaced: ssthresh
// too, or the next slow start ends at half of the flight that never was lost.
static void check_spurious_timeout_keeps_ssthresh(void)
{
	enum { FLIGHT = 16 };
	struct test_conn c = open_grown(FLIGHT);
	uint16_t const first = (uint16_t)(test_seq_of(test_sent) + 1);
	uint64_t const sent_ms = test_now_ms;
	test_expect(utp_write(c.s, test_data, FLIGHT * DATA_SIZE) == FLIGHT * DATA_SIZE,
		"spurious: send a 16-packet flight");
	uint16_t const last = test_seq_of(test_sent);

	size_t const before = test_sent_count;
	probe_then_timeout(c.ctx);
	test_expect(test_sent_count == before + 2 && test_seq_of(test_sent) == first,
		"spurious: the timeout resends the oldest packet");

	// Too soon to answer the resend: the peer's reply_micro is its delay since the original.
	test_now_ms += 1;
	c.peer_ack = last;
	struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	ack.reply_micro = (uint32_t)((test_now_ms - sent_ms) * 1000);
	test_receive_pkt(c.ctx, c.peer, &ack);

	// The undo restores the 16-packet window, and this ACK doubles it. With ssthresh still cut
	// to 8 packets, slow start would end here and the window would grow by 3000 bytes a round.
	size_t sent = FLIGHT; // the restored window
	for (int round = 0; round < 2; ++round) {
		size_t const before_round = test_sent_count;
		(void)utp_write(c.s, test_data, sizeof test_data);
		size_t const now = test_sent_count - before_round;
		test_expect(now >= 2 * sent, "spurious: slow start goes on, doubling the flight (%zu, then %zu packets)",
			sent, now);
		sent = now;
		test_now_ms += 20;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	utp_destroy(c.ctx);
}

// Write up to `packets`, and `rtt_ms` later ACK all that went out, the peer measuring a delay of
// `delay_us`. Returns max_window after the ACK.
static long ack_round(struct test_conn *c, size_t packets, uint64_t rtt_ms, uint32_t delay_us)
{
	(void)utp_write(c->s, test_data, packets * DATA_SIZE);
	test_now_ms += rtt_ms;
	test_conn_state(c, test_seq_of(test_sent), 0, delay_us);
	return test_max_window;
}

enum { FILL = sizeof test_data / DATA_SIZE }; // packets in one test_data write

// Slow start ends once the delay passes three quarters of the target (100 ms by default). libutp's
// delay is the lowest of its last three samples, and at most the round trip, so the rounds with
// delay take 100 ms.
static void check_delay_exit(void)
{
	enum { BASE_DELAY_US = 1000, LONGEST_US = 75000 };
	for (int over = 0; over < 2; ++over) {
		struct test_conn c = test_connected(&test_ipv4, UDP_MTU, 20, 1000);
		for (int round = 0; round < 2; ++round)
			(void)ack_round(&c, FILL, 20, BASE_DELAY_US);
		long before = 0, after = 0;
		for (int round = 0; round < 3; ++round) {
			before = after;
			after = ack_round(&c, FILL, 100, BASE_DELAY_US + LONGEST_US + over);
		}
		if (over)
			test_expect(after - before <= 3000,
				"delay: over 75 ms ends slow start, window %ld to %ld", before, after);
		else
			test_expect(after > before + before / 2,
				"delay: 75 ms keeps slow start, window %ld to %ld", before, after);
		utp_destroy(c.ctx);
	}
}

// The delay ends slow start, and then the connection idles until its window is one packet. The next
// slow start ends at the window that the first one reached.
static void check_delay_exit_sets_ssthresh(void)
{
	enum { LONG_DELAY_US = 81000 };
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, 20, 1000);
	for (int round = 0; round < 3; ++round)
		(void)ack_round(&c, FILL, 20, 1000);
	for (int round = 0; round < 3; ++round) // the third is the first that libutp counts as long
		(void)ack_round(&c, FILL, 100, LONG_DELAY_US);
	long const reached = test_max_window;
	// Each timeout takes a third off. The first that finds one packet restarts slow start.
	for (int i = 0; i < 30; ++i) {
		test_now_ms += 1000u << (i < 9 ? i + 1 : 9);
		utp_check_timeouts(c.ctx);
	}
	long before = ack_round(&c, FILL, 20, 1000), window = before;
	test_expect(before <= DATA_SIZE + 3000,
		"delay exit: idle leaves one packet, %ld after its ACK", before);
	for (int round = 0; round < 12; ++round) {
		before = window;
		window = ack_round(&c, FILL, 20, 1000);
		if (window < 2 * before - DATA_SIZE) break;
	}
	test_expect(window >= reached && window <= reached + 3000,
		"delay exit: slow start ends at %ld, and again at %ld", reached, window);
	utp_destroy(c.ctx);
}

// Slow start keeps doubling the window below the longest target that an application can want.
static void check_huge_target(void)
{
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, 20, 1000);
	int const target_us = 1000 * 1000 * 1000;
	test_expect(utp_setsockopt(c.s, UTP_TARGET_DELAY, target_us) == 0, "huge target: set it");
	long window = ack_round(&c, FILL, 20, 1000);
	for (int round = 0; round < 3; ++round) {
		long const before = window;
		window = ack_round(&c, FILL, 20, 1000);
		test_expect(window >= 2 * before - DATA_SIZE,
			"huge target: slow start doubles the window, %ld to %ld", before, window);
	}
	utp_destroy(c.ctx);
}

// A delay over the target ends slow start, and the ACK that ends it applies LEDBAT's cut too.
static void check_delay_exit_cuts(void)
{
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, 20, 1000);
	long window = 0;
	for (int round = 0; round < 2; ++round)
		window = ack_round(&c, FILL, 20, 1000);
	long before = window;
	for (int round = 0; round < 4; ++round) {
		before = window;
		window = ack_round(&c, FILL, 200, 150000);
		if (window <= before) break; // slow start ended
	}
	test_expect(window < before, "delay over the target: the ACK that ends slow start cuts the window %ld to %ld",
		before, window);
	utp_destroy(c.ctx);
}

// Slow start grows the window only while at least half of it is in flight: a sender that keeps
// fewer packets out (the application, or the peer's window, holds it back) does not open a window
// the path was never tested at. LEDBAT still adds its share of 3000 bytes a round trip.
static void check_app_limited(void)
{
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, 20, 1000);
	long window = 0;
	for (int round = 0; round < 4; ++round)
		window = ack_round(&c, FILL, 20, 1000);
	for (int round = 0; round < 3; ++round) {
		long const before = window;
		window = ack_round(&c, 3, 20, 1000);
		test_expect(window - before < DATA_SIZE,
			"app-limited: 3 packets in flight grow the window %ld to %ld, by less than a packet",
			before, window);
	}
	utp_destroy(c.ctx);
}

// The peer acks a full flight in three parts, and the application writes nothing in between, as
// when it reads a batch of ACKs before it writes. Each part is in flight at its ACK, so the window
// still doubles over the round trip, also on a path whose round trip rounds to 0 ms.
static void check_batched_acks(uint64_t rtt_us)
{
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, rtt_us / 1000, 1000);
	long before = 0;
	for (int round = 0; round < 3; ++round) {
		(void)utp_write(c.s, test_data, FILL * DATA_SIZE);
		test_advance_us(rtt_us);
		test_conn_ack(&c, test_seq_of(test_sent));
		before = test_max_window;
	}
	uint16_t first;
	size_t const n = test_conn_fill(&c, &first);
	test_advance_us(rtt_us);
	for (size_t part = 1; part <= 3; ++part)
		test_conn_ack(&c, (uint16_t)(first + n * part / 3 - 1));
	test_expect(test_max_window >= 2 * before - DATA_SIZE,
		"batched ACKs, %llu us round trip: %zu packets acked in 3 parts grow the window %ld to %ld",
		(unsigned long long)rtt_us, n, before, test_max_window);
	utp_destroy(c.ctx);
}

// One ACK at most doubles the window. After a timeout the window is one packet, and an ACK of the
// whole flight sent under the old window must not reopen all of it at once.
static void check_one_ack_doubles_at_most(void)
{
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, 20, 1000);
	for (int round = 0; round < 4; ++round)
		(void)ack_round(&c, FILL, 20, 1000);
	size_t const before = test_sent_count;
	(void)utp_write(c.s, test_data, FILL * DATA_SIZE);
	size_t const flight = test_sent_count - before;
	uint16_t const last = test_seq_of(test_sent);
	probe_then_timeout(c.ctx);
	// A round trip after the resend, so no undo: the timeout stands. Slow start at most doubles
	// the one packet; LEDBAT's MAX_CWND_INCREASE_BYTES_PER_RTT (3000 bytes) can add more, and
	// the larger counts. Without the limit, the ACK would add the whole flight.
	test_now_ms += 20;
	c.peer_ack = last;
	struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	ack.reply_micro = 1000;
	test_receive_pkt(c.ctx, c.peer, &ack);
	long const window = test_max_window;
	test_expect(flight > 4 && window > 0 && window <= DATA_SIZE + 3000,
		"one ACK of a %zu-packet flight after a timeout: window %ld, at most one packet + 3000 bytes",
		flight, window);
	utp_destroy(c.ctx);
}

// A selective ACK between two timeouts of one flight clears retransmit_count. The second timeout
// is still a repeat, and not judged again: an ACK after it that echoes the original, sent before
// the first timeout, does not undo it.
static void check_repeat_timeout_not_undone(void)
{
	struct test_conn c = open_grown(REPEAT_FLIGHT);
	uint64_t sent_ms;
	uint16_t const oldest = (uint16_t)(repeat_timeout(&c, &sent_ms) + 1);

	size_t const before = test_sent_count;
	test_now_ms += 1;
	c.peer_ack = oldest;
	struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	ack.reply_micro = (uint32_t)((test_now_ms - sent_ms) * 1000);
	test_receive_pkt(c.ctx, c.peer, &ack);
	// An undo would count the packets the timeouts marked lost as in flight again: none resent.
	test_expect(test_sent_count > before && test_seq_of(test_sent_nth(before)->head) == (uint16_t)(oldest + 1),
		"not undone: the ACK resends the next lost packets (sent %zu)", test_sent_count - before);
	utp_destroy(c.ctx);
}

// Since `from`, packets of `type` sent, and how many of them ack less than `ack_nr`.
static size_t sent_of_type(size_t from, int type, uint16_t ack_nr, size_t *stale)
{
	size_t n = 0;
	*stale = 0;
	for (size_t i = from; i < test_sent_count; i++) {
		const uint8_t *h = test_sent_nth(i)->head;
		if (test_type_of(h) != type) continue;
		n++;
		*stale += test_ack_of(h) != ack_nr;
	}
	return n;
}

// A flight times out, and the ACK of its oldest packet comes. The next packet of the flight then
// times out too: that timeout halves ssthresh again, to half of the little still in flight, so
// the window after it grows by LEDBAT's 3000 bytes a round trip, not by doubling. IPv6 packets at
// the 1232-byte floor tell the two apart within a few round trips.
static void check_later_timeout_cuts_again(void)
{
	enum { PACKET = 1232 - HEADER, ROUNDS = 6 };
	struct test_conn c = test_connected(&test_ipv6, 1232, 20, 1000);
	for (int round = 0; round < ROUNDS; ++round)
		(void)test_conn_round_trip(&c, 20, 1000);
	uint16_t first;
	size_t const n = test_conn_fill(&c, &first);
	probe_then_timeout(c.ctx);
	test_now_ms += 20;
	test_conn_ack(&c, first);
	probe_then_timeout(c.ctx);
	test_now_ms += 20;
	test_conn_ack(&c, (uint16_t)(first + n - 1));
	long window = 0;
	for (int round = 0; round < ROUNDS; ++round)
		window = test_conn_round_trip(&c, 20, 1000);
	test_expect(window < 24 * PACKET, "later timeout: %d round trips after it, window %ld (under %d)", ROUNDS,
		window, 24 * PACKET);
	utp_destroy(c.ctx);
}

// The peer's DATA acks the oldest packet of a timed-out flight. Returns how many packets went out
// before it.
static size_t receive_acking_data(struct test_conn *c, uint16_t first, uint16_t seq)
{
	size_t const before = test_sent_count;
	test_now_ms += 20;
	c->peer_ack = first;
	struct test_pkt data = test_conn_pkt(c, TEST_ST_DATA, seq);
	data.data = test_data;
	data.len = 10;
	test_receive_pkt(c->ctx, c->peer, &data);
	utp_issue_deferred_acks(c->ctx);
	return before;
}

// A flight that timed out; `first` is its oldest packet.
static struct test_conn timed_out_flight(uint16_t *first)
{
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, 20, 1000);
	test_conn_grow(&c, 2);
	(void)test_conn_fill(&c, first);
	probe_then_timeout(c.ctx);
	return c;
}

// The resends that DATA lets out carry its ACK: no ST_STATE follows them. A peer whose RACK reads
// a DATA packet's ack_nr would take a stale one as a loss.
static void check_no_extra_state(void)
{
	uint16_t first;
	struct test_conn c = timed_out_flight(&first);
	size_t stale;
	size_t const before = receive_acking_data(&c, first, c.peer_seq);
	size_t const states = sent_of_type(before, TEST_ST_STATE, c.peer_seq, &stale);
	size_t const resends = sent_of_type(before, TEST_ST_DATA, c.peer_seq, &stale);
	test_expect(states == 0 && resends > 1 && stale == 0,
		"two-way: %zu of %zu resends do not ack the peer's DATA, %zu ST_STATE", stale, resends, states);
	utp_destroy(c.ctx);
}

// Six packets are lost before a timeout, and a selective ACK resends four of them at once. The next
// one acks those four and resends a later hole: the oldest packet goes too, past a closed window.
static void check_oldest_resend_past_window(void)
{
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, 20, 1000);
	test_conn_grow(&c, 3);
	uint16_t first;
	(void)test_conn_fill(&c, &first);
	test_peer_window = 0;
	test_conn_sack(&c, (uint16_t)(first - 1), 0xE0); // holds first + 6 to + 8
	probe_then_timeout(c.ctx);
	size_t const before = test_sent_count;
	test_conn_sack(&c, (uint16_t)(first + 3), 0xEE); // and first + 10 to + 12
	int oldest = 0;
	for (size_t i = before; i < test_sent_count; i++)
		oldest += test_seq_of(test_sent_nth(i)->head) == (uint16_t)(first + 4);
	test_expect(oldest == 1 && test_sent_count == before + 2,
		"closed window: the oldest packet is resent %d times (%zu sent)", oldest, test_sent_count - before);
	utp_destroy(c.ctx);
}

// The peer's DATA past a gap, one packet of the peer's still missing: libutp holds it.
static void receive_past_gap(struct test_conn *c)
{
	struct test_pkt later = test_conn_pkt(c, TEST_ST_DATA, (uint16_t)(c->peer_seq + 2));
	later.data = test_data;
	later.len = 10;
	test_receive_pkt(c->ctx, c->peer, &later);
	utp_issue_deferred_acks(c->ctx);
}

// The same with a packet of the peer's still missing: an ST_STATE still goes, for its selective ACK.
static void check_state_for_sack(void)
{
	uint16_t first;
	struct test_conn c = timed_out_flight(&first);
	receive_past_gap(&c);
	size_t stale;
	size_t const before = receive_acking_data(&c, first, c.peer_seq);
	test_expect(sent_of_type(before, TEST_ST_STATE, c.peer_seq, &stale) == 1,
		"two-way: a gap past the peer's DATA still gets an ST_STATE");
	utp_destroy(c.ctx);
}

static int writable_writes;

static uint64_t write_when_writable(utp_callback_arguments *a)
{
	if (a->state == UTP_STATE_WRITABLE && utp_write(a->socket, test_data, DATA_SIZE) > 0)
		writable_writes++;
	return 0;
}

// The peer's DATA acks a full window. The write in the writable callback it brings goes out after
// ack_nr counts that DATA.
static void check_writable_after_ack_nr(void)
{
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, 20, 1000);
	test_conn_grow(&c, 2);
	uint16_t first;
	(void)test_conn_fill(&c, &first);
	utp_set_callback(c.ctx, UTP_ON_STATE_CHANGE, write_when_writable);
	size_t stale;
	size_t const before = receive_acking_data(&c, first, c.peer_seq);
	size_t const n = sent_of_type(before, TEST_ST_DATA, c.peer_seq, &stale);
	test_expect(writable_writes != 0 && n > 0 && stale == 0,
		"two-way: %zu of %zu DATA the writable callback writes ack a stale ack_nr", stale, n);
	utp_destroy(c.ctx);
}

// The peer's DATA past a gap is held; then its DATA before the gap acks our full window. The DATA
// the writable callback writes carries no selective ACK: an ST_STATE still goes out with it.
static void check_sack_after_writable(void)
{
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, 20, 1000);
	test_conn_grow(&c, 2);
	uint16_t first;
	(void)test_conn_fill(&c, &first);
	uint16_t const last = test_seq_of(test_sent);
	utp_set_callback(c.ctx, UTP_ON_STATE_CHANGE, write_when_writable);
	receive_past_gap(&c);
	writable_writes = 0;
	size_t stale;
	size_t const before = receive_acking_data(&c, last, c.peer_seq);
	size_t const states = sent_of_type(before, TEST_ST_STATE, c.peer_seq, &stale);
	test_expect(writable_writes != 0 && states == 1,
		"two-way: a gap past the peer's DATA gets an ST_STATE after %d writable write(s): %zu",
		writable_writes, states);
	utp_destroy(c.ctx);
}

// The ACK of an in-order DATA packet rides on what the flush after it sends. When that is only an
// MTU probe, which the path may drop for its size, an ST_STATE carries the ACK as well.
static void check_probe_keeps_ack(void)
{
	struct test_conn c = test_connected(&test_ipv4, 1452, 20, 1000);
	// Grow the window to 2224..3099 bytes, short of the room a probe and the packets after it need.
	for (int round = 0; round < 10 && test_max_window < 2224; ++round) {
		(void)utp_write(c.s, test_data, test_max_window < DATA_SIZE ? DATA_SIZE : (size_t)test_max_window);
		test_now_ms += 20;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	test_expect(test_max_window >= 2224 && test_max_window < 3100, "probe keeps ACK: window %ld",
		test_max_window);
	(void)utp_write(c.s, test_data, 300);
	test_now_ms += 20;
	test_conn_ack(&c, test_seq_of(test_sent));
	// Fill the window with full packets, and queue one more that it has no room for.
	(void)utp_write(c.s, test_data, (size_t)test_max_window / DATA_SIZE * DATA_SIZE);
	uint16_t const last = test_seq_of(test_sent);
	for (int i = 0; i < DATA_SIZE; i++) (void)utp_write(c.s, test_data, 1);
	// The peer's DATA acks all but our last packet: the queued one goes out, as the probe.
	test_now_ms += 20;
	size_t const before = test_sent_count;
	c.peer_ack = (uint16_t)(last - 1);
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq);
	p.data = (const uint8_t *)"request";
	p.len = 7;
	test_receive_pkt(c.ctx, c.peer, &p);
	utp_issue_deferred_acks(c.ctx);
	int probes = 0, states = 0;
	for (size_t i = before; i < test_sent_count; i++) {
		const struct test_sent_packet *h = test_sent_nth(i);
		if (test_ack_of(h->head) != c.peer_seq) continue;
		probes += (h->flags & UTP_UDP_DONTFRAG) != 0;
		states += test_type_of(h->head) == TEST_ST_STATE;
	}
	test_expect(probes == 1 && states == 1,
		"the ACK of DATA goes out on %d probe(s) and %d ST_STATE(s)", probes, states);
	utp_destroy(c.ctx);
}

// A probe re-schedules any scheduled ACK, and while packets are held past a hole, send_data()
// leaves the ACK scheduled for its selective ACK: an ST_STATE with it follows. With `closing`
// too, while utp_close()'s FIN waits behind the DATA in flight.
static void check_probe_leaves_carried_ack(int closing)
{
	// a probe of the binary search in flight, all before it acked: each probe below is acked
	// in turn, so the next full packet is as long as the probe was
	struct test_conn c = test_probe_out(&test_ipv4, 1452, 1000);
	size_t full = test_dontfrag_len - TEST_HEADER;
	(void)test_ack_old_packets(&c);
	size_t probes = test_dontfrag_count;
	test_expect(utp_write(c.s, test_data, full) == (ssize_t)full && test_dontfrag_count == probes + 1,
		"probe leaves ACK: a probe is in flight");
	uint16_t const probe = test_seq_of(test_sent);

	// The peer's DATA past a hole is held and schedules an ACK.
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_DATA, (uint16_t)(c.peer_seq + 1));
	p.data = (const uint8_t *)"held";
	p.len = 4;
	test_receive_pkt(c.ctx, c.peer, &p);
	size_t before = test_sent_count;
	test_expect(utp_write(c.s, test_data, full) == (ssize_t)full && test_sent_count == before + 1
		&& test_dontfrag_count == probes + 1 && test_type_of(test_sent) == TEST_ST_DATA && test_sent[1] == 0,
		"probe leaves ACK: DATA behind the probe is no probe, and has no selective ACK");

	// The peer's STATE acks the probe, so the next DATA is the next probe.
	full = test_dontfrag_len - TEST_HEADER;
	test_now_ms += 10;
	test_conn_ack(&c, probe);
	probes = test_dontfrag_count;
	before = test_sent_count;
	test_expect(utp_write(c.s, test_data, full) == (ssize_t)full && test_sent_count == before + 1
		&& test_dontfrag_count == probes + 1, "probe leaves ACK: the next DATA is a probe");

	before = test_sent_count;
	if (closing) {
		utp_close(c.s);
		test_expect(test_sent_count == before, "probe leaves ACK: the FIN waits behind the DATA in flight");
	}
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_STATE && test_sent[1] == 1,
		"probe leaves ACK: an ST_STATE with the selective ACK (%zu sent)", test_sent_count - before);
	utp_destroy(c.ctx);
}

// A 100-byte write, lost, then 6 round trips of full writes; returns the packets they send. With
// `held`, the peer's window holds less than a packet: the write waits, and an RTO sends it first.
static size_t flights_after_lost_write(int held)
{
	struct test_conn c = test_connected(&test_ipv6, 1232, 20, 1000);
	if (held) {
		test_peer_window = 606;
		test_now_ms += 20;
		test_conn_ack(&c, c.peer_ack);
	}
	size_t const before = test_sent_count;
	test_expect(utp_write(c.s, test_data, 100) == 100 && test_sent_count == before + !held,
		"first send: the write %s", held ? "waits" : "goes at once");
	// held: an RTO sends it, the next resends it. At once: the tail loss probe, then an RTO.
	expire(c.ctx, 2);
	test_peer_window = 1 << 20;
	test_now_ms += 20;
	test_conn_ack(&c, test_seq_of(test_sent));
	size_t const after_loss = test_sent_count;
	for (int round = 0; round < 6; ++round) {
		(void)utp_write(c.s, test_data, sizeof test_data);
		test_now_ms += 20;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	size_t const sent = test_sent_count - after_loss;
	utp_destroy(c.ctx);
	return sent;
}

// An RTO that sends a packet for the first time had no copy of it in flight to resend. When that
// copy is lost too, the next RTO is the packet's first resend, and sets ssthresh as for any loss.
static void check_first_send_by_timeout(void)
{
	size_t const at_once = flights_after_lost_write(0);
	size_t const held = flights_after_lost_write(1);
	test_expect(held == at_once, "first send: after the loss, %zu packets in 6 round trips (%zu when sent at once)",
		held, at_once);
}

static long logged_cur_window = -1;

static uint64_t read_cur_window(utp_callback_arguments *a)
{
	const char *window = strstr((const char *)a->buf, " cur_window:");
	if (window != NULL) logged_cur_window = strtol(window + strlen(" cur_window:"), NULL, 10);
	return 0;
}

// The congestion controller runs after the ACK is handled: an ACK of the whole flight logs no
// bytes in flight.
static void check_logged_cur_window(void)
{
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, 20, 1000);
	test_conn_grow(&c, 3);
	uint16_t first;
	size_t const n = test_conn_fill(&c, &first);
	utp_set_callback(c.ctx, UTP_LOG, read_cur_window);
	test_now_ms += 20;
	test_conn_ack(&c, test_seq_of(test_sent));
	test_expect(n > 1 && logged_cur_window == 0,
		"an ACK of all %zu packets in flight logs cur_window %ld", n, logged_cur_window);
	utp_destroy(c.ctx);
}

// A connection that opens with small writes (a BitTorrent handshake) keeps slow start held: too
// little is in flight. It sends no MTU probe: the probe would go alone, padded, and the writes
// after it wait until it is acked, or for the timeout when the path drops it.
static void check_small_writes_send_no_probe(void)
{
	struct test_conn c = test_connected(&test_ipv6, 1452, 20, 1000);
	for (int round = 0; round < 5; ++round) {
		for (int w = 0; w < 5; ++w)
			(void)utp_write(c.s, test_data, 68);
		test_now_ms += 20;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	test_expect(test_dontfrag_count == 0, "small writes: %zu MTU probes in 5 round trips of 5 68-byte writes",
		test_dontfrag_count);
	utp_destroy(c.ctx);
}

// A connection whose context had UTP_SNDBUF set before the socket was created.
static struct test_conn open_with_sndbuf(int sndbuf)
{
	struct test_conn c;
	memset(&c, 0, sizeof c);
	c.ctx = test_context(UDP_MTU);
	test_set_random(c.ctx, 999);
	test_expect(utp_context_set_option(c.ctx, UTP_SNDBUF, sndbuf) == 0,
		"sndbuf %d: set the context's UTP_SNDBUF", sndbuf);
	c.peer = &test_ipv4;
	c.s = test_connect(c.ctx, c.peer);
	c.conn_id = test_conn_id_of(test_sent);
	c.peer_seq = 100;
	test_conn_ack(&c, test_seq_of(test_sent));
	return c;
}

// A UTP_SNDBUF raised on the socket does not leave slow start to end at the old size: the
// flight goes on doubling up to the new one, and send_buffer() caps it there.
static void check_raised_sndbuf(void)
{
	enum { SNDBUF = 8, RAISED = 8 * SNDBUF }; // packets
	struct test_conn c = open_with_sndbuf(SNDBUF * DATA_SIZE);

	test_conn_grow(&c, 4); // to a window of SNDBUF packets
	test_expect(utp_setsockopt(c.s, UTP_SNDBUF, RAISED * DATA_SIZE) == 0,
		"raised sndbuf: raise the socket's UTP_SNDBUF");

	uint16_t first;
	for (size_t want = SNDBUF; want <= RAISED; want *= 2) {
		size_t const now = test_conn_fill(&c, &first);
		test_expect(now == want, "raised sndbuf: a flight of %zu packets (sent %zu)", want, now);
		test_now_ms += 10;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	size_t const capped = test_conn_fill(&c, &first);
	test_expect(capped == RAISED, "raised sndbuf: window stays capped at %d packets (sent %zu)",
		RAISED, capped);
	utp_destroy(c.ctx);
}

// A delay exit at the UTP_SNDBUF cap records ssthresh at the clamped window, not above it:
// raising UTP_SNDBUF grows linearly, and after an idle restart 1-packet ACKs still end slow
// start upon reaching the cap.
static void check_raised_sndbuf_after_delay(void)
{
	enum { SNDBUF = 32, RAISED = 2 * SNDBUF }; // packets
	struct test_conn c = open_with_sndbuf(SNDBUF * DATA_SIZE);

	test_conn_grow(&c, 5); // to a window of SNDBUF packets
	for (int round = 0; round < 3; ++round)
		(void)test_conn_round_trip(&c, 100, 81000); // 80 ms queueing delay (> 3/4 of target)

	// Idle long enough to restart slow start while keeping ssthresh.
	for (unsigned i = 0; i < 10; ++i) {
		test_now_ms += 1000u << (i + 1);
		utp_check_timeouts(c.ctx);
	}
	// Rebuild to 24 packets (still in slow start below SNDBUF), then ACK that flight one packet
	// at a time so slow start crosses and exits at SNDBUF on 1-packet ACKs.
	test_conn_grow(&c, 3);
	uint16_t first;
	size_t const n = test_conn_fill(&c, &first);
	test_expect(n == 24, "delay at sndbuf: rebuilt flight of 24 packets below %d (sent %zu)",
		SNDBUF, n);
	test_now_ms += 20;
	for (size_t i = 0; i < n; ++i)
		test_conn_ack(&c, (uint16_t)(first + i));

	// One brief idle decay drops max_window to 2/3 of SNDBUF without restarting slow start;
	// because slow start exited at SNDBUF, the next round grows linearly, not back to SNDBUF.
	test_now_ms += 1000;
	utp_check_timeouts(c.ctx);
	size_t const after_idle = test_conn_fill(&c, &first);
	test_now_ms += 20;
	test_conn_ack(&c, test_seq_of(test_sent));
	size_t const recovered = test_conn_fill(&c, &first);
	test_expect(after_idle < SNDBUF && recovered > after_idle && recovered < SNDBUF,
		"delay at sndbuf: brief idle grows linearly (%zu to %zu packets, below %d)",
		after_idle, recovered, SNDBUF);
	test_now_ms += 20;
	test_conn_ack(&c, test_seq_of(test_sent));

	// Raising UTP_SNDBUF after a delay exit still grows linearly, not by doubling.
	test_expect(utp_setsockopt(c.s, UTP_SNDBUF, RAISED * DATA_SIZE) == 0,
		"delay at sndbuf: raise UTP_SNDBUF");
	size_t const before_raise = test_conn_fill(&c, &first);
	test_now_ms += 20;
	test_conn_ack(&c, test_seq_of(test_sent));
	size_t const after_raise = test_conn_fill(&c, &first);
	test_expect(after_raise > before_raise && after_raise - before_raise <= 3000 / DATA_SIZE + 1,
		"delay at sndbuf: raising UTP_SNDBUF grows linearly (%zu to %zu packets)",
		before_raise, after_raise);
	utp_destroy(c.ctx);
}

// A delay exit on the first ACK when UTP_SNDBUF is below initial_window() clamps ssthresh to
// send_buffer() instead of recording the unclamped initial window.
static void check_small_sndbuf_delay_exit(void)
{
	struct test_conn c = open_with_sndbuf(DATA_SIZE);

	// Fill CUR_DELAY_SIZE (3) samples above 3/4 of target before the first data ACK.
	for (int i = 0; i < 3; ++i) {
		struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
		p.reply_micro = 81000;
		test_receive_pkt(c.ctx, c.peer, &p);
	}
	long const first_win = ack_round(&c, 1, 100, 81000);
	test_expect(first_win == DATA_SIZE,
		"small sndbuf delay: first ACK clamps window to 1 packet (window %ld)", first_win);

	// One timeout at max_window == packet_size restarts slow start with
	// ssthresh = max(ssthresh, 2 pkts) and ages last_maxed_out_window past 1 s.
	test_now_ms += 2000;
	utp_check_timeouts(c.ctx);
	test_expect(utp_setsockopt(c.s, UTP_SNDBUF, 16 * DATA_SIZE) == 0,
		"small sndbuf delay: raise UTP_SNDBUF");

	// Round 1 doubles 1 -> 2 packets (hitting ssthresh = 2 packets and ending slow start);
	// round 2 must stay at 2 packets instead of doubling toward initial_window() (4 packets).
	long const recovered = ack_round(&c, 1, 20, 1000);
	test_expect(recovered == 2 * DATA_SIZE,
		"small sndbuf delay: recovery doubles to 2 packets (window %ld)", recovered);

	size_t const before = test_sent_count;
	long const after = ack_round(&c, 2, 20, 1000);
	test_expect(test_sent_count == before + 2 && after == 2 * DATA_SIZE,
		"small sndbuf delay: slow start ended at 2 packets (sent %zu, window %ld)",
		test_sent_count - before, after);
	utp_destroy(c.ctx);
}

// Lowering UTP_SNDBUF temporarily below a finite ssthresh does not end slow start when
// unclamped growth reaches ssthresh: raising it back still doubles up to ssthresh.
static void check_lowered_sndbuf_keeps_slow_start(void)
{
	enum { FLIGHT = 64, LOWERED = 20 }; // packets; timeout sets ssthresh = 32 packets
	struct test_conn c = open_grown(FLIGHT);
	test_expect(utp_write(c.s, test_data, FLIGHT * DATA_SIZE) == FLIGHT * DATA_SIZE,
		"lowered sndbuf: send %d packets", FLIGHT);
	uint16_t const last = test_seq_of(test_sent);
	probe_then_timeout(c.ctx);
	test_now_ms += 20;
	test_conn_ack(&c, last);

	test_expect(utp_setsockopt(c.s, UTP_SNDBUF, LOWERED * DATA_SIZE) == 0,
		"lowered sndbuf: lower UTP_SNDBUF below ssthresh");
	// Grow past LOWERED: at 20 packets, unclamped growth reaches ssthresh (32 packets) before
	// send_buffer() clamps max_window back to 20.
	test_conn_grow(&c, 4);
	test_expect(utp_setsockopt(c.s, UTP_SNDBUF, FLIGHT * DATA_SIZE) == 0,
		"lowered sndbuf: raise UTP_SNDBUF back");

	uint16_t first;
	size_t const capped = test_conn_fill(&c, &first);
	test_expect(capped == LOWERED, "lowered sndbuf: flight at lowered cap is %d (sent %zu)",
		LOWERED, capped);
	test_now_ms += 20;
	test_conn_ack(&c, test_seq_of(test_sent));
	size_t const next = test_conn_fill(&c, &first);
	test_expect(next == FLIGHT / 2,
		"lowered sndbuf: slow start still reaches ssthresh %d (sent %zu)", FLIGHT / 2, next);
	utp_destroy(c.ctx);
}

// After a brief idle decay at the UTP_SNDBUF cap, an app-limited burst does not grow the
// window from the stale pre-idle peak, while full flights double back to UTP_SNDBUF.
static void check_idle_at_sndbuf(void)
{
	enum { SNDBUF = 32 }; // packets
	struct test_conn c = open_with_sndbuf(SNDBUF * DATA_SIZE);

	test_conn_grow(&c, 5); // to SNDBUF packets
	// Two idle timeouts decay max_window: 17792 -> 11861 -> 7907 (14 packets).
	for (int i = 0; i < 2; ++i) {
		test_now_ms += 1000;
		utp_check_timeouts(c.ctx);
	}

	// An app-limited burst (< half the decayed window) must not grow max_window.
	long const expected = (SNDBUF * DATA_SIZE) * 2 / 3 * 2 / 3;
	long const after_burst = ack_round(&c, 4, 20, 1000);
	test_expect(after_burst == expected,
		"idle at sndbuf: app-limited burst keeps decayed window %ld (got %ld)",
		expected, after_burst);

	// Full flights double back to SNDBUF in two round trips (14 -> 28 -> 32 packets).
	uint16_t first;
	size_t const first_full = test_conn_fill(&c, &first);
	test_now_ms += 20;
	test_conn_ack(&c, test_seq_of(test_sent));
	size_t const doubled = test_conn_fill(&c, &first);
	test_expect(doubled == 2 * first_full,
		"idle at sndbuf: full flight doubles %zu to %zu packets", first_full, doubled);
	test_now_ms += 20;
	test_conn_ack(&c, test_seq_of(test_sent));
	size_t const capped = test_conn_fill(&c, &first);
	test_expect(capped == SNDBUF,
		"idle at sndbuf: second flight reaches UTP_SNDBUF %d (sent %zu)", SNDBUF, capped);
	utp_destroy(c.ctx);
}

int main(void)
{
	struct test_conn c = open_connection();

	for (size_t flight = 1; flight <= 16; flight *= 2) {
		size_t const before = test_sent_count;
		ssize_t written = utp_write(c.s, test_data, flight * DATA_SIZE);
		test_expect(written == (ssize_t)(flight * DATA_SIZE) && test_sent_count == before + flight,
			"slow start sends a full %zu-packet flight (sent %zu)", flight, test_sent_count - before);
		test_now_ms += 20;
		test_conn_ack(&c, test_seq_of(test_sent));
	}

	// Leave a full third packet queued behind two in flight. The peer's
	// window admits each partial write, but lacks one byte for the packet.
	uint16_t const last_ack = test_seq_of(test_sent);
	c.peer_ack = last_ack;
	struct test_pkt narrow = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	narrow.window = 3 * DATA_SIZE - 1;
	test_receive_pkt(c.ctx, c.peer, &narrow);
	size_t const before = test_sent_count;
	test_expect(utp_write(c.s, test_data, 2 * DATA_SIZE) == 2 * DATA_SIZE &&
		test_sent_count == before + 2, "send two packets in the limited receive window");
	test_expect(utp_write(c.s, test_data, 1) == 1 &&
		utp_write(c.s, test_data, DATA_SIZE - 1) == DATA_SIZE - 1 &&
		test_sent_count == before + 2, "queue a full third packet until the window opens");

	test_conn_ack(&c, last_ack);
	test_expect(test_sent_count == before + 3 && test_sent_len == UDP_MTU &&
		test_seq_of(test_sent) == (uint16_t)(last_ack + 3),
		"reopening the receive window flushes queued work without a new ACK");

	utp_destroy(c.ctx);
	check_timeout_flush(0);
	check_timeout_flush(1);
	check_idle_keeps_ssthresh();
	check_repeat_timeout_keeps_ssthresh();
	check_repeat_timeout_not_undone();
	check_timeout_before_first_sample(&test_ipv4);
	check_timeout_before_first_sample(&test_ipv6);
	check_later_timeout_after_first_sample();
	check_clock_back_no_growth();
	check_pre_sample_repeat_timeout_keeps_undo();
	check_timeout_after_probe_timeout();
	check_probe_timeout_in_closed_window();
	check_probe_resend_timeout_kept();
	check_probe_resend_timeout_undone();
	check_spurious_timeout_keeps_ssthresh();
	check_raised_sndbuf();
	check_raised_sndbuf_after_delay();
	check_small_sndbuf_delay_exit();
	check_lowered_sndbuf_keeps_slow_start();
	check_idle_at_sndbuf();
	check_delay_exit();
	check_delay_exit_sets_ssthresh();
	check_huge_target();
	check_delay_exit_cuts();
	check_app_limited();
	check_batched_acks(20000);
	check_batched_acks(300);
	check_one_ack_doubles_at_most();
	check_no_extra_state();
	check_oldest_resend_past_window();
	check_later_timeout_cuts_again();
	check_state_for_sack();
	check_writable_after_ack_nr();
	check_sack_after_writable();
	check_first_send_by_timeout();
	check_logged_cur_window();
	check_small_writes_send_no_probe();
	check_probe_keeps_ack();
	check_probe_leaves_carried_ack(0);
	check_probe_leaves_carried_ack(1);
	return test_result();
}
