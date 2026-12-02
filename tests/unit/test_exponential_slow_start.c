#include "utp_test.h"

// The MTU search floor: packets go out at their full size, and no MTU probe is sent.
enum { HEADER = 20, UDP_MTU = 576, DATA_SIZE = UDP_MTU - HEADER };

static struct test_conn open_connection(void)
{
	return test_connected(&test_ipv4, UDP_MTU, 0, 1000);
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
	uint16 const prior_ack = test_seq_of(test_sent);
	uint16 const oldest = (uint16)(prior_ack + 1);
	size_t const before = test_sent_count;
	test_expect(utp_write(c.s, test_data, FLIGHT * DATA_SIZE) == FLIGHT * DATA_SIZE &&
		test_sent_count == before + FLIGHT, "send a six-packet flight");
	if (sack_tail)
		test_conn_sack(&c, prior_ack, test_sack_bit(prior_ack, test_seq_of(test_sent)));

	probe_then_timeout(c.ctx);
	test_expect(test_seq_of(test_sent) == oldest, "the timeout resends the oldest packet");
	test_now_ms += 20;
	test_conn_ack(&c, oldest);
	test_expect(test_sent_count == before + FLIGHT + 4 && test_seq_of(test_sent) == (uint16)(oldest + 2),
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
static uint16 repeat_timeout(struct test_conn *c, uint64 *sent_ms)
{
	uint16 const prior_ack = test_seq_of(test_sent);
	uint16 const last = (uint16)(prior_ack + REPEAT_FLIGHT);
	*sent_ms = test_now_ms;
	test_expect(utp_write(c->s, test_data, REPEAT_FLIGHT * DATA_SIZE) == REPEAT_FLIGHT * DATA_SIZE &&
		test_seq_of(test_sent) == last, "repeat: send a %d-packet flight", REPEAT_FLIGHT);
	probe_then_timeout(c->ctx);
	test_now_ms += 20;
	test_conn_sack(c, prior_ack, test_sack_bit(prior_ack, (uint16)(prior_ack + 33)));
	probe_then_timeout(c->ctx);
	return prior_ack;
}

// A selective ACK between two timeouts of one flight clears retransmit_count.
// The second timeout still keeps the ssthresh of the first: half the flight.
static void check_repeat_timeout_keeps_ssthresh(void)
{
	enum { FLIGHT = REPEAT_FLIGHT };
	struct test_conn c = open_grown(FLIGHT);
	uint64 sent_ms;
	uint16 const prior_ack = repeat_timeout(&c, &sent_ms);
	uint16 const last = (uint16)(prior_ack + FLIGHT);
	test_expect(test_seq_of(test_sent) == (uint16)(prior_ack + 1), "repeat: a second timeout resends the oldest packet");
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
		test_expect(round == 0 || now <= sent || now - sent < 3000 + 1352,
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
	// The tail loss probe settles the MTU probe as lost for its size, and resends it; then two
	// timeouts of that resend.
	expire(c.ctx, 3);
	test_expect(test_seq_of(test_sent) == c.probe, "probe: the timeouts resend the probe");
	expect_linear_growth(&c, "probe");
	utp_destroy(c.ctx);
}

// While the peer's window is closed no tail loss probe goes, and the timeout settles the MTU
// probe itself. Lost for its size, the probe is not marked timed out, so the timeout of its
// resend is the first of that packet, and sets ssthresh.
static void check_probe_timeout_in_closed_window(void)
{
	struct test_conn c = lone_probe("closed");
	c.peer_ack = (uint16)(c.probe - 1);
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
	uint16 const first = (uint16)(test_seq_of(test_sent) + 1);
	uint64 const sent_ms = test_now_ms;
	test_expect(utp_write(c.s, test_data, FLIGHT * DATA_SIZE) == FLIGHT * DATA_SIZE,
		"spurious: send a 16-packet flight");
	uint16 const last = test_seq_of(test_sent);

	size_t const before = test_sent_count;
	probe_then_timeout(c.ctx);
	test_expect(test_sent_count == before + 2 && test_seq_of(test_sent) == first,
		"spurious: the timeout resends the oldest packet");

	// Too soon to answer the resend: the peer's reply_micro is its delay since the original.
	test_now_ms += 1;
	c.peer_ack = last;
	struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	ack.reply_micro = (uint32)((test_now_ms - sent_ms) * 1000);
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
static long ack_round(struct test_conn *c, size_t packets, uint64 rtt_ms, uint32 delay_us)
{
	(void)utp_write(c->s, test_data, packets * DATA_SIZE);
	test_now_ms += rtt_ms;
	c->peer_ack = test_seq_of(test_sent);
	struct test_pkt ack = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	ack.reply_micro = delay_us;
	test_receive_pkt(c->ctx, c->peer, &ack);
	return test_max_window;
}

enum { FILL = sizeof test_data / DATA_SIZE }; // packets in one test_data write

// Slow start ends once the delay passes a quarter of the target (100 ms by default). libutp's
// delay is the lowest of its last three samples, and at most the round trip, so the rounds with
// delay take 60 ms. 40 ms ends slow start, though under the 90% of the target that used to.
static void check_delay_exit(void)
{
	for (int queued = 0; queued < 2; ++queued) {
		uint32 const delay_us = queued ? 41000 : 21000;
		struct test_conn c = test_connected(&test_ipv4, UDP_MTU, 20, 1000);
		for (int round = 0; round < 2; ++round)
			(void)ack_round(&c, FILL, 20, 1000);
		long before = 0, after = 0;
		for (int round = 0; round < 3; ++round) {
			before = after;
			after = ack_round(&c, FILL, 60, delay_us);
		}
		if (queued)
			test_expect(after - before <= 3000, "delay: 40 ms ends slow start, window %ld to %ld",
				before, after);
		else
			test_expect(after > before + before / 2, "delay: 20 ms keeps slow start, window %ld to %ld",
				before, after);
		utp_destroy(c.ctx);
	}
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
	uint16 const last = test_seq_of(test_sent);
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
	uint64 sent_ms;
	uint16 const oldest = (uint16)(repeat_timeout(&c, &sent_ms) + 1);

	size_t const before = test_sent_count;
	test_now_ms += 1;
	c.peer_ack = oldest;
	struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	ack.reply_micro = (uint32)((test_now_ms - sent_ms) * 1000);
	test_receive_pkt(c.ctx, c.peer, &ack);
	// An undo would count the packets the timeouts marked lost as in flight again: none resent.
	test_expect(test_sent_count > before && test_seq_of(test_sent_nth(before)->head) == (uint16)(oldest + 1),
		"not undone: the ACK resends the next lost packets (sent %zu)", test_sent_count - before);
	utp_destroy(c.ctx);
}

// On a two-way connection, the peer's DATA can ACK ours and open the window. The resends that
// go out then carry an ack_nr that already counts that DATA: a peer whose RACK reads a DATA
// packet's ack_nr would take a stale one as a loss.
static void check_flush_acks_incoming_data(void)
{
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, 20, 1000);
	test_conn_grow(&c, 2);
	uint16 first;
	size_t const flight = test_conn_fill(&c, &first);
	probe_then_timeout(c.ctx);

	// The peer's DATA acks the oldest packet: the window doubles, and the next ones go out again.
	size_t const before = test_sent_count;
	test_now_ms += 20;
	c.peer_ack = first;
	struct test_pkt data = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq);
	data.data = test_data;
	data.len = 10;
	test_receive_pkt(c.ctx, c.peer, &data);
	// The fast timeout-retry resends the next packet while the ACK is handled, before the DATA.
	// flush_packets() resends the rest, the last one here.
	test_expect(flight > 3 && test_sent_count > before + 1 && test_type_of(test_sent) == TEST_ST_DATA &&
		test_seq_of(test_sent) == (uint16)(first + test_sent_count - before) && test_ack_of(test_sent) == c.peer_seq,
		"two-way: a flushed resend acks the peer's DATA (ack_nr %u, the DATA is %u)",
		test_ack_of(test_sent), c.peer_seq);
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
	uint16 const last_ack = test_seq_of(test_sent);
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
		test_seq_of(test_sent) == (uint16)(last_ack + 3),
		"reopening the receive window flushes queued work without a new ACK");

	utp_destroy(c.ctx);
	check_timeout_flush(0);
	check_timeout_flush(1);
	check_idle_keeps_ssthresh();
	check_repeat_timeout_keeps_ssthresh();
	check_repeat_timeout_not_undone();
	check_timeout_after_probe_timeout();
	check_probe_timeout_in_closed_window();
	check_spurious_timeout_keeps_ssthresh();
	check_delay_exit();
	check_app_limited();
	check_one_ack_doubles_at_most();
	check_flush_acks_incoming_data();
	return test_result();
}
