/*
 * A delay and a loss in one flight are one congestion: the loss takes the window to half of what it
 * was when the lost packet went out, not to half of what the delay has left of it. A window that
 * has grown since is halved from its new size.
 */
#include "utp_test.h"

enum {
	RTT_MS = 20,
	HIGH_RTT_MS = 150, // a round trip longer than any delay that a check reports
	DELAY_TARGET_US = 20000,
	LOW_DELAY_US = 1000,
	HIGH_DELAY_US = LOW_DELAY_US + 2 * DELAY_TARGET_US, // takes up to 3000 bytes per round trip
	SYN_SEQ = 0x3001
};

// A connection, and its window and statistics at the last mark().
struct flow {
	struct test_conn c;
	size_t payload; // of a full packet
	uint16_t last; // the highest seq_nr sent
	utp_socket_stats const *st;
	utp_socket_stats at;
	size_t window;
};

static void mark(struct flow *f)
{
	f->window = (size_t)test_max_window;
	f->at = *f->st;
}

static size_t delay_cut(const struct flow *f) { return (size_t)(f->st->delay_cut_bytes - f->at.delay_cut_bytes); }
static size_t loss_cut(const struct flow *f) { return (size_t)(f->st->loss_cut_bytes - f->at.loss_cut_bytes); }

// Since mark(), delay took `delay` bytes off the window, and `cuts` loss cuts took `loss`.
static void expect_cut(const struct flow *f, size_t delay, size_t loss, uint32_t cuts, const char *what)
{
	test_expect(delay_cut(f) == delay && loss_cut(f) == loss && f->st->loss_cuts - f->at.loss_cuts == cuts,
		"%s %s: from %zu bytes, delay takes %zu (want %zu), loss %zu in %u cuts (want %zu in %u)",
		what, f->c.peer->name, f->window, delay_cut(f), delay, loss_cut(f),
		f->st->loss_cuts - f->at.loss_cuts, loss, cuts);
}

// Since mark(), delay took `delay` bytes off the window, and one loss cut the rest of a halving.
static void expect_halved(const struct flow *f, size_t delay, const char *what)
{
	expect_cut(f, delay, f->window - f->window / 2 - delay, 1, what);
}

// The selective-ACK bits for `first` to `last`, in a STATE packet that acks up to `ack_nr`.
static uint64_t sack_bits(uint16_t ack_nr, uint16_t first, uint16_t last)
{
	uint64_t sack = 0;
	for (uint16_t seq = first; seq != (uint16_t)(last + 1); ++seq)
		sack |= (uint64_t)1 << (uint16_t)(seq - ack_nr - 2);
	return sack;
}

// ACK up to `ack_nr`, a round trip after the last packet went out.
static void receive_ack(struct flow *f, uint16_t ack_nr, uint32_t reply_micro)
{
	test_now_ms += HIGH_RTT_MS;
	test_conn_state(&f->c, ack_nr, 0, reply_micro);
}

// A selective ACK of the three packets after `lost` shows its loss.
static void receive_loss(struct flow *f, uint16_t lost, uint32_t reply_micro)
{
	uint16_t const acked = (uint16_t)(lost - 1);
	test_conn_state(&f->c, acked, sack_bits(acked, (uint16_t)(lost + 1), (uint16_t)(lost + 3)),
		reply_micro);
}

static void receive_dupacks(struct flow *f, uint16_t ack_nr, uint32_t reply_micro)
{
	for (int i = 0; i < 3; ++i)
		test_conn_state(&f->c, ack_nr, 0, reply_micro);
}

// Returns the last seq_nr.
static uint16_t send_packets(struct flow *f, size_t packets)
{
	size_t const len = packets * f->payload;
	test_expect(utp_write(f->c.s, test_data, len) == (ssize_t)len, "%s: send %zu packets", f->c.peer->name, packets);
	return f->last = test_seq_of(test_sent);
}

// Fill the window, with at least `min_packets`. Returns the first seq_nr.
static uint16_t fill_window(struct flow *f, size_t min_packets)
{
	uint16_t first;
	size_t const packets = test_conn_fill(&f->c, &first);
	f->last = test_seq_of(test_sent);
	test_expect(packets >= min_packets, "%s: fill the window (%zu packets)", f->c.peer->name, packets);
	return first;
}

// A connection in slow start, with nothing in flight and a window of up to `sndbuf_packets`
// packets, or whatever slow start reached if 0.
static struct flow new_flow(const struct test_peer *peer, size_t sndbuf_packets)
{
	int const mtu = test_family_floor(peer);
	struct flow f = { .c = test_connected(peer, (uint64_t)mtu, RTT_MS, SYN_SEQ), .payload = (size_t)mtu - TEST_HEADER };
	f.st = utp_get_stats(f.c.s);
	(void)utp_setsockopt(f.c.s, UTP_TARGET_DELAY, DELAY_TARGET_US);
	if (sndbuf_packets != 0)
		(void)utp_setsockopt(f.c.s, UTP_SNDBUF, (int)(sndbuf_packets * f.payload));
	test_conn_grow(&f.c, 6);
	f.last = test_seq_of(test_sent);
	mark(&f);
	return f;
}

// The same past slow start, which one packet above the target ends, with a delay history of `delay_us`.
static struct flow steady_flow(const struct test_peer *peer,
	size_t sndbuf_packets, uint32_t delay_us)
{
	struct flow f = new_flow(peer, sndbuf_packets);
	test_conn_set_delay(&f.c, HIGH_DELAY_US);
	receive_ack(&f, send_packets(&f, 1), HIGH_DELAY_US);
	test_conn_set_delay(&f.c, delay_us);
	mark(&f);
	return f;
}

// Grow the window to the UTP_SNDBUF of `packets` packets, then fill the delay history anew.
static void grow_to_sndbuf(struct flow *f, size_t packets, uint32_t delay_us)
{
	for (int i = 0; i < 32 && (size_t)test_max_window < packets * f->payload; ++i)
		(void)test_conn_round_trip(&f->c, RTT_MS, LOW_DELAY_US);
	test_expect((size_t)test_max_window == packets * f->payload, "%s: grow to %zu packets", f->c.peer->name, packets);
	test_conn_set_delay(&f->c, delay_us);
	mark(f);
}

// ACK all that is in flight. A write goes out, and its ACK finds the window smaller than at mark()
// by just the counted cuts. libutp's debug assertions hold.
static void finish(struct flow *f, const char *what)
{
	test_conn_state(&f->c, f->last, 0, 0);
	test_conn_set_delay(&f->c, HIGH_DELAY_US);
	utp_check_timeouts(f->c.ctx);
	receive_ack(f, send_packets(f, 1), HIGH_DELAY_US);
	test_expect((size_t)test_max_window == f->window - delay_cut(f) - loss_cut(f),
		"%s %s: ends at %ld of %zu bytes", what, f->c.peer->name, test_max_window, f->window);
	utp_destroy(f->c.ctx);
}

// Wait for a tail loss probe, which resends the oldest packet and leaves the window alone.
static void send_probe(struct flow *f, const char *what)
{
	size_t const sent = test_sent_count;
	uint32_t const cuts = f->st->loss_cuts;
	for (int i = 0; i < 100 && test_sent_count == sent; ++i) {
		test_now_ms += 5;
		utp_check_timeouts(f->c.ctx);
	}
	test_expect(test_sent_count == sent + 1 && f->st->loss_cuts == cuts
		&& test_seq_of(test_sent) == (uint16_t)(f->c.peer_ack + 1),
		"%s %s: a probe resends the oldest packet", what, f->c.peer->name);
}

// The ACK of a tail loss probe repairs a loss, which takes what the delay of the ACK before the
// probe left of a halving.
static void check_probe_repair(const struct test_peer *peer, int after_delay)
{
	const char *const what = after_delay ? "delay, then probe" : "probe, single packet";
	struct flow f = steady_flow(peer, 16, HIGH_DELAY_US);
	if (after_delay)
		receive_ack(&f, (uint16_t)(fill_window(&f, 8) + 3), HIGH_DELAY_US);
	else
		(void)send_packets(&f, 1);
	size_t const delay = delay_cut(&f);
	test_expect((delay != 0) == (after_delay != 0), "%s %s: delay takes %zu bytes",
		what, peer->name, delay);

	send_probe(&f, what);
	size_t const repairs = test_tlp_repairs;
	receive_ack(&f, after_delay ? (uint16_t)(f.c.peer_ack + 4) : f.last, 0);
	test_expect(test_tlp_repairs == repairs + 1, "%s %s: repairs the loss", what, peer->name);
	expect_halved(&f, delay, what);
	finish(&f, what);
}

// The application lowers UTP_SNDBUF to a third of the window while a tail loss probe is out. That
// answers no loss: the one that the probe repairs halves what UTP_SNDBUF has left.
static void check_probe_repair_after_lowered_sndbuf(const struct test_peer *peer)
{
	const char *const what = "probe, lower UTP_SNDBUF";
	struct flow f = steady_flow(peer, 24, LOW_DELAY_US);
	(void)fill_window(&f, 16);
	send_probe(&f, what);
	size_t const sndbuf = f.window / 3;
	(void)utp_setsockopt(f.c.s, UTP_SNDBUF, (int)sndbuf);
	uint16_t const acked = f.c.peer_ack;
	test_conn_state(&f.c, acked, test_sack_bit(acked, f.last), LOW_DELAY_US);
	mark(&f);
	test_expect(f.window == sndbuf, "%s %s: clamped to %zu bytes (want %zu)", what, peer->name,
		f.window, sndbuf);

	// All of the flight: an ACK of the probe alone would show the packets sent before it lost.
	size_t const repairs = test_tlp_repairs;
	receive_ack(&f, f.last, 0);
	test_expect(test_tlp_repairs == repairs + 1, "%s %s: repairs the loss", what, peer->name);
	expect_halved(&f, 0, what);
	utp_destroy(f.c.ctx);
}

// The delay takes part of a halving off the window, then a loss in the same flight, shown by a
// three-packet selective ACK or by RACK, takes the rest.
static void check_delay_then_loss(const struct test_peer *peer, int rack)
{
	const char *const what = rack ? "delay, then RACK loss" : "delay, then loss";
	struct flow f = steady_flow(peer, 24, HIGH_DELAY_US);
	uint16_t const acked = (uint16_t)(send_packets(&f, 8) - 2);
	test_now_ms += 40; // past RACK's reordering window
	(void)fill_window(&f, 8);

	receive_ack(&f, acked, HIGH_DELAY_US);
	size_t const delay = delay_cut(&f);
	test_expect(delay > 0 && delay < f.window / 4, "%s %s: delay takes %zu of %zu bytes", what, peer->name, delay, f.window);
	if (rack)
		test_conn_state(&f.c, acked, test_sack_bit(acked, f.last), 0);
	else
		receive_loss(&f, (uint16_t)(acked + 1), 0);
	expect_halved(&f, delay, what);

	test_conn_state(&f.c, acked, sack_bits(acked, (uint16_t)(acked + 2), f.last), 0);
	expect_halved(&f, delay, what);
	finish(&f, what);
}

// The loss of a flight's last packet takes what the delay left of a halving. A loss in the refill,
// shown less than MAX_WINDOW_DECAY (100 ms) later, still halves the window the refill went out
// under. Both packets went out before the first cut: they count as one.
static void check_refill_loss_after_tail_loss(const struct test_peer *peer)
{
	const char *const what = "tail, then refill lost";
	struct flow f = steady_flow(peer, 24, HIGH_DELAY_US);
	size_t const window = f.window;
	(void)fill_window(&f, 16);
	uint16_t const tail = f.last;
	receive_ack(&f, (uint16_t)(tail - 1), HIGH_DELAY_US);
	mark(&f);
	uint16_t const refill = fill_window(&f, 8);

	test_now_ms += HIGH_RTT_MS;
	receive_dupacks(&f, (uint16_t)(tail - 1), HIGH_DELAY_US);
	expect_cut(&f, 0, f.window - window / 2, 1, what);

	test_now_ms += 90;
	receive_loss(&f, refill, 0);
	expect_halved(&f, 0, what);
	finish(&f, what);
}

// The delay shrinks the window ACK by ACK, and each sends packets under a smaller window than the
// last. A burst loses the oldest four of them, and one ACK shows it: the cuts for them count as
// one, and end at half of the window of the fourth.
static void check_burst_in_refill(const struct test_peer *peer)
{
	const char *const what = "burst in refill";
	struct flow f = steady_flow(peer, 24, HIGH_DELAY_US);
	uint16_t const first = fill_window(&f, 20);
	uint16_t const acked = f.last, refill = (uint16_t)(acked + 1);
	test_now_ms += HIGH_RTT_MS;
	size_t lost_window = 0;
	for (uint16_t seq = (uint16_t)(first + 3); seq != (uint16_t)(first + 19); seq = (uint16_t)(seq + 4)) {
		test_conn_state(&f.c, seq, 0, HIGH_DELAY_US);
		(void)fill_window(&f, 2);
		if (lost_window == 0 && (uint16_t)(f.last - refill) >= 3)
			lost_window = (size_t)test_max_window;
	}
	test_conn_state(&f.c, acked, 0, HIGH_DELAY_US);
	size_t const delay = delay_cut(&f);

	test_now_ms += HIGH_RTT_MS;
	test_conn_state(&f.c, acked, sack_bits(acked, (uint16_t)(refill + 4), f.last), 0);
	expect_cut(&f, delay, f.window - delay - lost_window / 2, 1, what);
	finish(&f, what);
}

// A path that got slower cuts the window below half of what a lost packet was sent under: its loss
// takes nothing, nor does it give the window back.
static void check_loss_after_slower_path(const struct test_peer *peer)
{
	enum { SLOWER_PATH_US = LOW_DELAY_US + 6 * DELAY_TARGET_US };
	const char *const what = "loss after a slower path";
	struct flow f = steady_flow(peer, 24, SLOWER_PATH_US);
	receive_ack(&f, send_packets(&f, 1), SLOWER_PATH_US); // the cut comes a round trip after this
	mark(&f);
	uint16_t const acked = (uint16_t)(fill_window(&f, 20) + 2);
	receive_ack(&f, acked, SLOWER_PATH_US);
	size_t const delay = delay_cut(&f);
	test_expect(delay > f.window - f.window / 2, "%s %s: delay takes %zu of %zu bytes",
		what, peer->name, delay, f.window);
	size_t const sent = test_sent_count;
	receive_loss(&f, (uint16_t)(acked + 1), 0);
	test_expect(test_sent_count == sent + 1 && test_seq_of(test_sent) == (uint16_t)(acked + 1),
		"%s %s: resends the packet", what, peer->name);
	expect_cut(&f, delay, 0, 0, what);
	finish(&f, what);
}

// The delay takes part of a halving, and lets out a refill. The flight's last packet and the refill's
// first are lost, and one selective ACK shows both. The window ends at half of what the refill went
// out under, as it does if only the refill's packet is lost.
static void check_two_losses_in_one_ack(const struct test_peer *peer)
{
	const char *const what = "two losses in one ACK";
	struct flow f = steady_flow(peer, 24, HIGH_DELAY_US);
	uint16_t const acked = (uint16_t)(fill_window(&f, 20) + 9);
	receive_ack(&f, acked, HIGH_DELAY_US);
	uint16_t const tail = f.last;
	size_t const refill_window = f.window - delay_cut(&f);
	uint16_t const refill = fill_window(&f, 4);
	uint16_t const before = (uint16_t)(tail - 1);
	receive_ack(&f, before, 0);
	mark(&f);
	test_now_ms += HIGH_RTT_MS;
	test_conn_state(&f.c, before,
		sack_bits(before, (uint16_t)(refill + 1), (uint16_t)(refill + 3)), 0);
	expect_cut(&f, 0, f.window - refill_window / 2, 1, what);
	finish(&f, what);
}

// The delay takes `delay_acks` packets' share of a halving, and a loss the rest. A round trip
// later an ACK shows that the flight's last packet is lost too, which takes nothing, and the window
// grows. With `lose_refill` that is a packet which the delay let out after taking a few bytes. Its
// loss shows once the window has grown, and takes a few.
static void check_growth_between_losses(const struct test_peer *peer, uint16_t delay_acks, uint32_t delay_us, int lose_refill)
{
	const char *const what = lose_refill ? "refill lost after growth" : "tail lost after growth";
	struct flow f = steady_flow(peer, 10, delay_us);
	uint16_t const acked = (uint16_t)(fill_window(&f, 9) + delay_acks - 1);
	uint16_t lost = f.last;
	receive_ack(&f, acked, delay_us);
	if (lose_refill) {
		(void)fill_window(&f, 1);
		lost = f.last;
	}
	receive_loss(&f, (uint16_t)(acked + 1), LOW_DELAY_US);
	size_t const loss = loss_cut(&f);
	expect_halved(&f, delay_cut(&f), what);

	size_t sent = test_sent_count;
	receive_ack(&f, (uint16_t)(lost - 1), LOW_DELAY_US);
	test_expect((size_t)test_max_window > f.window - f.window / 2 + f.payload, "%s %s: the window grows to %ld bytes",
		what, peer->name, test_max_window);
	if (lose_refill) {
		(void)fill_window(&f, 3);
		test_now_ms += HIGH_RTT_MS;
		sent = test_sent_count;
		receive_loss(&f, lost, 0);
	}
	size_t const second = loss_cut(&f) - loss;
	test_expect(test_seq_of(test_sent_nth(sent)->head) == lost
		&& (second != 0) == (lose_refill != 0) && second <= f.payload / 10
		&& f.st->loss_cuts - f.at.loss_cuts == 1,
		"%s %s: the second loss takes %zu bytes", what, peer->name, second);
	utp_destroy(f.c.ctx);
}

// Half of a three-packet window is less than the two packets both cuts stop at: once delay took
// the window there, a loss takes nothing more. It still holds off the next cut for MAX_WINDOW_DECAY
// (100 ms).
static void check_loss_at_floor(const struct test_peer *peer)
{
	const char *const what = "loss at the floor";
	struct flow f = steady_flow(peer, 3, LOW_DELAY_US);
	grow_to_sndbuf(&f, 3, HIGH_DELAY_US);
	(void)fill_window(&f, 3);
	(void)utp_setsockopt(f.c.s, UTP_SNDBUF, 1000 * 1000);
	receive_ack(&f, (uint16_t)(f.last - 1), HIGH_DELAY_US);
	size_t const sent = test_sent_count;
	receive_dupacks(&f, (uint16_t)(f.last - 1), 0);
	test_expect(test_sent_count == sent + 1 && test_seq_of(test_sent) == f.last,
		"%s %s: resends the last packet", what, peer->name);
	expect_cut(&f, f.payload, 0, 0, what);

	test_conn_set_delay(&f.c, LOW_DELAY_US);
	for (int i = 0; i < 3; ++i) { // grow the window to four packets or more
		test_now_ms += RTT_MS;
		test_conn_state(&f.c, f.last, 0, LOW_DELAY_US);
		(void)send_packets(&f, 1);
	}
	test_conn_state(&f.c, f.last, 0, LOW_DELAY_US);
	uint16_t const next = fill_window(&f, 4);
	test_now_ms += RTT_MS; // 80 ms after the first loss
	receive_loss(&f, next, 0);
	test_expect(test_seq_of(test_sent) == next, "%s %s: resends %u", what, peer->name, next);
	expect_cut(&f, f.payload, 0, 0, what);
	utp_destroy(f.c.ctx);
}

// On a round trip shorter than MAX_WINDOW_DECAY (100 ms), the next loss shares the halving of a
// loss cut before it: together they take half of what the delay left.
static void check_short_round_trip(const struct test_peer *peer)
{
	enum { SHORT_TARGET_US = 5000, SHORT_DELAY_US = LOW_DELAY_US + 2 * SHORT_TARGET_US };
	const char *const what = "short round trip";
	struct flow f = steady_flow(peer, 24, SHORT_DELAY_US);
	(void)utp_setsockopt(f.c.s, UTP_TARGET_DELAY, SHORT_TARGET_US);
	uint16_t const acked = (uint16_t)(fill_window(&f, 20) + 11);
	test_now_ms += RTT_MS;
	test_conn_state(&f.c, acked, 0, SHORT_DELAY_US);
	size_t const delay = delay_cut(&f);
	uint16_t const refill = fill_window(&f, 4);
	receive_loss(&f, (uint16_t)(acked + 1), 0);
	expect_halved(&f, delay, what);

	test_now_ms += RTT_MS;
	receive_loss(&f, refill, 0);
	expect_cut(&f, delay, f.window - delay - (f.window - delay) / 2, 1, what);

	test_conn_state(&f.c, f.last, 0, 0);
	size_t const loss = loss_cut(&f);
	uint16_t const next = fill_window(&f, 4);
	test_now_ms += RTT_MS;
	receive_loss(&f, next, 0);
	expect_cut(&f, delay, loss, 1, what);

	// 105 ms after the halving began, and 85 ms after its second loss: a new halving
	test_conn_state(&f.c, f.last, 0, 0);
	uint16_t const late = fill_window(&f, 4);
	test_now_ms += 65;
	receive_loss(&f, late, 0);
	test_expect(f.st->loss_cuts - f.at.loss_cuts == 2,
		"%s %s: a loss 105 ms after the halving began cuts again (%u cuts)", what, peer->name,
		f.st->loss_cuts - f.at.loss_cuts);
	finish(&f, what);
}

// The delay takes a few bytes, and a loss nearly all of a halving. A loss a round trip of 80 ms
// later takes only the few bytes that are left.
static void check_loss_after_small_delay(const struct test_peer *peer)
{
	enum { SMALL_OVERSHOOT_US = LOW_DELAY_US + DELAY_TARGET_US + 500, ROUND_TRIP_MS = 80 };
	const char *const what = "loss after a small delay";
	struct flow f = steady_flow(peer, 24, SMALL_OVERSHOOT_US);
	uint16_t const first = fill_window(&f, 16);
	test_now_ms += ROUND_TRIP_MS;
	test_conn_state(&f.c, first, 0, SMALL_OVERSHOOT_US);
	size_t const delay = delay_cut(&f);
	test_expect(delay > 0 && delay < f.payload / 10, "%s %s: delay takes %zu bytes", what, peer->name, delay);
	receive_loss(&f, (uint16_t)(first + 1), 0);
	expect_halved(&f, delay, what);

	test_conn_state(&f.c, f.last, 0, 0);
	uint16_t const next = fill_window(&f, 8);
	test_now_ms += ROUND_TRIP_MS;
	receive_loss(&f, next, 0);
	expect_cut(&f, delay, f.window - delay - (f.window - delay) / 2, 1, what);
	finish(&f, what);
}

// The delay takes part of a halving. Then three round trips in a row lose the last packet sent, each
// under a larger window than the one its loss finds. The second goes out before the first loss
// cuts the window, and counts with it. The third goes out after that, and counts again.
static void check_losses_in_a_row(const struct test_peer *peer)
{
	const char *const what = "losses in a row";
	struct flow f = steady_flow(peer, 24, HIGH_DELAY_US);
	uint16_t const first = fill_window(&f, 20);
	uint16_t tail = f.last;
	receive_ack(&f, (uint16_t)(first + 9), HIGH_DELAY_US);
	(void)fill_window(&f, 3);
	static uint32_t const cuts[] = { 1, 1, 2 };
	for (size_t i = 0; i < 3; ++i) {
		receive_ack(&f, (uint16_t)(tail - 1), 0);
		(void)fill_window(&f, 1);
		size_t const loss = loss_cut(&f);
		receive_dupacks(&f, (uint16_t)(tail - 1), 0);
		test_expect(loss_cut(&f) > loss && f.st->loss_cuts - f.at.loss_cuts == cuts[i],
			"%s %s: loss %zu takes %zu bytes, %u cuts (want %u)", what, peer->name, i, loss_cut(&f) - loss,
			f.st->loss_cuts - f.at.loss_cuts, cuts[i]);
		tail = f.last;
	}
	finish(&f, what);
}

// The delay takes a little off the window, then falls, and the same flight's ACKs grow the window
// past its start: a loss halves the grown window.
static void check_growth_then_loss(const struct test_peer *peer)
{
	const char *const what = "growth, then loss";
	struct flow f = steady_flow(peer, 0, HIGH_DELAY_US);
	uint16_t const first = fill_window(&f, 16);
	uint16_t const middle = (uint16_t)(first + (uint16_t)(f.last - first) / 2);

	receive_ack(&f, first, HIGH_DELAY_US);
	test_expect(delay_cut(&f) > 0, "%s %s: delay takes %zu bytes", what, peer->name, delay_cut(&f));
	test_conn_set_delay(&f.c, LOW_DELAY_US);
	test_conn_state(&f.c, middle, 0, LOW_DELAY_US);
	test_expect((size_t)test_max_window > f.window, "%s %s: grow from %zu to %ld bytes", what, peer->name, f.window, test_max_window);
	mark(&f);

	receive_loss(&f, (uint16_t)(middle + 1), 0);
	expect_halved(&f, 0, what);
	finish(&f, what);
}

// One selective ACK shows the loss of an MTU probe, which is resent without a cut, and of a
// packet after it, which halves the window — either in selective_ack() (via_rack == 0) or past
// selective_ack()'s 4-packet cap in resend_lost_packets() (via_rack == 1). The unpadded resend of
// the probe counts as sent after that cut: if it is lost too, its loss halves the window again.
// The loss of the congestion resend after that takes nothing.
static void check_resend_before_cut(const struct test_peer *peer, int via_rack)
{
	const char *const what = via_rack ? "resend before RACK cut" : "resend before the cut";
	// A search near the floor: a probe much larger would wait until nothing else is in flight.
	uint64_t const mtu = (uint64_t)test_family_floor(peer) + 200;
	struct flow f = { .c = test_probe_out(peer, mtu, SYN_SEQ) };
	f.payload = test_sent_len - TEST_HEADER;
	f.st = utp_get_stats(f.c.s);

	uint16_t probe, acked;
	if (via_rack) {
		// Establish Cut #1 before sending an MTU probe + 3 pre-cut holes so selective_ack()
		// resends all four (hitting its 4-packet cap) without cutting, leaving `post` to RACK.
		// Keep test_now_ms unchanged when dropping p0 so cut0..cut3 do not fall past RACK.
		uint16_t const p0 = f.c.probe;
		uint16_t const cut0 = (uint16_t)(p0 + 4);
		uint16_t const cut_last = (uint16_t)(cut0 + 3);
		test_expect((uint16_t)(test_seq_of(test_sent) - cut_last) < 0x8000,
			"%s %s: probe flight has 4+ packets past p0+3", what, peer->name);
		receive_loss(&f, p0, 0);
		test_conn_ack(&f.c, (uint16_t)(cut0 - 1));
		test_expect(f.st->loss_cuts == 0, "%s %s: probe drop took no cut (%u cuts)", what,
			peer->name, f.st->loss_cuts);

		test_now_ms += 19;
		test_dontfrag_len = 0;
		uint16_t const pre_last = send_packets(&f, 4);
		probe = (uint16_t)(pre_last - 3);
		test_expect(test_dontfrag_len > f.payload + TEST_HEADER
			&& test_seq_of(test_dontfrag) == probe,
			"%s %s: probe is the first of the 4 pre-cut holes", what, peer->name);
		test_now_ms += 1;
		test_conn_sack_lost(&f.c, cut0);
		test_now_ms += RTT_MS;
		test_conn_ack(&f.c, (uint16_t)(probe - 1));
		test_expect(f.st->loss_cuts == 1, "%s %s: Cut #1 (%u cuts)", what, peer->name,
			f.st->loss_cuts);

		uint16_t const post = send_packets(&f, 1);
		test_now_ms += RTT_MS;
		(void)send_packets(&f, 3);
		test_now_ms += HIGH_RTT_MS;
		acked = (uint16_t)(probe - 1);
		mark(&f);
		test_conn_state(&f.c, acked, sack_bits(acked, (uint16_t)(post + 1), f.last), 0);
	} else {
		mark(&f);
		probe = f.c.probe;
		acked = (uint16_t)(probe - 1);
		f.last = test_seq_of(test_sent);
		test_now_ms += HIGH_RTT_MS;
		test_conn_state(&f.c, acked, sack_bits(acked, (uint16_t)(probe + 2), (uint16_t)(probe + 4)), 0);
	}
	expect_halved(&f, 0, what);

	test_conn_state(&f.c, acked,
		sack_bits(acked, (uint16_t)(probe + (via_rack ? 1 : 2)), f.last), 0);
	(void)send_packets(&f, 3);
	test_now_ms += HIGH_RTT_MS;
	test_conn_state(&f.c, acked, sack_bits(acked, (uint16_t)(probe + 1), f.last), 0);
	expect_cut(&f, 0, f.window - f.window / 2 / 2, 2, what);

	test_now_ms += 40; // past RACK's reordering window
	(void)fill_window(&f, 1);
	test_now_ms += HIGH_RTT_MS;
	size_t const sent = test_sent_count;
	test_conn_state(&f.c, acked, sack_bits(acked, (uint16_t)(probe + 1), f.last), 0);
	test_expect(test_sent_count == sent + 1 && test_seq_of(test_sent) == probe,
		"%s %s: resends the probe again", what, peer->name);
	expect_cut(&f, 0, f.window - f.window / 2 / 2, 2, what);
	utp_destroy(f.c.ctx);
}

// UTP_SNDBUF trims the growth of every ACK. A loss still answers for the window it was sent under.
static void check_growth_at_sndbuf(const struct test_peer *peer)
{
	const char *const what = "growth at UTP_SNDBUF";
	struct flow f = steady_flow(peer, 16, LOW_DELAY_US);
	grow_to_sndbuf(&f, 16, LOW_DELAY_US);
	uint16_t acked = fill_window(&f, 16);
	receive_ack(&f, acked, LOW_DELAY_US);
	for (int i = 0; i < 6; ++i)
		test_conn_state(&f.c, ++acked, 0, LOW_DELAY_US);
	test_conn_set_delay(&f.c, HIGH_DELAY_US);

	test_conn_state(&f.c, ++acked, 0, HIGH_DELAY_US);
	size_t const delay = delay_cut(&f);
	test_expect(delay > 0, "%s %s: delay takes %zu bytes", what, peer->name, delay);
	receive_loss(&f, (uint16_t)(acked + 1), 0);
	expect_halved(&f, delay, what);
	finish(&f, what);
}

// In slow start, the application lowers UTP_SNDBUF to just below the window. An ACK of half the
// flight would grow the window by half, but UTP_SNDBUF trims it: delay and a loss in the rest of
// the flight still take only half of UTP_SNDBUF.
static void check_lowered_sndbuf_in_slow_start(const struct test_peer *peer)
{
	const char *const what = "slow start, lower UTP_SNDBUF";
	struct flow f = new_flow(peer, 0);
	size_t const sndbuf = f.window - f.payload;
	uint16_t const first = fill_window(&f, 40);
	uint16_t acked = (uint16_t)(first + (uint16_t)(f.last - first) / 2);
	(void)utp_setsockopt(f.c.s, UTP_SNDBUF, (int)sndbuf);
	receive_ack(&f, acked, LOW_DELAY_US);
	mark(&f);
	test_expect(f.window == sndbuf, "%s %s: clamped to %zu bytes (want %zu)", what, peer->name, f.window, sndbuf);

	test_conn_set_delay(&f.c, HIGH_DELAY_US);
	acked = (uint16_t)(acked + 8);
	test_conn_state(&f.c, acked, 0, HIGH_DELAY_US);
	receive_loss(&f, (uint16_t)(acked + 1), 0);
	size_t const cut = delay_cut(&f) + loss_cut(&f);
	test_expect(delay_cut(&f) > 0 && cut >= sndbuf / 2 && cut <= sndbuf / 2 + 1,
		"%s %s: delay takes %zu bytes and loss %zu of %zu", what, peer->name, delay_cut(&f), loss_cut(&f), sndbuf);
	finish(&f, what);
}

// A delay spike holds a flight past its timeout. The ACK that shows it brings the window back
// first: then the delay takes a round trip's bytes, as if there had been no timeout.
static void check_undone_timeout(const struct test_peer *peer)
{
	const char *const what = "undone timeout";
	struct flow f = steady_flow(peer, 16, HIGH_DELAY_US);
	uint64_t const sent_ms = test_now_ms;
	(void)fill_window(&f, 8);
	send_probe(&f, what);
	test_now_ms += 600;
	utp_check_timeouts(f.c.ctx);
	test_expect(f.st->loss_cuts == f.at.loss_cuts + 1, "%s %s: times out", what, peer->name);

	test_now_ms += 1;
	// Echoes the originals sent before the timeout.
	test_conn_state(&f.c, f.last, 0, (uint32_t)((test_now_ms - sent_ms) * 1000));
	// one sample of the spike: the delay is still the lowest of the last three
	size_t const flight = f.window / f.payload * f.payload;
	double const share = -test_ledbat_gain(flight, f.window, 2 * DELAY_TARGET_US, DELAY_TARGET_US);
	test_expect(delay_cut(&f) >= (size_t)share && delay_cut(&f) <= (size_t)share + 1,
		"%s %s: delay takes %zu bytes (want %.1f)", what, peer->name, delay_cut(&f), share);
	expect_cut(&f, delay_cut(&f), 0, 0, what);
	finish(&f, what);
}

static void check_family(const struct test_peer *peer)
{
	check_probe_repair(peer, 0);
	check_probe_repair(peer, 1);
	check_probe_repair_after_lowered_sndbuf(peer);
	check_delay_then_loss(peer, 0);
	check_delay_then_loss(peer, 1);
	check_refill_loss_after_tail_loss(peer);
	check_burst_in_refill(peer);
	check_loss_after_slower_path(peer);
	check_two_losses_in_one_ack(peer);
	check_growth_between_losses(peer, 1, LOW_DELAY_US + DELAY_TARGET_US + 500, 0);
	check_growth_between_losses(peer, 1, LOW_DELAY_US + DELAY_TARGET_US + 500, 1);
	check_growth_between_losses(peer, 3, HIGH_DELAY_US, 0);
	check_loss_at_floor(peer);
	check_short_round_trip(peer);
	check_loss_after_small_delay(peer);
	check_losses_in_a_row(peer);
	check_growth_then_loss(peer);
	check_resend_before_cut(peer, 0);
	check_resend_before_cut(peer, 1);
	check_growth_at_sndbuf(peer);
	check_lowered_sndbuf_in_slow_start(peer);
	check_undone_timeout(peer);
}

int main(void)
{
	return test_each_family(check_family);
}
