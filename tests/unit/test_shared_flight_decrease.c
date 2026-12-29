/*
 * Loss cuts (maybe_decay_win()) and delay decreases (delay_decrease()) share one
 * halving per round trip: unless the congestion window grew since the lost or ACKed packet
 * went out, they take it to half of what it was then, and no lower.
 */
#include "utp_test.h"

enum {
	RTT_MS = 20,
	HIGH_RTT_MS = 150, // the round trip with the queue that HIGH_DELAY_US reports
	DELAY_TARGET_US = 20000,
	LOW_DELAY_US = 1000,
	HIGH_DELAY_US = LOW_DELAY_US + 5 * DELAY_TARGET_US,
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
static uint32_t sack_bits(uint16_t ack_nr, uint16_t first, uint16_t last)
{
	uint32_t sack = 0;
	for (uint16_t seq = first; seq != (uint16_t)(last + 1); ++seq)
		sack |= test_sack_bit(ack_nr, seq);
	return sack;
}

// `reply_micro` is the delay the peer reports, 0 for no sample.
static void receive_state(struct flow *f, uint16_t ack_nr, uint32_t sack, uint32_t reply_micro)
{
	f->c.peer_ack = ack_nr;
	struct test_pkt p = test_conn_pkt(&f->c, TEST_ST_STATE, f->c.peer_seq);
	p.reply_micro = reply_micro;
	p.sack = sack;
	p.sack_len = sack ? 4 : 0;
	test_receive_pkt(f->c.ctx, f->c.peer, &p);
}

// ACK up to `ack_nr`, a round trip after the last packet went out.
static void receive_ack(struct flow *f, uint16_t ack_nr, uint32_t reply_micro)
{
	test_now_ms += HIGH_RTT_MS;
	receive_state(f, ack_nr, 0, reply_micro);
}

// A selective ACK of the three packets after `lost` shows its loss.
static void receive_loss(struct flow *f, uint16_t lost, uint32_t reply_micro)
{
	uint16_t const acked = (uint16_t)(lost - 1);
	receive_state(f, acked, sack_bits(acked, (uint16_t)(lost + 1), (uint16_t)(lost + 3)), reply_micro);
}

static void receive_dupacks(struct flow *f, uint16_t ack_nr, uint32_t reply_micro)
{
	for (int i = 0; i < 3; ++i)
		receive_state(f, ack_nr, 0, reply_micro);
}

// Fill the delay history, which keeps the lowest of its last three samples, without ACKing a packet.
static void set_delay_history(struct flow *f, uint16_t ack_nr, uint32_t reply_micro)
{
	for (int i = 0; i < 4; ++i) {
		--test_peer_window; // window update, not a duplicate ACK
		receive_state(f, ack_nr, 0, reply_micro);
	}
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
	set_delay_history(&f, f.last, HIGH_DELAY_US);
	receive_ack(&f, send_packets(&f, 1), HIGH_DELAY_US);
	set_delay_history(&f, f.last, delay_us);
	mark(&f);
	return f;
}

// Grow the window to the UTP_SNDBUF of `packets` packets, then fill the delay history anew.
static void grow_to_sndbuf(struct flow *f, size_t packets, uint32_t delay_us)
{
	for (int i = 0; i < 32 && (size_t)test_max_window < packets * f->payload; ++i)
		(void)test_conn_round_trip(&f->c, RTT_MS, LOW_DELAY_US);
	test_expect((size_t)test_max_window == packets * f->payload, "%s: grow to %zu packets", f->c.peer->name, packets);
	set_delay_history(f, test_seq_of(test_sent), delay_us);
	mark(f);
}

// ACK all that is in flight. The window is smaller than at mark() by just the counted cuts, libutp's
// debug assertions hold, and a write goes out.
static void finish(struct flow *f, const char *what)
{
	receive_state(f, f->last, 0, HIGH_DELAY_US);
	test_expect((size_t)test_max_window == f->window - delay_cut(f) - loss_cut(f),
		"%s %s: ends at %ld of %zu bytes", what, f->c.peer->name, test_max_window, f->window);
	utp_check_timeouts(f->c.ctx);
	size_t const before = test_sent_count;
	test_expect(utp_write(f->c.s, test_data, f->payload) == (ssize_t)f->payload && test_sent_count == before + 1,
		"%s %s: a write goes out once the flight drained", what, f->c.peer->name);
	utp_destroy(f->c.ctx);
}

// A loss halves the window. The rest of the packets sent before the cut, far above the target,
// take nothing more; the packets sent after it do.
static void check_loss_then_delay(const struct test_peer *peer)
{
	const char *const what = "loss, then delay";
	struct flow f = steady_flow(peer, 24, HIGH_DELAY_US);
	uint16_t const first = fill_window(&f, 16);
	uint16_t const acked = (uint16_t)(first - 1);

	test_now_ms += HIGH_RTT_MS;
	receive_loss(&f, first, HIGH_DELAY_US);
	expect_halved(&f, 0, what);
	for (uint16_t seq = (uint16_t)(first + 4); seq != (uint16_t)(f.last + 1); ++seq)
		receive_state(&f, acked, sack_bits(acked, (uint16_t)(first + 1), seq), HIGH_DELAY_US);
	expect_halved(&f, 0, what);

	// Only the resend went out after the cut.
	receive_ack(&f, f.last, HIGH_DELAY_US);
	test_expect(delay_cut(&f) == f.payload / 2, "%s %s: the resend takes half a packet (%zu bytes)", what, peer->name, delay_cut(&f));

	mark(&f);
	(void)fill_window(&f, 6);
	receive_ack(&f, f.last, HIGH_DELAY_US);
	test_expect(delay_cut(&f) > f.window * 2 / 5 && delay_cut(&f) <= f.window / 2 && loss_cut(&f) == 0,
		"%s %s: the next flight halves the window (%zu of %zu bytes)", what, peer->name, delay_cut(&f), f.window);
	finish(&f, what);
}

// The first packets of a flight arrive after the rest: RACK takes them for lost. Neither the
// selective ACK that shows it nor the ACK of the late originals takes more than the loss cut.
static void check_late_originals(const struct test_peer *peer)
{
	const char *const what = "late originals";
	struct flow f = steady_flow(peer, 24, HIGH_DELAY_US);
	uint16_t const acked = f.last;
	(void)send_packets(&f, 6);
	test_now_ms += 40; // past RACK's reordering window, a quarter of the round trip
	uint16_t const rest = fill_window(&f, 10);

	test_now_ms += HIGH_RTT_MS;
	receive_state(&f, acked, sack_bits(acked, rest, f.last), HIGH_DELAY_US);
	expect_halved(&f, 0, what);

	test_now_ms += 20;
	receive_state(&f, f.last, 0, HIGH_DELAY_US);
	expect_halved(&f, 0, what);
	finish(&f, what);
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
// probe left of a halving. After that, the ACK takes only the probe's own share, if the probe went
// out under a smaller window, and the rest of the flight nothing.
static void check_probe_repair(const struct test_peer *peer, int after_delay)
{
	const char *const what = after_delay ? "delay, then probe" : "probe, single packet";
	struct flow f = steady_flow(peer, 16, HIGH_DELAY_US);
	if (after_delay)
		receive_ack(&f, (uint16_t)(fill_window(&f, 8) + 3), HIGH_DELAY_US);
	else
		(void)send_packets(&f, 1);
	size_t const before = delay_cut(&f);
	size_t const share = after_delay ? f.payload / 2 : 0;
	test_expect((before != 0) == (after_delay != 0), "%s %s: delay takes %zu bytes", what, peer->name, before);

	send_probe(&f, what);
	size_t const repairs = test_tlp_repairs;
	receive_ack(&f, after_delay ? (uint16_t)(f.c.peer_ack + 4) : f.last, HIGH_DELAY_US);
	test_expect(test_tlp_repairs == repairs + 1, "%s %s: repairs the loss", what, peer->name);
	receive_state(&f, f.last, 0, HIGH_DELAY_US);
	expect_cut(&f, before + share, f.window - f.window / 2 - before, 1, what);
	finish(&f, what);
}

// A tail loss probe is lost too. It went out under the window the delay had left: its loss halves that.
static void check_lost_probe(const struct test_peer *peer)
{
	const char *const what = "lost probe";
	struct flow f = steady_flow(peer, 16, HIGH_DELAY_US);
	(void)fill_window(&f, 8);
	uint16_t const tail = f.last;
	receive_ack(&f, (uint16_t)(tail - 1), HIGH_DELAY_US);
	mark(&f);
	send_probe(&f, what);
	(void)send_packets(&f, 4);
	test_now_ms += HIGH_RTT_MS;
	receive_loss(&f, tail, HIGH_DELAY_US);
	expect_halved(&f, 0, what);
	finish(&f, what);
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
		receive_state(&f, acked, test_sack_bit(acked, f.last), HIGH_DELAY_US);
	else
		receive_loss(&f, (uint16_t)(acked + 1), HIGH_DELAY_US);
	expect_halved(&f, delay, what);

	receive_state(&f, acked, sack_bits(acked, (uint16_t)(acked + 2), f.last), HIGH_DELAY_US);
	expect_halved(&f, delay, what);
	finish(&f, what);
}

// Half of a three-packet window is less than the two packets both cuts stop at: once delay took
// the window there, a loss takes nothing more.
static void check_two_packet_floor(const struct test_peer *peer)
{
	const char *const what = "two-packet floor";
	struct flow f = steady_flow(peer, 3, LOW_DELAY_US);
	grow_to_sndbuf(&f, 3, HIGH_DELAY_US);

	(void)fill_window(&f, 3);
	receive_ack(&f, (uint16_t)(f.last - 1), HIGH_DELAY_US);
	expect_cut(&f, f.payload, 0, 0, what);

	size_t const sent = test_sent_count;
	receive_dupacks(&f, (uint16_t)(f.last - 1), HIGH_DELAY_US);
	test_expect(test_sent_count == sent + 1 && test_seq_of(test_sent) == f.last, "%s %s: resends the last packet", what, peer->name);
	expect_cut(&f, f.payload, 0, 0, what);
	finish(&f, what);
}

// Two round trips far above the target: the window after them, and after the first in `after_first`.
// With `lose_tail`, the last packet of the first flight is lost, which the ACKs of the refill show.
static size_t window_after_two_flights(const struct test_peer *peer, int lose_tail, size_t *after_first)
{
	const char *const what = lose_tail ? "tail lost" : "no loss";
	struct flow f = steady_flow(peer, 24, HIGH_DELAY_US);
	(void)fill_window(&f, 16);
	uint16_t const acked = (uint16_t)(f.last - 1);
	receive_ack(&f, lose_tail ? acked : f.last, HIGH_DELAY_US);
	*after_first = (size_t)test_max_window;
	uint16_t const refill = fill_window(&f, 8);

	test_now_ms += HIGH_RTT_MS;
	for (uint16_t seq = refill; seq != (uint16_t)(f.last + 1); ++seq)
		receive_state(&f, lose_tail ? acked : seq, lose_tail ? sack_bits(acked, refill, seq) : 0, HIGH_DELAY_US);
	size_t const window = (size_t)test_max_window;
	if (lose_tail) {
		test_expect(f.st->loss_cuts == f.at.loss_cuts + 1 && loss_cut(&f) < f.payload,
			"%s %s: the loss takes the %zu bytes the delay left", what, peer->name, loss_cut(&f));
	}
	finish(&f, what);
	return window;
}

// The loss of a flight's last packet is not charged to the refill, sent under the smaller window,
// nor does it excuse the refill from the delay: the window ends where it does without the loss.
static void check_tail_loss_with_refill(const struct test_peer *peer)
{
	size_t const packet = (size_t)test_family_floor(peer) - TEST_HEADER;
	size_t first, first_lossy;
	size_t const window = window_after_two_flights(peer, 0, &first);
	size_t const lossy = window_after_two_flights(peer, 1, &first_lossy);
	test_expect(first_lossy <= first + packet && lossy <= window + packet && window <= lossy + packet,
		"tail loss %s: %zu, then %zu bytes; without the loss %zu, then %zu",
		peer->name, first_lossy, lossy, first, window);
}

// The loss of a flight's last packet takes little off the window. A loss in the refill, shown less
// than MAX_WINDOW_DECAY (100 ms) later, still halves the window the refill went out under. Both
// packets went out before the first cut: they count as one.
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

// The delay shrinks the window ACK by ACK, and each sends two packets under a smaller window than
// the last. A burst loses some of them: the cuts for those that one ACK shows count as one.
static void check_burst_in_refill(const struct test_peer *peer)
{
	const char *const what = "burst in refill";
	struct flow f = steady_flow(peer, 24, HIGH_DELAY_US);
	uint16_t const first = fill_window(&f, 20);
	uint16_t const refill = (uint16_t)(f.last + 1);
	test_now_ms += HIGH_RTT_MS;
	for (uint16_t seq = (uint16_t)(first + 3);
		seq != (uint16_t)(first + 19); seq = (uint16_t)(seq + 4)) {
		receive_state(&f, seq, 0, HIGH_DELAY_US);
		(void)fill_window(&f, 2);
	}
	receive_state(&f, (uint16_t)(refill - 1), 0, HIGH_DELAY_US);
	size_t const delay = delay_cut(&f);

	test_now_ms += HIGH_RTT_MS;
	uint16_t const acked = (uint16_t)(refill - 1);
	receive_state(&f, acked, sack_bits(acked, (uint16_t)(f.last - 2), f.last), 0);
	test_expect(f.st->loss_cuts == f.at.loss_cuts + 1 && delay_cut(&f) == delay
		&& delay + loss_cut(&f) > f.window - f.window / 2 + f.payload,
		"%s %s: from %zu bytes, delay takes %zu, loss %zu in %u cuts", what, peer->name, f.window, delay_cut(&f), loss_cut(&f),
		f.st->loss_cuts - f.at.loss_cuts);
	finish(&f, what);
}

// A packet goes out late in a flight, too close to the refill for RACK. By the time its loss
// shows, the delay of the refill took the window below half of what it was sent under: the loss
// takes nothing, nor does it give the window back.
static void check_loss_after_two_halvings(const struct test_peer *peer)
{
	const char *const what = "loss after two halvings";
	struct flow f = steady_flow(peer, 8, LOW_DELAY_US);
	grow_to_sndbuf(&f, 8, HIGH_DELAY_US);
	uint16_t const acked = send_packets(&f, 7);
	test_now_ms += HIGH_RTT_MS - 10;
	uint16_t const lost = send_packets(&f, 1);
	test_now_ms += 10;
	receive_state(&f, acked, 0, HIGH_DELAY_US);

	for (uint16_t packets = 2; packets != 0; --packets) {
		(void)send_packets(&f, packets);
		test_now_ms += HIGH_RTT_MS;
		receive_state(&f, acked, sack_bits(acked, (uint16_t)(lost + 1), f.last), HIGH_DELAY_US);
		test_expect(delay_cut(&f) > f.window - f.window / 2 && test_seq_of(test_sent) == (packets == 2 ? f.last : lost),
			"%s %s: delay takes %zu of %zu bytes, then the third packet shows the loss", what, peer->name, delay_cut(&f), f.window);
		expect_cut(&f, delay_cut(&f), 0, 0, what);
	}
	finish(&f, what);
}

// The delay takes part of a halving, and lets out a refill; a loss takes the rest. Returns the
// refill's first seq_nr. The round trip is `rtt_ms`.
static uint16_t delay_refill_loss(struct flow *f, uint64_t rtt_ms, const char *what)
{
	uint16_t const acked = (uint16_t)(fill_window(f, 20) + 11);
	test_now_ms += rtt_ms;
	receive_state(f, acked, 0, HIGH_DELAY_US);
	uint16_t const refill = fill_window(f, 4);
	receive_loss(f, (uint16_t)(acked + 1), HIGH_DELAY_US);
	expect_halved(f, delay_cut(f), what);
	return refill;
}

// The window after an ACK for the rest of the flight that lost a packet and the first of its
// refill, or one ACK for each.
static size_t window_after_refill(const struct test_peer *peer, int split)
{
	const char *const what = split ? "refill, two ACKs" : "refill, one ACK";
	struct flow f = steady_flow(peer, 24, HIGH_DELAY_US);
	uint16_t const refill = delay_refill_loss(&f, HIGH_RTT_MS, what);
	size_t const delay = delay_cut(&f);
	test_now_ms += HIGH_RTT_MS;
	if (split)
		receive_state(&f, (uint16_t)(refill - 1), 0, HIGH_DELAY_US);
	receive_state(&f, refill, 0, HIGH_DELAY_US);
	test_expect(delay_cut(&f) > delay, "%s %s: the refill's delay takes %zu bytes", what, peer->name, delay_cut(&f) - delay);
	size_t const window = (size_t)test_max_window;
	finish(&f, what);
	return window;
}

// Packets that the window already answered for count for nothing in an ACK that covers others too.
static void check_refill_after_delay_and_loss(const struct test_peer *peer)
{
	size_t const together = window_after_refill(peer, 0);
	size_t const apart = window_after_refill(peer, 1);
	test_expect(together == apart, "refill %s: one ACK leaves %zu bytes, two ACKs %zu", peer->name, together, apart);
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
	receive_ack(&f, (uint16_t)(tail - 1), 0);
	mark(&f);
	test_now_ms += HIGH_RTT_MS;
	receive_state(&f, (uint16_t)(tail - 1), sack_bits((uint16_t)(tail - 1), (uint16_t)(refill + 1), (uint16_t)(refill + 3)), 0);
	expect_cut(&f, 0, f.window - refill_window / 2, 1, what);
	finish(&f, what);
}

// The delay takes `delay_acks` packets' share of a halving, and a loss the rest. The window grows, and
// a second loss shows a round trip after the first. If the packet went out under the same window,
// its loss takes nothing. If the delay let it out after taking a few bytes, its loss takes a few.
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

	receive_ack(&f, (uint16_t)(lost - 1), LOW_DELAY_US);
	test_expect((size_t)test_max_window > f.window - f.window / 2 + f.payload, "%s %s: the window grows to %ld bytes",
		what, peer->name, test_max_window);
	(void)fill_window(&f, 3);
	receive_dupacks(&f, (uint16_t)(lost - 1), LOW_DELAY_US);
	size_t const second = loss_cut(&f) - loss;
	test_expect(second <= (lose_refill ? f.payload / 10 : 0) && f.st->loss_cuts - f.at.loss_cuts == 1,
		"%s %s: the second loss takes %zu bytes", what, peer->name, second);
	utp_destroy(f.c.ctx);
}

// At the two-packet floor, a loss of a packet sent under three packets takes nothing, but still
// holds off the next cut for MAX_WINDOW_DECAY (100 ms).
static void check_loss_at_floor(const struct test_peer *peer)
{
	const char *const what = "loss at the floor";
	struct flow f = steady_flow(peer, 3, LOW_DELAY_US);
	grow_to_sndbuf(&f, 3, HIGH_DELAY_US);
	(void)fill_window(&f, 3);
	(void)utp_setsockopt(f.c.s, UTP_SNDBUF, 1000 * 1000);
	receive_ack(&f, (uint16_t)(f.last - 1), HIGH_DELAY_US);
	receive_dupacks(&f, (uint16_t)(f.last - 1), 0);
	expect_cut(&f, f.payload, 0, 0, what);

	set_delay_history(&f, (uint16_t)(f.last - 1), LOW_DELAY_US);
	test_now_ms += RTT_MS;
	receive_state(&f, f.last, 0, LOW_DELAY_US);
	uint16_t const lost = send_packets(&f, 1);
	receive_state(&f, lost, 0, LOW_DELAY_US);
	uint16_t const next = fill_window(&f, 3);
	test_now_ms += RTT_MS;
	receive_loss(&f, next, 0);
	expect_cut(&f, f.payload, 0, 0, what);
	utp_destroy(f.c.ctx);
}

// On a round trip shorter than MAX_WINDOW_DECAY (100 ms), the next loss shares the halving of a
// loss cut before it: together they take half of what the delay left.
static void check_short_round_trip(const struct test_peer *peer)
{
	const char *const what = "short round trip";
	struct flow f = steady_flow(peer, 24, HIGH_DELAY_US);
	(void)utp_setsockopt(f.c.s, UTP_TARGET_DELAY, 1000); // the round trip caps the delay
	uint16_t const refill = delay_refill_loss(&f, RTT_MS, what);
	size_t const delay = delay_cut(&f);
	test_now_ms += RTT_MS;
	receive_loss(&f, refill, 0);
	expect_cut(&f, delay, f.window - delay - (f.window - delay) / 2, 1, what);

	receive_state(&f, f.last, 0, 0);
	size_t const loss = loss_cut(&f);
	uint16_t const next = fill_window(&f, 4);
	test_now_ms += RTT_MS;
	receive_loss(&f, next, 0);
	expect_cut(&f, delay, loss, 1, what);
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
	receive_state(&f, first, 0, SMALL_OVERSHOOT_US);
	size_t const delay = delay_cut(&f);
	test_expect(delay > 0 && delay < f.payload / 10, "%s %s: delay takes %zu bytes", what, peer->name, delay);
	receive_loss(&f, (uint16_t)(first + 1), 0);
	expect_halved(&f, delay, what);

	receive_state(&f, f.last, 0, 0);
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
// past its start: a loss halves the grown window, and the delay of the ACK that shows it, or of
// the later ones, takes nothing more.
static void check_growth_then_loss(const struct test_peer *peer)
{
	enum { SMALL_OVERSHOOT_US = LOW_DELAY_US + DELAY_TARGET_US + 500 };
	const char *const what = "growth, then loss";
	struct flow f = steady_flow(peer, 0, SMALL_OVERSHOOT_US);
	uint16_t const first = fill_window(&f, 16);
	uint16_t const middle = (uint16_t)(first + (uint16_t)(f.last - first) / 2);

	receive_ack(&f, first, SMALL_OVERSHOOT_US);
	test_expect(delay_cut(&f) > 0, "%s %s: delay takes %zu bytes", what, peer->name, delay_cut(&f));
	set_delay_history(&f, first, LOW_DELAY_US);
	receive_state(&f, middle, 0, LOW_DELAY_US);
	test_expect((size_t)test_max_window > f.window, "%s %s: grow from %zu to %ld bytes", what, peer->name, f.window, test_max_window);
	mark(&f);

	set_delay_history(&f, middle, HIGH_DELAY_US);
	receive_loss(&f, (uint16_t)(middle + 1), HIGH_DELAY_US);
	expect_halved(&f, 0, what);
	receive_state(&f, f.last, 0, HIGH_DELAY_US);
	expect_halved(&f, 0, what);
	finish(&f, what);
}

// One selective ACK shows the loss of an MTU probe, which is resent without a cut, and of the
// packet after it, which halves the window. The resent probe counts as sent after that cut: if it
// is lost too, its loss halves the window again.
static void check_resend_before_cut(const struct test_peer *peer)
{
	const char *const what = "resend before the cut";
	struct flow f = { .c = test_probe_out(peer, 1452, SYN_SEQ) };
	f.st = utp_get_stats(f.c.s);
	mark(&f);
	uint16_t const probe = f.c.probe;
	uint16_t const acked = (uint16_t)(probe - 1);
	f.last = test_seq_of(test_sent);
	test_now_ms += HIGH_RTT_MS;
	receive_state(&f, acked, sack_bits(acked, (uint16_t)(probe + 2), (uint16_t)(probe + 4)), 0);
	expect_halved(&f, 0, what);

	receive_state(&f, acked, sack_bits(acked, (uint16_t)(probe + 2), f.last), 0);
	uint16_t const next = fill_window(&f, 3);
	test_now_ms += HIGH_RTT_MS;
	receive_state(&f, acked, sack_bits(acked, (uint16_t)(probe + 1), (uint16_t)(next + 2)), 0);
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
		receive_state(&f, ++acked, 0, LOW_DELAY_US);
	set_delay_history(&f, acked, HIGH_DELAY_US);

	receive_state(&f, ++acked, 0, HIGH_DELAY_US);
	expect_cut(&f, f.payload / 2, 0, 0, what);
	receive_loss(&f, (uint16_t)(acked + 1), HIGH_DELAY_US);
	expect_halved(&f, f.payload / 2, what);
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

	set_delay_history(&f, acked, HIGH_DELAY_US);
	acked = (uint16_t)(acked + 8);
	receive_state(&f, acked, 0, HIGH_DELAY_US);
	receive_loss(&f, (uint16_t)(acked + 1), HIGH_DELAY_US);
	size_t const cut = delay_cut(&f) + loss_cut(&f);
	test_expect(delay_cut(&f) == 4 * f.payload && cut >= sndbuf / 2 && cut <= sndbuf / 2 + 1,
		"%s %s: delay takes %zu bytes and loss %zu of %zu", what, peer->name, delay_cut(&f), loss_cut(&f), sndbuf);
	finish(&f, what);
}

// The application lowers UTP_SNDBUF below the window that delay and a loss left: the rest of the
// flight takes nothing more.
static void check_lowered_sndbuf(const struct test_peer *peer)
{
	const char *const what = "delay, loss, lower UTP_SNDBUF";
	struct flow f = steady_flow(peer, 24, HIGH_DELAY_US);
	uint16_t const acked = (uint16_t)(fill_window(&f, 16) + 4);
	receive_ack(&f, acked, HIGH_DELAY_US);
	receive_loss(&f, (uint16_t)(acked + 1), HIGH_DELAY_US);
	expect_halved(&f, delay_cut(&f), what);

	size_t const sndbuf = 9 * f.payload;
	(void)utp_setsockopt(f.c.s, UTP_SNDBUF, (int)sndbuf);
	for (uint16_t seq = (uint16_t)(acked + 5); seq != (uint16_t)(f.last + 1); ++seq)
		receive_state(&f, acked, sack_bits(acked, (uint16_t)(acked + 2), seq), HIGH_DELAY_US);
	test_expect((size_t)test_max_window + 1 >= sndbuf && (size_t)test_max_window <= sndbuf,
		"%s %s: the window stays at UTP_SNDBUF (%ld, want %zu)", what, peer->name, test_max_window, sndbuf);
	mark(&f); // the counters leave out what UTP_SNDBUF took
	finish(&f, what);
}

// A delay spike holds a flight past its timeout. The ACK that shows it brings the window back, and
// reports the delay: all of the flight takes its share but the oldest packet, which was resent.
static void check_undone_timeout(const struct test_peer *peer)
{
	const char *const what = "undone timeout";
	struct flow f = steady_flow(peer, 16, HIGH_DELAY_US);
	uint64_t const sent_ms = test_now_ms;
	uint16_t const first = fill_window(&f, 8);
	send_probe(&f, what);
	test_now_ms += 600;
	utp_check_timeouts(f.c.ctx);
	test_expect(f.st->loss_cuts == f.at.loss_cuts + 1, "%s %s: times out", what, peer->name);

	test_now_ms += 1;
	receive_state(&f, f.last, 0, (uint32_t)((test_now_ms - sent_ms) * 1000)); // echoes the originals
	expect_cut(&f, (uint16_t)(f.last - first) * f.payload / 2, 0, 0, what);
	finish(&f, what);
}

static void check_family(const struct test_peer *peer)
{
	check_loss_then_delay(peer);
	check_late_originals(peer);
	check_probe_repair(peer, 0);
	check_probe_repair(peer, 1);
	check_lost_probe(peer);
	check_delay_then_loss(peer, 0);
	check_delay_then_loss(peer, 1);
	check_two_packet_floor(peer);
	check_tail_loss_with_refill(peer);
	check_refill_loss_after_tail_loss(peer);
	check_burst_in_refill(peer);
	check_loss_after_two_halvings(peer);
	check_refill_after_delay_and_loss(peer);
	check_two_losses_in_one_ack(peer);
	check_growth_between_losses(peer, 1, LOW_DELAY_US + DELAY_TARGET_US + 500, 0);
	check_growth_between_losses(peer, 1, LOW_DELAY_US + DELAY_TARGET_US + 500, 1);
	check_growth_between_losses(peer, 3, HIGH_DELAY_US, 0);
	check_loss_at_floor(peer);
	check_short_round_trip(peer);
	check_loss_after_small_delay(peer);
	check_losses_in_a_row(peer);
	check_growth_then_loss(peer);
	check_resend_before_cut(peer);
	check_growth_at_sndbuf(peer);
	check_lowered_sndbuf_in_slow_start(peer);
	check_lowered_sndbuf(peer);
	check_undone_timeout(peer);
}

int main(void)
{
	return test_each_family(check_family);
}
