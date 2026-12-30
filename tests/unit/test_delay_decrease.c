/*
 * A queueing delay over the target shrinks the congestion window by BEP 29's formula: 3000 bytes
 * per round trip x (delay - target) / target, whatever the size of the window. More than 5 targets
 * for longer than a round trip mean that the path got slower: that also cuts the window, once, to
 * what fills the path up to the target.
 */
#include "utp_test.h"

enum {
	BASE_RTT_MS = 50,
	BASE_DELAY_US = 1000, // what the peer reports while the queue is empty
	TARGET_US = 20000,
	SLOWER_PATH_US = 5 * TARGET_US, // the longest delay that gets the formula only
	SYN_SEQ = 0x3001
};

// A connection, and the queueing delay on its path.
struct flow {
	struct test_conn c;
	size_t payload; // of a full packet
	uint32_t queue_us;
};

static void receive_state(struct flow *f, uint16_t ack_nr, uint64_t sack)
{
	test_conn_state(&f->c, ack_nr, sack, BASE_DELAY_US + f->queue_us);
}

static void set_queue(struct flow *f, uint32_t queue_us)
{
	f->queue_us = queue_us;
	test_conn_set_delay(&f->c, BASE_DELAY_US + queue_us);
}

// Fill the window with full packets. Returns how many.
static uint16_t send_flight(struct flow *f)
{
	size_t const before = test_sent_count;
	while (utp_write(f->c.s, test_data, sizeof test_data / f->payload * f->payload) > 0) {}
	return (uint16_t)(test_sent_count - before);
}

// An ACK for each `per_ack` packets of the last `packets` sent, or one for all of them if 0.
static void ack_flight(struct flow *f, uint16_t packets, uint16_t per_ack)
{
	uint16_t const last = test_seq_of(test_sent);
	for (; per_ack != 0 && packets > per_ack; packets = (uint16_t)(packets - per_ack))
		receive_state(f, (uint16_t)(last - packets + per_ack), 0);
	receive_state(f, last, 0);
}

// Fill the window 100 ms after the last ACK, and ACK all of it a round trip later: longer after the
// last ACK than any round trip before. Returns the bytes that the window lost.
static long round_trip(struct flow *f, uint16_t per_ack)
{
	long const before = test_max_window;
	test_now_ms += 100;
	uint16_t const packets = send_flight(f);
	test_now_ms += BASE_RTT_MS + f->queue_us / 1000;
	ack_flight(f, packets, per_ack);
	return before - test_max_window;
}

// A connection with a window of `packets` packets, all of them acked, on a path with a queue of
// `queue_us`.
static struct flow new_flow(const struct test_peer *peer, size_t packets, uint32_t queue_us)
{
	enum { NO_LIMIT = 1 << 22 };
	int const mtu = test_family_floor(peer);
	struct flow f = { .c = test_connected(peer, (uint64_t)mtu, BASE_RTT_MS, SYN_SEQ),
		.payload = (size_t)mtu - TEST_HEADER };
	test_peer_window = NO_LIMIT;
	(void)utp_setsockopt(f.c.s, UTP_TARGET_DELAY, TARGET_US);
	(void)utp_setsockopt(f.c.s, UTP_SNDBUF, (int)(packets * f.payload));
	for (int i = 0; i < 14; ++i)
		(void)round_trip(&f, 0);
	test_expect(test_max_window == (long)(packets * f.payload),
		"%s: a window of %zu packets (%ld bytes)", peer->name, packets, test_max_window);
	(void)utp_setsockopt(f.c.s, UTP_SNDBUF, NO_LIMIT);
	set_queue(&f, queue_us);
	return f;
}

// The bytes that the formula takes in a round trip, a whole number in each check. libutp can take
// one more, as it keeps the part of a byte that an ACK before added.
static long formula(const struct flow *f)
{
	return (long)(0.5 - test_ledbat_gain(1, 1, f->queue_us, TARGET_US));
}

// A round trip takes the same bytes off a small window and a large one, in one ACK or in many.
static void check_formula(const struct test_peer *peer, size_t packets, uint32_t queue_us,
	uint16_t per_ack)
{
	struct flow f = new_flow(peer, packets, queue_us);
	long const before = test_max_window, cut = round_trip(&f, per_ack);
	utp_socket_stats const *st = utp_get_stats(f.c.s);
	test_expect(cut >= formula(&f) && cut <= formula(&f) + 1
		&& st->delay_cut_bytes == (uint64_t)cut && st->loss_cuts == 0,
		"formula %s: %u us of queue take %ld of %ld bytes, %u packets per ACK (want %ld)",
		peer->name, queue_us, cut, before, per_ack, formula(&f));
	utp_destroy(f.c.ctx);
}

static void check_formulas(const struct test_peer *peer)
{
	static uint32_t const queues[] = {
		TARGET_US * 101 / 100, TARGET_US * 3 / 2, TARGET_US * 3, SLOWER_PATH_US,
	};
	for (size_t i = 0; i < sizeof queues / sizeof queues[0]; ++i)
		for (size_t packets = 24; packets <= 240; packets *= 10)
			for (uint16_t per_ack = 0; per_ack < 3; ++per_ack)
				check_formula(peer, packets, queues[i], per_ack);
	// The formula goes on over 5 targets. A window of 24 packets would reach the floor.
	for (uint16_t per_ack = 0; per_ack < 3; ++per_ack)
		check_formula(peer, 240, 8 * TARGET_US, per_ack);
}

// ACKs that each add or take less than a byte, in turn, keep the window within a byte of their sum.
static void check_fractions(const struct test_peer *peer)
{
	enum { ACKS = 120, WINDOW = 200 };
	struct flow f = new_flow(peer, WINDOW, TARGET_US);
	double const start = (double)test_max_window;
	double sum = 0;
	uint16_t ack_nr = f.c.peer_ack;
	(void)send_flight(&f);
	test_now_ms += BASE_RTT_MS + TARGET_US / 1000;
	int exact = 0, small = 0;
	for (int i = 0; i < ACKS; ++i) {
		set_queue(&f, i % 3 == 0 ? TARGET_US - 700 : TARGET_US + 900);
		receive_state(&f, ++ack_nr, 0);
		double const gain = test_ledbat_gain(1, WINDOW, f.queue_us, TARGET_US);
		sum += gain;
		double const off = start + sum - (double)test_max_window;
		small += gain > -1 && gain < 1;
		exact += off > -1.01 && off < 1.01; // the part of a byte yet to add, and rounding
	}
	test_expect(exact == ACKS && small == ACKS && sum < -10,
		"fractions %s: %d of %d ACKs count for less than a byte, %d add up (%.1f to %ld)",
		peer->name, small, (int)ACKS, exact, start, test_max_window);
	utp_destroy(f.c.ctx);
}

// Delay takes the window to two packets, and no lower.
static void check_floor(const struct test_peer *peer, uint32_t queue_us)
{
	struct flow f = new_flow(peer, 24, queue_us);
	for (int i = 0; i < 14; ++i)
		(void)round_trip(&f, 0);
	test_expect(test_max_window == (long)(2 * f.payload) && send_flight(&f) == 2,
		"floor %s: %u us of queue leave two packets (%ld bytes)",
		peer->name, queue_us, test_max_window);
	utp_destroy(f.c.ctx);
}

// A round trip in which the delay takes the formula's bytes and no more. Less if the flight was
// smaller than the one before.
static void expect_formula(struct flow *f, uint16_t per_ack, const char *what)
{
	long const cut = round_trip(f, per_ack);
	test_expect(cut > 0 && cut <= formula(f) + 1,
		"%s %s, %u packets per ACK: %ld bytes less, to %ld (at most %ld)",
		what, f->c.peer->name, per_ack, cut, test_max_window, formula(f) + 1);
}

// A round trip that cuts the window to what fills the path up to the target. Before the cut and
// after it, the ACKs take the formula's bytes.
static void expect_cut(struct flow *f, uint16_t per_ack, const char *what)
{
	double const base_us = BASE_RTT_MS * 1000.0;
	long const most = (long)(test_max_window * (base_us + TARGET_US) / (base_us + f->queue_us));
	(void)round_trip(f, per_ack);
	test_expect(test_max_window <= most && test_max_window >= most - formula(f) - 1,
		"%s %s, %u packets per ACK: cut to %ld (want %ld to %ld)",
		what, f->c.peer->name, per_ack, test_max_window, most - formula(f) - 1, most);
}

// The delay falls to just under the target, and the window grows.
static void expect_growth(struct flow *f, uint16_t per_ack)
{
	set_queue(f, TARGET_US - 1000);
	test_expect(round_trip(f, per_ack) < 0, "%s: the window grows under the target",
		f->c.peer->name);
}

// The cut comes once the delay was over 5 targets for longer than a round trip. It is the only one
// until the delay was under the target.
static void check_slower_path(const struct test_peer *peer, uint16_t per_ack)
{
	struct flow f = new_flow(peer, 800, SLOWER_PATH_US + 1);
	expect_formula(&f, per_ack, "over 5 targets for a round trip");
	set_queue(&f, SLOWER_PATH_US);
	expect_formula(&f, per_ack, "5 targets");
	set_queue(&f, SLOWER_PATH_US + 1);
	expect_formula(&f, per_ack, "over 5 targets again");
	expect_growth(&f, per_ack);
	set_queue(&f, SLOWER_PATH_US + 1);
	expect_formula(&f, per_ack, "over 5 targets, first round trip");
	expect_cut(&f, per_ack, "over 5 targets, second round trip");
	expect_formula(&f, per_ack, "after the cut");
	expect_formula(&f, per_ack, "two round trips after it");
	set_queue(&f, 8 * TARGET_US);
	expect_formula(&f, per_ack, "8 targets after it");
	set_queue(&f, 3 * TARGET_US);
	expect_formula(&f, per_ack, "down to 3 targets");
	set_queue(&f, 6 * TARGET_US);
	expect_formula(&f, per_ack, "back at 6 targets");
	expect_formula(&f, per_ack, "still at 6 targets");

	expect_growth(&f, per_ack);
	set_queue(&f, 6 * TARGET_US);
	expect_formula(&f, per_ack, "6 targets, first round trip");
	expect_cut(&f, per_ack, "6 targets, second round trip");
	utp_destroy(f.c.ctx);
}

enum { SLOWER_RTT_MS = BASE_RTT_MS + SLOWER_PATH_US / 1000 };

// Two ACKs show a delay of over 5 targets, the second `later_ms` after the first. It cuts the
// window only if that is longer than the smoothed round trip.
static void check_slower_path_wait(const struct test_peer *peer, uint64_t later_ms)
{
	enum { PACKETS = 5 };
	struct flow f = new_flow(peer, 800, SLOWER_PATH_US);
	for (int i = 0; i < 3; ++i) // the smoothed round trip settles
		(void)round_trip(&f, 1);
	set_queue(&f, SLOWER_PATH_US + 1);

	size_t const len = PACKETS * f.payload;
	(void)utp_write(f.c.s, test_data, len);
	uint16_t const first = test_seq_of(test_sent);
	test_now_ms += SLOWER_RTT_MS;
	receive_state(&f, first, 0);
	long const before = test_max_window;
	test_now_ms += later_ms - SLOWER_RTT_MS;
	(void)utp_write(f.c.s, test_data, len);
	uint16_t const second = test_seq_of(test_sent);
	test_now_ms += SLOWER_RTT_MS;
	receive_state(&f, second, 0);

	uint32_t rtt_us = 0;
	(void)utp_get_rtt(f.c.s, &rtt_us);
	long const cut = before - test_max_window;
	int const cuts = cut > before / 3;
	test_expect(second == (uint16_t)(first + PACKETS) && rtt_us / 1000 == SLOWER_RTT_MS
		&& (cuts || cut <= formula(&f) + 1) && cuts == (later_ms > SLOWER_RTT_MS),
		"wait %s: over 5 targets for %u ms of a round trip of %u us takes %ld of %ld bytes",
		peer->name, (unsigned)later_ms, rtt_us, cut, before);
	utp_destroy(f.c.ctx);
}

// The path pauses for `pause_us` and then goes on, so the ACKs of one flight come in a burst. They
// take the formula's bytes off the window, and nothing cuts it. Before the pause and after it the
// queue is `queue_us`: over the target if other senders hold it there.
static void check_pause(const struct test_peer *peer, uint32_t queue_us, uint32_t pause_us,
	uint16_t per_ack)
{
	enum { ROUNDS = 3 };
	struct flow f = new_flow(peer, 800, queue_us);
	for (int i = 0; i < ROUNDS; ++i)
		(void)round_trip(&f, per_ack);
	long const start = test_max_window;
	// the most that a round trip takes without a pause
	long const steady = queue_us > TARGET_US ? formula(&f) + 1 : 0;
	uint16_t const packets = send_flight(&f);
	test_now_ms += BASE_RTT_MS + pause_us / 1000;
	f.queue_us = pause_us;
	long const least = start - formula(&f) - 1;
	ack_flight(&f, packets, per_ack);
	long const paused = test_max_window;
	set_queue(&f, queue_us);
	for (int i = 0; i < ROUNDS; ++i)
		(void)round_trip(&f, per_ack);
	test_expect(paused >= least && test_max_window >= paused - ROUNDS * steady,
		"pause %s, %u us at a queue of %u, %u packets per ACK: %ld to %ld (at least %ld), then %ld",
		peer->name, pause_us, queue_us, per_ack, start, paused, least, test_max_window);
	utp_destroy(f.c.ctx);
}

// Two pauses, and the connection idles from one to the next. The ACKs of each come in one burst,
// and the time between them is no delay: nothing cuts the window.
static void check_pauses_around_idle(const struct test_peer *peer)
{
	enum { PAUSE_MS = 600, IDLE_MS = 1000 };
	struct flow f = new_flow(peer, 800, 0);
	f.queue_us = PAUSE_MS * 1000;
	for (int i = 0; i < 2; ++i) {
		test_now_ms += IDLE_MS;
		long const start = test_max_window;
		uint16_t const packets = send_flight(&f);
		test_now_ms += BASE_RTT_MS + PAUSE_MS;
		ack_flight(&f, packets, 1);
		test_expect(test_max_window >= start - formula(&f) - 1,
			"pause %d around idle %s: %ld to %ld (at least %ld)", i + 1, peer->name, start,
			test_max_window, start - formula(&f) - 1);
	}
	utp_destroy(f.c.ctx);
}

enum { SHORT_TARGET_US = 50, SHORT_QUEUE_US = 300, SHORT_RTT_US = 400 };

// On a round trip that rounds to 0 ms, ACKs a millisecond apart are not idle time: a slower path
// cuts the window.
static void check_slower_path_on_short_rtt(const struct test_peer *peer)
{
	struct flow f = new_flow(peer, 800, 0);
	(void)utp_setsockopt(f.c.s, UTP_TARGET_DELAY, SHORT_TARGET_US);
	set_queue(&f, SHORT_QUEUE_US);
	long const before = test_max_window;
	for (int i = 0; i < 4; ++i) {
		test_now_ms += 1;
		test_now_extra_us = 0;
		uint16_t const packets = send_flight(&f);
		test_now_extra_us = SHORT_RTT_US;
		ack_flight(&f, packets, 1);
	}
	uint32_t rtt_us = 0;
	(void)utp_get_rtt(f.c.s, &rtt_us);
	long const formula_bytes = (long)(0.5
		- 4 * test_ledbat_gain(1, 1, SHORT_QUEUE_US, SHORT_TARGET_US));
	test_expect(rtt_us < 500 && test_max_window < before - formula_bytes - before / 10,
		"short round trip %s: a slower path cuts %ld bytes to %ld, the formula takes %ld (%u us)",
		peer->name, before, test_max_window, formula_bytes, rtt_us);
	utp_destroy(f.c.ctx);
}

// A loss halves the window while more than that is in flight. The rest of the flight is part of one
// round trip, and takes no more than the bytes of one.
static void check_after_loss(const struct test_peer *peer)
{
	enum { FLIGHT = 60 };
	struct flow f = new_flow(peer, FLIGHT, TARGET_US * 3 / 2);
	long const half = test_max_window / 2;
	uint16_t const acked = f.c.peer_ack;
	(void)send_flight(&f);
	test_now_ms += BASE_RTT_MS + f.queue_us / 1000;

	// The first packet is lost. A selective ACK of the three after it shows it, and the delay. The
	// others follow one by one.
	uint64_t sack = 7;
	receive_state(&f, acked, sack);
	for (int i = 3; i < FLIGHT - 1; ++i) {
		sack |= (uint64_t)1 << i;
		receive_state(&f, acked, sack);
	}
	long const cut = half - test_max_window;
	long const least = formula(&f) * (FLIGHT - 1) / FLIGHT;
	test_expect(utp_get_stats(f.c.s)->loss_cuts == 1 && cut >= least && cut <= formula(&f) + 1,
		"after a loss %s: the rest of the flight takes %ld of %ld bytes (want %ld to %ld)",
		peer->name, cut, half, least, formula(&f) + 1);
	utp_destroy(f.c.ctx);
}

// The packets that a timeout resends take no more than the formula's bytes.
static void check_after_timeout(const struct test_peer *peer)
{
	enum { MEASURED = 4 };
	struct flow f = new_flow(peer, 24, 0);
	uint16_t ack_nr = f.c.peer_ack;
	(void)send_flight(&f);
	for (int i = 0; i < 2; ++i) { // the tail loss probe, then the timeout
		test_now_ms += 10000;
		utp_check_timeouts(f.c.ctx);
	}
	test_expect(test_timeouts == 1 && test_max_window == (long)f.payload,
		"timeout %s: one packet (%ld bytes)", peer->name, test_max_window);
	for (int i = 0; i < 16; ++i) { // grow it again
		test_now_ms += BASE_RTT_MS;
		receive_state(&f, ++ack_nr, 0);
	}
	long const before = test_max_window;
	set_queue(&f, 2 * TARGET_US);
	for (int i = 0; i < MEASURED; ++i)
		receive_state(&f, ++ack_nr, 0);
	long const cut = before - test_max_window;
	long const most = (long)(formula(&f) * MEASURED * f.payload / test_max_window) + 1;
	test_expect(cut > 0 && cut <= most, "timeout %s: %d ACKs take %ld of %ld bytes (at most %ld)",
		peer->name, (int)MEASURED, cut, before, most);
	utp_destroy(f.c.ctx);
}

// test_probe_out() leaves a padded MTU probe the oldest packet in flight. The formula counts the
// payload acked, not the probe's padding: with the probe in flight, and with it acked.
static void check_with_probe(void)
{
	enum { MTU = 1452 };
	struct flow f = { .c = test_probe_out(&test_ipv4, MTU, SYN_SEQ) };
	f.payload = test_sent_len - TEST_HEADER;
	uint16_t const before = (uint16_t)(f.c.probe - 1), last = test_seq_of(test_sent);
	uint32_t const probes_lost = utp_get_stats(f.c.s)->mtu_probes_lost;
	test_expect(test_dontfrag_len > test_sent_len && (uint16_t)(last - before) >= 3,
		"probe: a padded one goes out with two packets or more after it");
	test_expect(utp_setsockopt(f.c.s, UTP_TARGET_DELAY, TARGET_US) == 0, "probe: set the target");
	long const start = test_max_window;
	f.c.peer_ack = before;
	test_now_ms += BASE_RTT_MS;
	set_queue(&f, 2 * TARGET_US);
	receive_state(&f, before, test_sack_bit(before, (uint16_t)(before + 2)));
	long const in_flight = test_max_window;
	test_expect(in_flight < start && utp_get_stats(f.c.s)->mtu_probes_lost == probes_lost,
		"probe: the window shrinks from %ld to %ld with the probe in flight", start, in_flight);
	receive_state(&f, last, 0);
	double const payload = (double)((uint16_t)(last - before) * f.payload);
	double const least = formula(&f) * payload / start, most = formula(&f) * payload / in_flight;
	long const cut = start - test_max_window;
	test_expect(cut >= least - 1 && cut <= most + 1,
		"probe: %.0f bytes of payload take %ld bytes (want %.1f to %.1f)",
		payload, cut, least, most);
	size_t const sent = test_sent_count;
	(void)utp_write(f.c.s, test_data, f.payload);
	test_expect(test_sent_count > sent, "probe: write again once the flight is acked");
	utp_destroy(f.c.ctx);
}

// Back-to-back flights over 5 targets cut even when the first high-delay ACK arrives 1 ms less
// than a round trip after a <= 5-target ACK and the next flight arrives 1 RTT + 2 ms later.
static void check_slower_path_phase_offset(const struct test_peer *peer)
{
	enum { PACKETS = 5 };
	struct flow f = new_flow(peer, 800, SLOWER_PATH_US);
	for (int i = 0; i < 3; ++i)
		(void)round_trip(&f, 1);

	// Baseline <= 5-target flight at T, then a > 5-target flight at T + SLOWER_RTT_MS - 1.
	size_t const len = PACKETS * f.payload;
	test_now_ms += SLOWER_RTT_MS;
	(void)utp_write(f.c.s, test_data, len);
	uint16_t const p0 = test_seq_of(test_sent);
	test_now_ms += SLOWER_RTT_MS;
	receive_state(&f, p0, 0);

	set_queue(&f, SLOWER_PATH_US + 1);
	(void)utp_write(f.c.s, test_data, len);
	uint16_t const p1 = test_seq_of(test_sent);
	test_now_ms += SLOWER_RTT_MS - 1;
	receive_state(&f, p1, 0);

	// Next flight finishes 1 RTT + 2 ms later (active traffic, well within the 2 * RTT idle limit).
	long const before = test_max_window;
	test_now_ms += 2;
	(void)utp_write(f.c.s, test_data, len);
	uint16_t const p2 = test_seq_of(test_sent);
	test_now_ms += SLOWER_RTT_MS;
	receive_state(&f, p2, 0);
	test_expect(before - test_max_window > before / 3,
		"phase offset %s: cuts from %ld to %ld after 1 RTT + 2 ms",
		peer->name, before, test_max_window);
	utp_destroy(f.c.ctx);
}

// On a sudden slowdown with sparse 1-packet flights, smoothed rtt_ms() lags behind the new RTT;
// the second high-delay ACK must still cut instead of mistaking the new RTT for idle time.
static void check_slower_path_sudden_slowdown(const struct test_peer *peer)
{
	enum {
		FAST_RTT_MS = 10,
		SLOW_QUEUE_US = 120000,
		SLOW_RTT_MS = FAST_RTT_MS + SLOW_QUEUE_US / 1000
	};
	uint64_t const mtu = (uint64_t)test_family_floor(peer);
	struct flow f = { .c = test_connected(peer, mtu, FAST_RTT_MS, SYN_SEQ),
		.payload = (size_t)mtu - TEST_HEADER };
	test_peer_window = 1 << 22;
	(void)utp_setsockopt(f.c.s, UTP_TARGET_DELAY, TARGET_US);
	for (int i = 0; i < 6; ++i)
		(void)test_conn_round_trip(&f.c, FAST_RTT_MS, BASE_DELAY_US);
	set_queue(&f, SLOW_QUEUE_US);

	// Flight 1 enters SLOWER_PATH_MAYBE; flight 2 arrives one new RTT later and must cut.
	(void)utp_write(f.c.s, test_data, f.payload);
	test_now_ms += SLOW_RTT_MS;
	receive_state(&f, test_seq_of(test_sent), 0);
	long const before = test_max_window;
	(void)utp_write(f.c.s, test_data, f.payload);
	test_now_ms += SLOW_RTT_MS;
	receive_state(&f, test_seq_of(test_sent), 0);
	test_expect(before - test_max_window > before / 3,
		"sudden slowdown %s: sparse flights cut from %ld to %ld",
		peer->name, before, test_max_window);
	utp_destroy(f.c.ctx);
}

static struct flow short_rtt_flow(const struct test_peer *peer)
{
	struct flow f = new_flow(peer, 800, 0);
	(void)utp_setsockopt(f.c.s, UTP_TARGET_DELAY, SHORT_TARGET_US);
	for (int i = 0; i < 4; ++i) {
		test_now_ms += 1;
		test_now_extra_us = 0;
		uint16_t const packets = send_flight(&f);
		test_now_extra_us = SHORT_RTT_US;
		ack_flight(&f, packets, 0);
	}
	set_queue(&f, SHORT_QUEUE_US);
	return f;
}

static long short_rtt_formula_max(void)
{
	return (long)(0.5 - test_ledbat_gain(1, 1, SHORT_QUEUE_US, SHORT_TARGET_US)) + 1;
}

// A single brief pause on a sub-0.5 ms path whose ACK burst straddles a 1 ms tick boundary
// (20 us between ACKs) must not trigger a slower-path cut.
static void check_short_rtt_pause_straddling_ms(const struct test_peer *peer)
{
	struct flow f = short_rtt_flow(peer);
	test_now_ms += 1;
	test_now_extra_us = 590;
	uint16_t const packets = send_flight(&f);
	uint16_t const first = (uint16_t)(test_seq_of(test_sent) - packets + 1);
	long const before = test_max_window;
	test_now_extra_us = 990;
	receive_state(&f, first, 0);
	test_now_ms += 1;
	test_now_extra_us = 10; // 20 us later, across a 1 ms tick
	receive_state(&f, (uint16_t)(first + 1), 0);
	long const cut = before - test_max_window;
	long const most = short_rtt_formula_max();
	test_expect(cut >= 0 && cut <= most,
		"straddling ms %s: 20 us apart cuts %ld of %ld bytes (at most %ld, no slower-path cut)",
		peer->name, cut, before, most);
	utp_destroy(f.c.ctx);
}

// A backward millisecond clock step while SLOWER_PATH_MAYBE must not underflow into an immediate
// slower-path cut.
static void check_slower_path_backward_clock(const struct test_peer *peer)
{
	struct flow f = new_flow(peer, 800, SLOWER_PATH_US + 1);
	(void)utp_write(f.c.s, test_data, 2 * f.payload);
	uint16_t const p1 = test_seq_of(test_sent);
	test_now_ms += SLOWER_RTT_MS;
	receive_state(&f, (uint16_t)(p1 - 1), 0); // enters SLOWER_PATH_MAYBE
	long const before = test_max_window;
	test_now_ms -= 5;
	receive_state(&f, p1, 0);
	long const cut = before - test_max_window;
	test_expect(cut >= 0 && cut <= formula(&f) + 1,
		"backward clock %s: takes %ld of %ld bytes (no slower-path cut)",
		peer->name, cut, before);
	utp_destroy(f.c.ctx);
}

// An ACK with no delay sample (reply_micro == 0) after an idle gap must not mask the idle gap
// and let a subsequent brief high-delay spike trigger a slower-path cut.
static void check_slower_path_zero_delay_ack_after_idle(const struct test_peer *peer)
{
	struct flow f = new_flow(peer, 800, SLOWER_PATH_US + 1);
	(void)utp_write(f.c.s, test_data, f.payload);
	test_now_ms += SLOWER_RTT_MS;
	receive_state(&f, test_seq_of(test_sent), 0); // enters SLOWER_PATH_MAYBE

	test_now_ms += 5000;
	(void)utp_write(f.c.s, test_data, 2 * f.payload);
	uint16_t const p1 = test_seq_of(test_sent);
	test_now_ms += SLOWER_RTT_MS;
	test_conn_state(&f.c, (uint16_t)(p1 - 1), 0, 0); // no delay sample; skips apply_ccontrol()

	long const before = test_max_window;
	test_now_ms += 1;
	receive_state(&f, p1, 0);
	long const cut = before - test_max_window;
	test_expect(cut >= 0 && cut <= formula(&f) + 1,
		"zero-delay ACK after idle %s: takes %ld of %ld bytes (no slower-path cut)",
		peer->name, cut, before);
	utp_destroy(f.c.ctx);
}

// On a sub-ms path, two isolated pauses separated by 2 ms of idle (> 1 ms floor and > 2 * RTT)
// must not combine into a slower-path cut.
static void check_short_rtt_idle_gap(const struct test_peer *peer)
{
	struct flow f = short_rtt_flow(peer);
	test_now_ms += 1;
	test_now_extra_us = 0;
	(void)utp_write(f.c.s, test_data, f.payload);
	test_now_extra_us = SHORT_RTT_US;
	receive_state(&f, test_seq_of(test_sent), 0); // pause #1

	// Idle 2 ms (> 1 ms floor and > 2 * RTT), then a second isolated pause.
	test_now_ms += 2;
	test_now_extra_us = 0;
	(void)utp_write(f.c.s, test_data, f.payload);
	test_now_extra_us = SHORT_RTT_US;
	long const before = test_max_window;
	receive_state(&f, test_seq_of(test_sent), 0);
	long const cut = before - test_max_window;
	long const most = short_rtt_formula_max();
	test_expect(cut >= 0 && cut <= most,
		"short-rtt idle %s: 2 ms apart takes %ld of %ld bytes (at most %ld, no slower-path cut)",
		peer->name, cut, before, most);
	utp_destroy(f.c.ctx);
}

// A tiny negative total_gain in [-2^-54, 0) must not round window_fraction up to 1.0 and grow
// max_window by 1 byte on a subsequent zero-gain ACK.
static void check_tiny_negative_fraction(const struct test_peer *peer)
{
	enum { DEFAULT_TARGET_US = 100000 };
	struct flow f = new_flow(peer, 24, 0);
	(void)utp_setsockopt(f.c.s, UTP_TARGET_DELAY, DEFAULT_TARGET_US);
	set_queue(&f, 2 * DEFAULT_TARGET_US);
	for (int i = 0; i < 16; ++i)
		(void)round_trip(&f, 0);
	long const floor = (long)(2 * f.payload);
	test_expect(test_max_window == floor, "tiny fraction %s: at floor %ld", peer->name, floor);

	// 186 us then 14 us overshoot at window_factor = 0.5 yields total_gain = -2^-55.
	uint16_t const packets = send_flight(&f);
	test_expect(packets == 2, "tiny fraction %s: 2 packets in flight", peer->name);
	uint16_t const p0 = (uint16_t)(test_seq_of(test_sent) - 1);
	test_now_ms += BASE_RTT_MS + 200;
	set_queue(&f, DEFAULT_TARGET_US + 186);
	receive_state(&f, p0, 0);
	set_queue(&f, DEFAULT_TARGET_US + 14);
	receive_state(&f, (uint16_t)(p0 + 1), 0);

	(void)send_flight(&f);
	test_now_ms += BASE_RTT_MS + 100;
	set_queue(&f, DEFAULT_TARGET_US);
	receive_state(&f, test_seq_of(test_sent), 0);
	test_expect(test_max_window == floor,
		"tiny fraction %s: zero-gain ACK keeps floor (%ld, want %ld)",
		peer->name, test_max_window, floor);
	utp_destroy(f.c.ctx);
}

// After UTP_SNDBUF clamps a large window down and a round trip elapses, the next flight's
// window_factor uses the new flight rather than the stale pre-clamp inflight_peak.
static void check_fresh_window_factor_after_clamp(const struct test_peer *peer)
{
	struct flow f = new_flow(peer, 240, 2 * TARGET_US);
	(void)utp_setsockopt(f.c.s, UTP_SNDBUF, (int)(24 * f.payload));
	(void)round_trip(&f, 0); // clamps max_window to 24 packets
	long const before = test_max_window;
	long const cut = round_trip(&f, 0);
	test_expect(cut >= formula(&f) && cut <= formula(&f) + 1,
		"fresh window_factor %s: 24-packet flight after clamp takes %ld of %ld bytes (want %ld)",
		peer->name, cut, before, formula(&f));
	utp_destroy(f.c.ctx);
}

static void check_family(const struct test_peer *peer)
{
	check_formulas(peer);
	check_fractions(peer);
	check_tiny_negative_fraction(peer);
	check_floor(peer, 2 * TARGET_US);
	check_floor(peer, 100 * TARGET_US);
	for (uint16_t per_ack = 0; per_ack < 3; ++per_ack)
		check_slower_path(peer, per_ack);
	check_slower_path_wait(peer, SLOWER_RTT_MS);
	check_slower_path_wait(peer, SLOWER_RTT_MS + 1);
	check_slower_path_phase_offset(peer);
	check_slower_path_sudden_slowdown(peer);
	check_slower_path_backward_clock(peer);
	for (uint16_t per_ack = 1; per_ack < 3; ++per_ack) {
		check_pause(peer, TARGET_US * 4 / 5, 600000, per_ack);
		check_pause(peer, TARGET_US * 11 / 10, 10 * TARGET_US, per_ack);
	}
	check_pauses_around_idle(peer);
	check_slower_path_zero_delay_ack_after_idle(peer);
	check_slower_path_on_short_rtt(peer);
	check_short_rtt_pause_straddling_ms(peer);
	check_short_rtt_idle_gap(peer);
	check_after_loss(peer);
	check_after_timeout(peer);
	check_fresh_window_factor_after_clamp(peer);
}

int main(void)
{
	(void)test_each_family(check_family);
	check_with_probe();
	return test_result();
}
