/*
 * timestamp_difference_microseconds (BEP 29) holds the offset of the two clocks,
 * so a forward step of the peer's clock raises it far past the round trip. That is
 * no queue: the window must not stay small. A queue that is there still counts.
 */
#include "utp_test.h"

enum {
	UDP_MTU = 1452,
	// Both exceed the 100 ms default target delay: RTT_MS so leaving delay == RTT stalls
	// the window at two packets, and ABOVE_TARGET_MS so a real queue still shrinks it.
	RTT_MS = 200,
	ABOVE_TARGET_MS = 150,
	BELOW_TARGET_MS = 50,
	// Exceeds RTT_MS so an unsampled ACK after a queue drain tests the actual_delay != 0 guard.
	OVER_RTT_QUEUE_MS = 250,
	// Base one-way timestamp difference before any clock step or queue.
	BASE_DELAY_US = 1000,
	// Enough round trips to settle the MTU search and grow past the initial window while
	// staying well below the 1 MiB send buffer.
	WARMUP_ROUNDS = 4,
	// Matches CUR_DELAY_SIZE (3): the third post-step ACK triggers the base-delay shift.
	FILTER_ROUNDS = 3,
	// Post-step rounds kept below the 1 MiB send buffer in slow start and above the
	// 2-packet floor under a 150 ms queue.
	COMPARE_ROUNDS = 4,
	NO_DELAY_SAMPLE = -1,
};

static int last_delay_sample_ms;

static uint64_t on_delay_sample(utp_callback_arguments *a)
{
	last_delay_sample_ms = a->sample_ms;
	return 0;
}

static uint32_t our_delay_us(utp_socket *s)
{
	uint32_t ours = 0, theirs = 0, age = 0;
	utp_get_delays(s, &ours, &theirs, &age);
	return ours;
}

// Fill the entire congestion window, not just one 64 KiB write, so last_maxed_out_window
// stays current as the window grows.
static void fill_window(struct test_conn *c)
{
	while (utp_write(c->s, test_data, sizeof test_data) > 0) {}
}

// One 1-byte peer DATA packet with peer clock stepped by `step_us`.
static void send_peer_data(struct test_conn *c, uint32_t step_us)
{
	struct test_pkt p = test_conn_pkt(c, TEST_ST_DATA, c->peer_seq++);
	p.tv_usec = (uint32_t)(p.tv_usec + step_us);
	p.reply_micro = (uint32_t)(BASE_DELAY_US + step_us);
	p.data = (const uint8_t *)"d";
	p.len = 1;
	test_receive_pkt(c->ctx, c->peer, &p);
}

// One full-window round trip taking `rtt_ms`, with peer clock stepped by `step_us` and
// timestamp difference `reply_micro`.
static long ack_round_trip(struct test_conn *c, uint32_t rtt_ms, uint32_t step_us, uint32_t reply_micro)
{
	fill_window(c);
	test_now_ms += rtt_ms;
	c->peer_ack = test_seq_of(test_sent);
	struct test_pkt p = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	p.tv_usec = (uint32_t)(p.tv_usec + step_us);
	p.reply_micro = reply_micro;
	test_receive_pkt(c->ctx, c->peer, &p);
	return test_max_window;
}

// One full-window round trip with `queue_ms` of forward queue and peer clock stepped by
// `step_us` (stepping both tv_usec and reply_micro, as a real peer clock jump does).
static long step_round_trip(struct test_conn *c, uint32_t queue_ms, uint32_t base_us, uint32_t step_us)
{
	return ack_round_trip(c, RTT_MS + queue_ms, step_us,
		(uint32_t)(base_us + queue_ms * 1000u + step_us));
}

static long round_trips(struct test_conn *c, int rounds, uint32_t queue_ms,
	uint32_t base_us, uint32_t step_us)
{
	long max_window = 0;
	for (int i = 0; i < rounds; i++)
		max_window = step_round_trip(c, queue_ms, base_us, step_us);
	return max_window;
}

// Warm up a connection, then run COMPARE_ROUNDS round trips with `queue_ms` and `step_us`.
static long run_queue(const struct test_peer *peer, uint32_t queue_ms,
	uint32_t base_us, uint32_t step_us, uint32_t *delay_out)
{
	struct test_conn c = test_connected(peer, UDP_MTU, RTT_MS, 1000);
	(void)round_trips(&c, WARMUP_ROUNDS, 0, base_us, 0);
	long const after = round_trips(&c, COMPARE_ROUNDS, queue_ms, base_us, step_us);
	if (delay_out != NULL) *delay_out = our_delay_us(c.s);
	utp_destroy(c.ctx);
	return after;
}

// Zero-queue step: the triggering ACK already reads 0 delay, takes no spurious cut, and the
// window keeps growing identically to an unstepped connection (also across 32-bit wrap).
static void check_no_queue(const struct test_peer *peer, uint32_t base_us, uint32_t step_us,
	long ref_after)
{
	struct test_conn c = test_connected(peer, UDP_MTU, RTT_MS, 1000);
	utp_set_callback(c.ctx, UTP_ON_DELAY_SAMPLE, on_delay_sample);
	last_delay_sample_ms = NO_DELAY_SAMPLE;
	long const before = round_trips(&c, WARMUP_ROUNDS, 0, base_us, 0);
	long const pre_trigger = round_trips(&c, FILTER_ROUNDS - 1, 0, base_us, step_us);
	long const at_trigger = step_round_trip(&c, 0, base_us, step_us);
	uint32_t const trigger_delay = our_delay_us(c.s);
	int const trigger_sample_ms = last_delay_sample_ms;
	long const after = round_trips(&c, COMPARE_ROUNDS - FILTER_ROUNDS, 0, base_us, step_us);
	utp_destroy(c.ctx);

	test_expect(trigger_delay == 0 && trigger_sample_ms == 0,
		"%s step %u us (base %u): triggering ACK reads 0 delay (%u us, sample %d ms)",
		peer->name, step_us, base_us, trigger_delay, trigger_sample_ms);
	test_expect(at_trigger >= pre_trigger && after > at_trigger && after > before,
		"%s step %u us (base %u): window grows (%ld -> %ld -> %ld -> %ld)",
		peer->name, step_us, base_us, before, pre_trigger, at_trigger, after);
	test_expect(after == ref_after,
		"%s step %u us (base %u): window matches no-step (%ld vs %ld)",
		peer->name, step_us, base_us, after, ref_after);
}

// Accepted socket: rtt_hist is uninitialized when the peer steps before our first DATA ACK.
// Check both zero queue (window grows) and a queued first ACK (real queue is not absorbed).
static void check_accepted_first_ack(const struct test_peer *peer)
{
	uint32_t const step_us = 10000000u;

	struct test_conn c = test_accept(peer, 100, 500);
	send_peer_data(&c, 0);
	for (int i = 0; i < FILTER_ROUNDS - 1; i++) send_peer_data(&c, step_us);
	long const first_win = step_round_trip(&c, 0, BASE_DELAY_US, step_us);
	uint32_t const first_delay = our_delay_us(c.s);
	long const later_win = round_trips(&c, COMPARE_ROUNDS, 0, BASE_DELAY_US, step_us);
	utp_destroy(c.ctx);

	test_expect(first_delay == 0 && later_win > first_win,
		"%s accepted first ACK (0 queue): delay %u us, window %ld -> %ld",
		peer->name, first_delay, first_win, later_win);

	c = test_accept(peer, 102, 500);
	send_peer_data(&c, 0);
	for (int i = 0; i < FILTER_ROUNDS - 1; i++) send_peer_data(&c, step_us);
	(void)round_trips(&c, FILTER_ROUNDS, ABOVE_TARGET_MS, BASE_DELAY_US, step_us);
	uint32_t const queued_delay = our_delay_us(c.s);
	utp_destroy(c.ctx);

	test_expect(queued_delay == ABOVE_TARGET_MS * 1000u,
		"%s accepted first ACK (%d ms queue): queue preserved (%u us)",
		peer->name, ABOVE_TARGET_MS, queued_delay);
}

// Unsampled ACK (reply_micro == 0) must not shift delay_base, either right after a step shift
// or when an older queue exceeds the current RTT.
static void check_unsampled_ack(const struct test_peer *peer)
{
	uint32_t const step_us = 500000u;
	struct test_conn c = test_connected(peer, UDP_MTU, RTT_MS, 1000);
	(void)round_trips(&c, FILTER_ROUNDS, ABOVE_TARGET_MS, BASE_DELAY_US, step_us);
	(void)ack_round_trip(&c, RTT_MS + ABOVE_TARGET_MS, step_us, 0);
	(void)step_round_trip(&c, ABOVE_TARGET_MS, BASE_DELAY_US, step_us);
	uint32_t const after_shift = our_delay_us(c.s);
	utp_destroy(c.ctx);

	test_expect(after_shift == ABOVE_TARGET_MS * 1000u,
		"%s unsampled ACK after shift: %d ms queue preserved (%u us)",
		peer->name, ABOVE_TARGET_MS, after_shift);

	// Real queue > RTT_MS followed by an unsampled ACK at RTT_MS must leave delay_base alone.
	c = test_connected(peer, UDP_MTU, RTT_MS, 1000);
	(void)round_trips(&c, FILTER_ROUNDS, OVER_RTT_QUEUE_MS, BASE_DELAY_US, 0);
	(void)ack_round_trip(&c, RTT_MS, 0, 0);
	(void)round_trips(&c, FILTER_ROUNDS, ABOVE_TARGET_MS, BASE_DELAY_US, 0);
	uint32_t const after_drain = our_delay_us(c.s);
	utp_destroy(c.ctx);

	test_expect(after_drain == ABOVE_TARGET_MS * 1000u,
		"%s unsampled ACK on queue drain: %d ms queue preserved (%u us)",
		peer->name, ABOVE_TARGET_MS, after_drain);
}

// A forward queue ramping across the three post-step ACKs must not lock phantom delay in
// delay_base once the queue drains.
static void check_ramping_queue(const struct test_peer *peer)
{
	uint32_t const step_us = 10000000u;
	struct test_conn c = test_connected(peer, UDP_MTU, RTT_MS, 1000);
	(void)round_trips(&c, WARMUP_ROUNDS, 0, BASE_DELAY_US, 0);
	(void)step_round_trip(&c, 0, BASE_DELAY_US, step_us);
	(void)step_round_trip(&c, BELOW_TARGET_MS, BASE_DELAY_US, step_us);
	(void)step_round_trip(&c, ABOVE_TARGET_MS, BASE_DELAY_US, step_us);
	// Queue drains back to 0: delay must clear and the window must keep growing.
	long const drained = step_round_trip(&c, 0, BASE_DELAY_US, step_us);
	uint32_t const delay = our_delay_us(c.s);
	long const after = step_round_trip(&c, 0, BASE_DELAY_US, step_us);
	utp_destroy(c.ctx);

	test_expect(delay == 0 && after > drained,
		"%s ramping queue then drain: delay %u us, window %ld -> %ld",
		peer->name, delay, drained, after);
}

// A reordered pre-step packet arriving after the shift recovers within FILTER_ROUNDS packets.
static void check_reordered_pre_step(const struct test_peer *peer)
{
	uint32_t const step_us = 10000000u;
	struct test_conn c = test_connected(peer, UDP_MTU, RTT_MS, 1000);
	(void)step_round_trip(&c, 0, BASE_DELAY_US, 0);
	(void)round_trips(&c, FILTER_ROUNDS, 0, BASE_DELAY_US, step_us);

	// Late pre-step DATA pulls delay_base back; FILTER_ROUNDS post-step ACKs restore it.
	send_peer_data(&c, 0);
	long const recovered = round_trips(&c, FILTER_ROUNDS, 0, BASE_DELAY_US, step_us);
	uint32_t const delay = our_delay_us(c.s);
	long const after = step_round_trip(&c, 0, BASE_DELAY_US, step_us);
	utp_destroy(c.ctx);

	test_expect(delay == 0 && after > recovered,
		"%s reordered pre-step packet: delay %u us, window %ld -> %ld",
		peer->name, delay, recovered, after);
}

// Advance 12 of 13 buckets via stepped peer DATA (min_rtt == INT64_MAX), then step to the
// 13th-minute bucket rotation that evicts the last pre-step slot.
static struct test_conn setup_rollover(const struct test_peer *peer, uint32_t step_us)
{
	enum { MINUTES_TO_EVICT = 13, MINUTE_STEP_MS = 61000 };
	struct test_conn c = test_connected(peer, UDP_MTU, RTT_MS, 1000);
	for (int m = 0; m < MINUTES_TO_EVICT - 1; m++) {
		test_now_ms += MINUTE_STEP_MS;
		send_peer_data(&c, step_us);
	}
	test_now_ms += MINUTE_STEP_MS;
	return c;
}

// A 1-minute bucket rotation evicting the last pre-step slot must update delay_base and
// cur_delay_hist before checking the RTT bound: no underflow on a reverse-only queue, and
// a single forward spike stays filtered by the two preceding zero-queue samples.
static void check_rollover_on_trigger(const struct test_peer *peer)
{
	uint32_t const step_us = 10000000u;

	// Reverse-only queue on the rollover ACK: sample_delay is 0 while RTT adds 150 ms.
	struct test_conn c = setup_rollover(peer, step_us);
	(void)ack_round_trip(&c, RTT_MS + ABOVE_TARGET_MS, step_us, BASE_DELAY_US + step_us);
	uint32_t const rev_immediate = our_delay_us(c.s);
	(void)round_trips(&c, FILTER_ROUNDS, 0, BASE_DELAY_US, step_us);
	uint32_t const rev_after = our_delay_us(c.s);
	utp_destroy(c.ctx);

	test_expect(rev_immediate == 0 && rev_after == 0,
		"%s rollover with reverse queue: delay %u us, then %u us",
		peer->name, rev_immediate, rev_after);

	// Single 150 ms forward spike on the rollover ACK: two prior zero-queue slots rebase to 0,
	// filtering the single spike; two more queued ACKs report the full 150 ms queue.
	c = setup_rollover(peer, step_us);
	(void)step_round_trip(&c, ABOVE_TARGET_MS, BASE_DELAY_US, step_us);
	uint32_t const spike_delay = our_delay_us(c.s);
	(void)round_trips(&c, FILTER_ROUNDS - 1, ABOVE_TARGET_MS, BASE_DELAY_US, step_us);
	uint32_t const sustained_delay = our_delay_us(c.s);
	utp_destroy(c.ctx);

	test_expect(spike_delay == 0 && sustained_delay == ABOVE_TARGET_MS * 1000u,
		"%s rollover with forward spike: single %u us, sustained %u us",
		peer->name, spike_delay, sustained_delay);
}

static void check(const struct test_peer *peer)
{
	// One a little longer than the round trip, and one far longer.
	static const uint32_t steps_us[] = { 500000u, 10000000u };
	static const uint32_t queues_ms[] = { ABOVE_TARGET_MS, BELOW_TARGET_MS };

	// Baselines without a clock step.
	long const no_step_zero = run_queue(peer, 0, BASE_DELAY_US, 0, NULL);
	long no_step_win[sizeof queues_ms / sizeof queues_ms[0]];
	uint32_t no_step_delay[sizeof queues_ms / sizeof queues_ms[0]];
	for (size_t q = 0; q < sizeof queues_ms / sizeof queues_ms[0]; q++)
		no_step_win[q] = run_queue(peer, queues_ms[q], BASE_DELAY_US, 0, &no_step_delay[q]);

	// Verify the above-target baseline has not saturated at the 2-packet floor.
	long const two_packets = 2 * (UDP_MTU - TEST_HEADER);
	test_expect(no_step_win[0] > two_packets,
		"%s above-target baseline %ld stays above 2-packet floor %ld",
		peer->name, no_step_win[0], two_packets);

	for (size_t i = 0; i < sizeof steps_us / sizeof steps_us[0]; i++) {
		check_no_queue(peer, BASE_DELAY_US, steps_us[i], no_step_zero);

		for (size_t q = 0; q < sizeof queues_ms / sizeof queues_ms[0]; q++) {
			uint32_t delay = 0;
			long const after = run_queue(peer, queues_ms[q], BASE_DELAY_US,
				steps_us[i], &delay);
			test_expect(after == no_step_win[q] && delay == no_step_delay[q],
				"%s step %u us, queue %u ms: window %ld vs %ld, delay %u vs %u us",
				peer->name, steps_us[i], queues_ms[q], after, no_step_win[q],
				delay, no_step_delay[q]);
		}
	}

	// Step wrapping timestamp_difference across 2^32.
	check_no_queue(peer, 0xfffff000u, 10000000u, no_step_zero);

	check_accepted_first_ack(peer);
	check_unsampled_ack(peer);
	check_ramping_queue(peer);
	check_reordered_pre_step(peer);
	check_rollover_on_trigger(peer);
}

int main(void)
{
	return test_each_family(check);
}
