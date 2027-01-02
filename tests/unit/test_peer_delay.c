/*
 * The peer chooses timestamp_difference_microseconds (BEP 29). Any value of it
 * must leave the connection up: a debug build must not abort, and the 5 s
 * average of the delay samples must not overflow.
 *
 * libutp holds the window down for a peer whose clock runs slow: its delay
 * samples fall steadily. A step of its clock or a late packet is not that.
 */
#include "utp_test.h"

#include <limits.h>
#include <stdbool.h>

enum { UDP_MTU = 1452, BASE = 1000, SECOND = 1000000, LOW_TARGET = 10000 };

// Hand libutp `p`, with delay sample `delay`. The peer's clock is that much ahead, so
// the packet echoes one sent now.
static void receive(struct test_conn *c, struct test_pkt p, uint32_t delay)
{
	p.tv_usec = (uint32_t)(test_now_ms * 1000) + delay;
	p.reply_micro = delay;
	test_receive_pkt(c->ctx, c->peer, &p);
}

// A byte of the peer's data, `ms` after the last packet. Unlike ACKs, three of them do not
// report a loss.
static void sample(struct test_conn *c, uint64_t ms, uint32_t delay)
{
	test_now_ms += ms;
	struct test_pkt p = test_conn_pkt(c, TEST_ST_DATA, c->peer_seq++);
	p.data = test_data;
	p.len = 1;
	receive(c, p, delay);
}

// A full window sent and acked, 10 ms round trip; returns max_window.
static long round_trip(struct test_conn *c, uint32_t delay)
{
	uint16_t first;
	(void)test_conn_fill(c, &first);
	test_now_ms += 10;
	c->peer_ack = test_seq_of(test_sent);
	receive(c, test_conn_pkt(c, TEST_ST_STATE, c->peer_seq), delay);
	return test_max_window;
}

// The same, past the 5 s window of the average.
static long flight(struct test_conn *c, uint32_t delay)
{
	test_now_ms += 5000;
	return round_trip(c, delay);
}

// A connection whose window has grown over five such flights.
static struct test_conn grown(const struct test_peer *peer, long *window)
{
	struct test_conn c = test_connected(peer, UDP_MTU, 0, 1000);
	test_expect(utp_context_set_option(c.ctx, UTP_LOG_NORMAL, 1) == 0, "log max_window");
	for (int i = 0; i < 5; i++)
		*window = flight(&c, BASE);
	return c;
}

// The window does not shrink from `window` while each sample is `delay`, for long
// enough to show a change that counts in more than one 5 s window. At the low delay
// target, a small penalty shows too.
static void expect_hold(struct test_conn *c, long window, uint32_t delay, const char *what)
{
	test_expect(utp_setsockopt(c->s, UTP_TARGET_DELAY, LOW_TARGET) == 0, "set a low delay target");
	for (int j = 0; j < 8; j++) {
		long const after = flight(c, delay);
		test_expect(after >= window, "%s %s, delay %u: the window holds, flight %d (%ld to %ld bytes)",
			c->peer->name, what, (unsigned)delay, j, window, after);
		window = after;
	}
	utp_destroy(c->ctx);
}

// The peer's clock steps once, and its delay samples with it.
static void clock_step(const struct test_peer *peer, uint32_t step)
{
	uint32_t const after = BASE + step;
	long window = 0;
	struct test_conn c = grown(peer, &window);
	expect_hold(&c, window, after, "step between two 5 s windows");

	c = grown(peer, &window);
	window = round_trip(&c, BASE);
	expect_hold(&c, window, after, "step inside a 5 s window");

	// packets from before the step arrive between those from after it
	c = grown(peer, &window);
	window = round_trip(&c, after);
	for (int i = 0; i < 3; i++) {
		sample(&c, 1, BASE);
		sample(&c, 1, after);
	}
	expect_hold(&c, window, after, "reordered step");
}

// One packet is 2 s late, in a 5 s window of `others` more.
static void spike(const struct test_peer *peer, int others)
{
	long window = 0;
	struct test_conn c = grown(peer, &window);
	sample(&c, 1, BASE + 2 * SECOND);
	for (int i = 0; i < others; i++)
		sample(&c, 1, BASE);
	expect_hold(&c, window, BASE, others ? "spike" : "lone spike");
}

// The path stalls for 10 s: the first packet through it is 10 s late, and each
// one after it 1 s less.
static void stall(const struct test_peer *peer)
{
	long window = 0;
	struct test_conn c = grown(peer, &window);
	test_now_ms += 5000;
	for (uint32_t late = 10; late > 0; late--)
		window = round_trip(&c, BASE + late * SECOND);
	expect_hold(&c, window, BASE, "stall");
}

// `ms` of full windows, `gap` ms apart, to a peer whose clock runs `percent` slow: its delay falls
// by that part of the time. Returns max_window.
static long send_slow(struct test_conn *c, uint32_t *delay, uint32_t percent, uint32_t gap,
	uint32_t ms)
{
	long after = 0;
	for (uint32_t i = 0; i < ms; i += gap) {
		test_now_ms += gap - 10; // round_trip() adds 10
		*delay -= gap * 10 * percent;
		after = round_trip(c, *delay);
	}
	return after;
}

// Nothing is sent for `ms`, but the peer's clock goes on.
static void idle(uint32_t *delay, uint32_t percent, uint32_t ms)
{
	test_now_ms += ms;
	*delay -= ms * 10 * percent;
}

// The peer's clock runs `percent` slow. The window takes a few KB per round trip, so this needs as
// many of them as a transfer has. Pauses do not let the window grow again.
static void slow_clock(const struct test_peer *peer, uint32_t percent, int target_us)
{
	long window = 0;
	uint32_t delay = BASE;
	struct test_conn c = grown(peer, &window);
	test_expect(utp_setsockopt(c.s, UTP_TARGET_DELAY, target_us) == 0, "set the delay target");
	long after = send_slow(&c, &delay, percent, 100, 120000);
	test_expect(after < window / 2, "%s: a clock %u %% slow holds the window down (%ld to %ld bytes)",
		peer->name, (unsigned)percent, window, after);

	for (int i = 0; i < 8; i++) {
		idle(&delay, percent, 100000);
		after = send_slow(&c, &delay, percent, 100, 6000);
		test_expect(after < window / 2, "%s: a clock %u %% slow holds the window down after pause %d"
			" (%ld to %ld bytes)", peer->name, (unsigned)percent, i, window, after);
	}
	utp_destroy(c.ctx);
}

// The peer's clock runs too little slow for a penalty: the pauses of a transfer add none, also when
// the first packet after each is `late` us late. That packet is alone in its 5 s window if the
// traffic between two pauses, `burst` ms, just fills another.
static void pauses(const struct test_peer *peer, uint32_t percent, uint32_t late, uint32_t burst)
{
	long window = 0;
	uint32_t delay = BASE;
	struct test_conn c = grown(peer, &window);
	test_expect(utp_setsockopt(c.s, UTP_TARGET_DELAY, LOW_TARGET) == 0, "set a low delay target");
	for (int i = 0; i < 8; i++) {
		idle(&delay, percent, 100000);
		round_trip(&c, delay + late);
		long const after = send_slow(&c, &delay, percent, 100, burst);
		test_expect(after >= window, "%s: a clock %u %% slow, pause %d, then a packet %u us late and"
			" %u ms of traffic: the window holds (%ld to %ld bytes)", peer->name, (unsigned)percent, i,
			(unsigned)late, (unsigned)burst, window, after);
		window = after;
	}
	utp_destroy(c.ctx);
}

// Traffic for `burst` ms with an ACK each `gap` ms, then a pause of `pause` ms, over and over. The
// penalty is the same as for dense ACKs, also when each window of the average has a pause in it: none
// for a clock up to 3 % slow, and one for a clock 10 % slow.
static void rhythm(const struct test_peer *peer, uint32_t gap, uint32_t burst, uint32_t pause)
{
	static const uint32_t percents[] = { 0, 3, 10 };
	for (size_t i = 0; i < sizeof percents / sizeof percents[0]; i++) {
		long window = 0;
		uint32_t delay = BASE;
		struct test_conn c = grown(peer, &window);
		test_expect(utp_setsockopt(c.s, UTP_TARGET_DELAY, LOW_TARGET) == 0, "set a low delay target");
		long after = window;
		for (uint32_t ms = 0; ms < 1200000; ms += burst + pause) {
			after = send_slow(&c, &delay, percents[i], gap, burst);
			idle(&delay, percents[i], pause);
		}
		bool const held = after < window / 2;
		test_expect(held == (percents[i] == 10), "%s: a clock %u %% slow, an ACK each %u ms, bursts of"
			" %u ms, pauses of %u ms (%ld to %ld bytes)", peer->name, (unsigned)percents[i],
			(unsigned)gap, (unsigned)burst, (unsigned)pause, window, after);
		utp_destroy(c.ctx);
	}
}

// The connection has sent for 1 s only, then pauses for an hour: a clock 10 % slow still gets the
// penalty within 90 s of traffic.
static void early_pause(const struct test_peer *peer)
{
	long window = 0;
	uint32_t delay = BASE;
	struct test_conn c = grown(peer, &window);
	test_expect(utp_setsockopt(c.s, UTP_TARGET_DELAY, LOW_TARGET) == 0, "set a low delay target");
	send_slow(&c, &delay, 10, 100, 1000);
	idle(&delay, 10, 3600000);
	long const after = send_slow(&c, &delay, 10, 100, 90000);
	test_expect(after < window / 2, "%s: a clock 10 %% slow holds the window down 90 s after an early"
		" pause of 1 h (%ld to %ld bytes)", peer->name, window, after);
	utp_destroy(c.ctx);
}

static uint64_t on_ms32(utp_callback_arguments *a)
{
	(void)a;
	return (uint32_t)test_now_ms;
}

// A 32-bit millisecond clock wraps 10 s after the connect: the slow clock is still found.
static void wrapped_ms(const struct test_peer *peer)
{
	struct test_conn c = { .ctx = test_context(UDP_MTU), .peer = peer, .peer_seq = 100 };
	test_expect(utp_context_set_option(c.ctx, UTP_LOG_NORMAL, 1) == 0, "log max_window");
	utp_set_callback(c.ctx, UTP_GET_MILLISECONDS, on_ms32);
	test_now_ms = (1ULL << 32) - 10000;
	c.s = test_connect(c.ctx, peer);
	c.conn_id = test_conn_id_of(test_sent);
	test_conn_ack(&c, test_seq_of(test_sent));

	uint32_t delay = BASE;
	test_expect(utp_setsockopt(c.s, UTP_TARGET_DELAY, LOW_TARGET) == 0, "set a low delay target");
	long const window = send_slow(&c, &delay, 10, 100, 5000);
	long const after = send_slow(&c, &delay, 10, 100, 120000);
	test_expect(after < window / 2, "%s: a clock 10 %% slow holds the window down after the"
		" millisecond clock wraps (%ld to %ld bytes)", peer->name, window, after);
	utp_destroy(c.ctx);
}

static void check(const struct test_peer *peer)
{
	// Deltas from the first sample: the widest upwards, the widest downwards,
	// and two windows of opposite sign, whose difference is the clock drift.
	static const uint32_t cases[][3] = {
		{ 0x7fffffffu, 0x7fffffffu, 0x7fffffffu },
		{ 0x80000000u, 0x80000000u, 0x80000000u },
		{ 0x70000000u, 0x90000000u, 0x70000000u },
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		struct test_conn c = test_connected(peer, UDP_MTU, 0, 1000);
		sample(&c, 6000, BASE);
		for (int j = 0; j < 3; j++)
			sample(&c, 6000, BASE + cases[i][j]);
		test_expect(utp_write(c.s, test_data, 10) == 10,
			"case %zu: the connection takes a write", i);
		utp_destroy(c.ctx);
	}

	// 10 s; more than INT_MAX / 4; near the most that a sample can move
	static const uint32_t steps[] = { 10 * SECOND, INT_MAX / 3, 0x70000000u };
	for (size_t i = 0; i < sizeof steps / sizeof steps[0]; i++) {
		clock_step(peer, 0 - steps[i]);
		clock_step(peer, steps[i]);
	}
	spike(peer, 100);
	spike(peer, 0);
	stall(peer);
	slow_clock(peer, 10, LOW_TARGET);
	slow_clock(peer, 40, 100000);
	pauses(peer, 0, 0, 6000);
	pauses(peer, 0, 2 * SECOND, 6000);
	pauses(peer, 3, 0, 6000);
	pauses(peer, 0, 2 * SECOND, 5100);
	pauses(peer, 3, SECOND / 2, 5100);
	rhythm(peer, 4900, 4900, 0);
	rhythm(peer, 5000, 5000, 0);
	rhythm(peer, 9900, 9900, 0);
	rhythm(peer, 10000, 10000, 0);
	rhythm(peer, 10100, 10100, 0);
	rhythm(peer, 11000, 11000, 0);
	rhythm(peer, 29000, 29000, 0);
	rhythm(peer, 100, 1000, 11000);
	rhythm(peer, 100, 9000, 11000);
	early_pause(peer);
	wrapped_ms(peer);
}

int main(void)
{
	return test_each_family(check);
}
