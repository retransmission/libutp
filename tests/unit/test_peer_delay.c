/*
 * The peer chooses timestamp_difference_microseconds (BEP 29). Any value of it
 * must leave the connection up: a debug build must not abort, and the 5 s
 * average of the delay samples must not overflow.
 */
#include "utp_test.h"

enum { UDP_MTU = 1452, BASE = 1000 };

// One ACK with delay sample `delay`, past the 5 s window of the average.
static void sample(struct test_conn *c, uint32_t delay)
{
	test_now_ms += 6000;
	struct test_pkt p = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	p.reply_micro = delay;
	test_receive_pkt(c->ctx, c->peer, &p);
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
		sample(&c, BASE);
		for (int j = 0; j < 3; j++)
			sample(&c, BASE + cases[i][j]);
		test_expect(utp_write(c.s, test_data, 10) == 10,
			"case %zu: the connection takes a write", i);
		utp_destroy(c.ctx);
	}
}

int main(void)
{
	return test_each_family(check);
}
