// The peer chooses the timestamp differences it sends. Averages of two 5-second
// slots can lie further apart than an int32 holds, and must not end the
// process or make the peer's clock drift look like the opposite of what it is.
#include "utp_test.h"

// One sample per 5-second slot, each `step` above the last
static void check_steps(const struct test_peer *peer, uint32 step)
{
	struct test_conn c = test_connected(peer, 1452, 10, 1);
	uint32 difference_us = 1000;
	for (int slot = 0; slot < 6; slot++) {
		test_now_ms += 5100;
		struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
		p.reply_micro = difference_us;
		test_receive_pkt(c.ctx, c.peer, &p);
		difference_us += step;
	}
	test_expect(test_error == -1, "%s: no error after steps of %u us (error %d)",
		peer->name, step, test_error);
	test_expect(utp_write(c.s, test_data, 100) == 100, "%s: still writable after steps of %u us",
		peer->name, step);
	utp_destroy(c.ctx);
}

static void checks(const struct test_peer *peer)
{
	check_steps(peer, 1000);
	check_steps(peer, 0x7ffffff0u);
	check_steps(peer, 0x7fffffffu);
	check_steps(peer, 0x80000000u);
	check_steps(peer, 0xfffffff0u);
}

int main(void)
{
	return test_each_family(checks);
}
