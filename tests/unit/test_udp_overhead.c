// UTP_GET_UDP_OVERHEAD gives UTP_ON_OVERHEAD_STATISTICS its count: without that callback,
// libutp does not ask.
#include "utp_test.h"

static int asked;

static uint64_t on_udp_overhead(utp_callback_arguments *a)
{
	(void)a;
	asked++;
	return 28;
}

static uint64_t on_statistics(utp_callback_arguments *a)
{
	(void)a;
	return 0;
}

// Receive one ACK that acks nothing, so that libutp sends nothing.
static void receive_ack(struct test_conn *c)
{
	struct test_pkt const p = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	test_receive_pkt(c->ctx, c->peer, &p);
}

static void check_received(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, 1452, 10, 1000);
	utp_set_callback(c.ctx, UTP_GET_UDP_OVERHEAD, on_udp_overhead);
	asked = 0;
	receive_ack(&c);
	test_expect(asked == 0, "%s: not asked without the statistics callback (%d)", peer->name, asked);
	utp_set_callback(c.ctx, UTP_ON_OVERHEAD_STATISTICS, on_statistics);
	receive_ack(&c);
	test_expect(asked == 1, "%s: asked once for the statistics callback (%d)", peer->name, asked);
	utp_destroy(c.ctx);
}

int main(void)
{
	return test_each_family(check_received);
}
