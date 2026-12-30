/*
 * utp_get_stats()'s rexmit counts every resend, whatever made it, and
 * nduprecv every copy of a packet already received, read or held.
 */
#include "utp_test.h"

enum { MTU = 576, SYN_SEQ = 0x1001, ID = 0x2000 };

// A packet lost to three selective ACKs past it, then a timeout: two resends.
static void check_rexmit(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	test_conn_grow(&c, 8);
	uint16_t first;
	(void)test_conn_fill(&c, &first);
	test_conn_sack_lost(&c, first);
	utp_socket_stats const *st = utp_get_stats(c.s);
	test_expect(st->rexmit == 1, "rexmit %s: %u after the selective ACK (want 1)", peer->name, st->rexmit);

	test_now_ms += 5000;
	utp_check_timeouts(c.ctx);
	st = utp_get_stats(c.s);
	test_expect(st->rexmit == 2, "rexmit %s: %u after the timeout (want 2)", peer->name, st->rexmit);
	utp_destroy(c.ctx);
}

static void receive_data(struct test_conn *c, uint16_t seq)
{
	struct test_pkt p = test_conn_pkt(c, TEST_ST_DATA, seq);
	p.data = test_data;
	p.len = 10;
	test_receive_pkt(c->ctx, c->peer, &p);
}

// A copy of a packet read, and one of a packet held for a gap before it.
static void check_nduprecv(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, 1000);
	receive_data(&c, 1001);
	receive_data(&c, 1001);
	utp_socket_stats const *st = utp_get_stats(c.s);
	test_expect(st->nduprecv == 1, "nduprecv %s: %u after a read packet again (want 1)", peer->name,
		st->nduprecv);

	receive_data(&c, 1003);
	receive_data(&c, 1003);
	st = utp_get_stats(c.s);
	test_expect(st->nduprecv == 2, "nduprecv %s: %u after a held packet again (want 2)", peer->name,
		st->nduprecv);
	utp_destroy(c.ctx);
}

int main(void)
{
	for (size_t i = 0; i < TEST_FAMILIES; i++) {
		check_rexmit(test_families[i].peer);
		check_nduprecv(test_families[i].peer);
	}
	return test_result();
}
