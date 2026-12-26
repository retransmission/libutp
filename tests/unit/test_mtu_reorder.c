/*
 * The network reorders: packets sent after an MTU probe arrive first, so a
 * selective ACK counts the probe lost. A later ACK that echoes a packet older
 * than the probe's resend says the probe may only be late: it takes two more
 * losses to lower the ceiling. A peer whose ACK clock lags echoes so on every
 * resend: the ceiling still comes down.
 */
#include "utp_test.h"

enum { UDP_MTU = 1452, SYN_SEQ = 0x1001, LATE_MS = 50 };

// The ACK of everything sent, its echo that of a packet sent at `sent`
static void ack_echoing(struct test_conn *c, uint32 sent)
{
	c->peer_ack = test_seq_of(test_sent);
	struct test_pkt p = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	p.reply_micro = p.tv_usec - sent;
	test_receive_pkt(c->ctx, c->peer, &p);
}

// The path drops the probe's size, and no resend's ACK echoes the resend
static void lagging_peer(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, UDP_MTU, 0, SYN_SEQ);
	int probes = 0;
	for (; probes < 10; ++probes) {
		(void)test_write_until_probe(&c, sizeof test_data, 1);
		if (test_dontfrag_len != UDP_MTU) break;
		uint32 const probe_time = test_be32(test_dontfrag + 4);
		test_now_ms += LATE_MS;
		test_conn_sack_lost(&c, c.probe);
		ack_echoing(&c, probe_time);
	}
	// one loss forgotten, and MTU_PROBE_TRIES (2) that count
	test_expect(probes == 3, "%s: %d probes at %d bytes before the ceiling is lowered",
		peer->name, probes, UDP_MTU);
	utp_destroy(c.ctx);
}

static void checks(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, UDP_MTU, 0, SYN_SEQ);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	uint32 const probe_time = test_be32(test_dontfrag + 4);

	test_now_ms += LATE_MS;
	test_conn_sack_lost(&c, c.probe);
	test_expect(utp_get_stats(c.s)->mtu_probes_lost == 1, "%s: the overtaken probe is lost",
		peer->name);

	// the padded probe arrives: the peer's ACK echoes its timestamp, not the resend's
	ack_echoing(&c, probe_time);

	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_expect(test_dontfrag_len == UDP_MTU, "%s: the next probe is %zu bytes", peer->name,
		test_dontfrag_len);
	test_lose_probe_sack(&c);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_expect(test_dontfrag_len == UDP_MTU, "%s: one loss after it leaves the ceiling (%zu)",
		peer->name, test_dontfrag_len);
	utp_destroy(c.ctx);
	lagging_peer(peer);
}

int main(void)
{
	return test_each_family(checks);
}
