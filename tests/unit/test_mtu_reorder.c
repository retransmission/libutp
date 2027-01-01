/*
 * The network reorders: packets sent after an MTU probe arrive first, so a
 * selective ACK counts the probe lost. A later ACK that echoes a packet older
 * than the probe's resend says the probe may only be late: it takes two more
 * losses to lower the ceiling. This works twice in one step of the search,
 * since a path that reorders overtakes probe after probe. A peer whose ACK
 * clock lags echoes so on every resend: the ceiling still comes down. An echo
 * of a packet sent just before the resend is of one reordered behind it: the
 * loss counts.
 */
#include "utp_test.h"

enum { UDP_MTU = 1452, SYN_SEQ = 0x1001, LATE_MS = 50 };

// The ACK of everything sent, its echo that of a packet sent at `sent`
static void ack_echoing(struct test_conn *c, uint32_t sent)
{
	c->peer_ack = test_seq_of(test_sent);
	struct test_pkt p = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	p.reply_micro = p.tv_usec - sent;
	test_receive_pkt(c->ctx, c->peer, &p);
}

// The path drops the probe's size, and each resend's ACK echoes a packet sent
// `echo_us` after the probe. The resend comes LATE_MS after the probe.
static void lagging_peer(const struct test_peer *peer, uint32_t echo_us, int want)
{
	struct test_conn c = test_connected(peer, UDP_MTU, 10, SYN_SEQ);
	int probes = 0;
	for (; probes < 10; ++probes) {
		(void)test_write_until_probe(&c, sizeof test_data, 1);
		if (test_dontfrag_len != UDP_MTU) break;
		uint32_t const probe_time = test_tv_usec_of(test_dontfrag);
		test_now_ms += LATE_MS;
		test_conn_sack_lost(&c, c.probe);
		// a round trip of 0 ms would leave no minimum age for the echo
		test_now_ms += 10;
		ack_echoing(&c, probe_time + echo_us);
	}
	test_expect(probes == want, "%s: echo %u us after the probe: %d probes at %d bytes (%d)",
		peer->name, echo_us, probes, UDP_MTU, want);
	utp_destroy(c.ctx);
}

// Both probes of a size are lost, and one was only late: its ACK comes after the
// ceiling is lowered. Late probes below that ceiling are forgotten all the same.
static void stale_ack(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, UDP_MTU, 0, SYN_SEQ);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_lose_probe_sack(&c);

	(void)test_write_until_probe(&c, sizeof test_data, 1);
	uint32_t probe_time = test_tv_usec_of(test_dontfrag);
	test_now_ms += LATE_MS;
	test_conn_sack_lost(&c, c.probe);
	ack_echoing(&c, probe_time);

	(void)test_write_until_probe(&c, sizeof test_data, 1);
	size_t const size = test_dontfrag_len;
	test_expect(size < UDP_MTU, "%s: two losses lower the ceiling (%zu)", peer->name, size);
	for (int i = 0; i < TEST_MTU_PROBE_LATE_MAX; ++i) {
		if (i > 0) (void)test_write_until_probe(&c, sizeof test_data, 1);
		probe_time = test_tv_usec_of(test_dontfrag);
		test_now_ms += LATE_MS;
		test_conn_sack_lost(&c, c.probe);
		ack_echoing(&c, probe_time);
	}

	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_lose_probe_sack(&c);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_expect(test_dontfrag_len == size, "%s: one loss after the late ones leaves %zu bytes (%zu)",
		peer->name, size, test_dontfrag_len);
	utp_destroy(c.ctx);
}

static void checks(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, UDP_MTU, 0, SYN_SEQ);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	uint32_t const probe_time = test_tv_usec_of(test_dontfrag);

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
	// the echo of the probe itself: a loss forgotten, up to the limit
	lagging_peer(peer, 0, TEST_MTU_PROBE_TRIES + TEST_MTU_PROBE_LATE_MAX);
	lagging_peer(peer, (LATE_MS - 1) * 1000, TEST_MTU_PROBE_TRIES);
	stale_ack(peer);
}

int main(void)
{
	return test_each_family(checks);
}
