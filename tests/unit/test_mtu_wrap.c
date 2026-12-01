/*
 * The MTU probe across the wrap of the 16-bit seq_nr. The probe is known by
 * its seq_nr and 0 means "no probe", so a packet with seq_nr 0 is passed
 * over. The timeout and selective-ACK paths compute seq_nrs modulo 65536.
 *
 * A connection's packets are the same for any starting seq_nr, so a first
 * run finds how far after the SYN the probe goes out, and the checks then
 * start where the probe falls on 0 and on 65535.
 */
#include "utp_test.h"

// A connection with a SYN at `syn_seq`, written to until its first probe, the
// search's try at the ceiling, goes out.
static struct test_conn first_probe_out(const struct test_peer *peer, uint16 syn_seq)
{
	struct test_conn c = test_connected(peer, 1452, 0, syn_seq);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	return c;
}

// seq_nrs after the SYN until the probe, started away from the wrap
static uint16 probe_offset(const struct test_peer *peer)
{
	struct test_conn c = first_probe_out(peer, 1000);
	utp_destroy(c.ctx);
	return (uint16)(c.probe - 1000);
}

// The packet that would be the probe has seq_nr 0: the next one is.
static void check_probe_skips_zero(const struct test_peer *peer, uint16 offset)
{
	struct test_conn c = first_probe_out(peer, (uint16)(0 - offset));
	test_expect(test_dontfrag_count == 1 && c.probe == 1,
		"wrap %s: the probe passes over seq 0 (probe %u, %zu DONTFRAG sends)", peer->name, c.probe,
		test_dontfrag_count);
	test_conn_ack(&c, c.probe);
	test_expect(test_last_mtu("ACK").seen, "wrap %s: the probe at seq 1 is confirmed", peer->name);
	utp_destroy(c.ctx);
}

// The probe is 65535 and is lost, a packet after it (seq_nr 0) arrives: the
// selective ACK and the timeout find the probe across the wrap.
static void check_lost_probe_at_wrap(const struct test_peer *peer, uint16 offset, int floor)
{
	struct test_conn c = first_probe_out(peer, (uint16)(65535 - offset));
	test_expect(c.probe == 65535 && test_seq_of(test_sent) != c.probe,
		"wrap %s: probe 65535, packets after it (probe %u)", peer->name, c.probe);
	test_conn_sack(&c, 65534, test_sack_bit(65534, 0));
	test_now_ms += 10 * 1000;
	utp_check_timeouts(c.ctx);
	// the loss blames the probe, the try at the ceiling, which stays
	test_expect_mtu("wrap: probe 65535 lost", peer, "PROBE-TIMEOUT", floor, 1452, -1);
	test_expect(test_seq_of(test_sent) == 65535 && test_sent[1] == 0,
		"wrap %s: probe resent as seq %u without padding", peer->name, test_seq_of(test_sent));
	utp_destroy(c.ctx);
}

int main(void)
{
	for (int i = 0; i < TEST_FAMILIES; i++) {
		const struct test_peer *peer = test_families[i].peer;
		uint16 const offset = probe_offset(peer);
		check_probe_skips_zero(peer, offset);
		check_lost_probe_at_wrap(peer, offset, test_families[i].floor);
	}
	return test_result();
}
