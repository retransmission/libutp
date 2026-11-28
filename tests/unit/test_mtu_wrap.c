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

enum { HEADER = 20 };

static uint16 start_seq;

static uint64 on_random(utp_callback_arguments *a)
{
	(void)a;
	return start_seq;
}

static utp_socket *connect_at(utp_context *ctx, const struct test_peer *peer, uint16 seq)
{
	start_seq = seq;
	utp_set_callback(ctx, UTP_GET_RANDOM, on_random);
	return test_connect(ctx, peer);
}

// seq_nrs after the SYN until the probe, started away from the wrap
static uint16 probe_offset(const struct test_peer *peer)
{
	utp_context *ctx = test_context(1452);
	utp_socket *s = connect_at(ctx, peer, 1000);
	byte syn[HEADER];
	uint16 const probe = test_send_until_probe(ctx, s, peer, syn);
	utp_destroy(ctx);
	return (uint16)(probe - 1000);
}

// The packet that would be the probe has seq_nr 0: the next one is.
static void check_probe_skips_zero(const struct test_peer *peer, uint16 offset)
{
	utp_context *ctx = test_context(1452);
	utp_socket *s = connect_at(ctx, peer, (uint16)(0 - offset));
	byte syn[HEADER];
	uint16 const probe = test_send_until_probe(ctx, s, peer, syn);
	test_expect(test_dontfrag_count == 1 && probe == 1,
		"wrap %s: the probe passes over seq 0 (probe %u, %zu DONTFRAG sends)", peer->name, probe, test_dontfrag_count);
	test_receive_ack(ctx, peer, syn, probe);
	test_expect(test_last_mtu("ACK").seen, "wrap %s: the probe at seq 1 is confirmed", peer->name);
	utp_destroy(ctx);
}

// The probe is 65535 and is lost, a packet after it (seq_nr 0) arrives: the
// selective ACK and the timeout find the probe across the wrap.
static void check_lost_probe_at_wrap(const struct test_peer *peer, uint16 offset, int floor)
{
	utp_context *ctx = test_context(1452);
	utp_socket *s = connect_at(ctx, peer, (uint16)(65535 - offset));
	byte syn[HEADER];
	uint16 const probe = test_send_until_probe(ctx, s, peer, syn);
	test_expect(probe == 65535 && test_seq_of(test_sent) != probe, "wrap %s: probe 65535, packets after it (probe %u)",
		peer->name, probe);
	test_receive_sack(ctx, peer, syn, 65534, test_sack_bit(65534, 0));
	test_now_ms += 10 * 1000;
	utp_check_timeouts(ctx);
	// one loss blames the probe; the ceiling waits for MTU_PROBE_TRIES (2)
	test_expect_mtu("wrap: probe 65535 lost", peer, "PROBE-TIMEOUT", floor, 1452, -1);
	test_expect(test_seq_of(test_sent) == 65535 && test_sent[1] == 0,
		"wrap %s: probe resent as seq %u without padding", peer->name, test_seq_of(test_sent));
	utp_destroy(ctx);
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
