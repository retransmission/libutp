/*
 * The MTU search restarts every 30 minutes (mtu_reset()) and re-reads the
 * host's UDP MTU. Every packet is mtu_floor bytes; "current" is the size of
 * the next probe, the middle of floor and ceiling.
 */
#include "utp_test.h"

#include <string.h>

enum { HEADER = 20 };

static uint16 seq_of(const byte *pkt) { return (uint16)(pkt[16] << 8 | pkt[17]); }

static void receive_ack(utp_context *ctx, const struct test_peer *peer, const byte *syn, uint16 ack_nr)
{
	test_receive_state(ctx, peer, syn, ack_nr, 1 << 20, 0);
}

// Connect starts the floor at the family's size. mtu_reset() keeps a floor
// it already has, so it must start at 0, not whatever an earlier socket left
// in that memory.
static void check_init(const struct test_peer *peer, int floor)
{
	utp_context *ctx = test_context(1452);
	test_connect(ctx, peer);
	utp_destroy(ctx);

	ctx = test_context(1452);
	test_connect(ctx, peer);
	test_expect_mtu("connect", peer, "RESET", floor, 1452, (floor + 1452) / 2);
	utp_destroy(ctx);
}

// Thirty minutes after connect the SYN is resent, and send_packet() restarts
// the search with the host's new UDP MTU. The floor, the size of every
// packet, must follow a route narrower than it, and stay put otherwise.
static void check_reset(const struct test_peer *peer, uint64 new_udp_mtu, int floor)
{
	utp_context *ctx = test_context(1452);
	test_connect(ctx, peer);
	test_udp_mtu = new_udp_mtu;
	test_now_ms += 31 * 60 * 1000;
	utp_check_timeouts(ctx);
	int const ceiling = (int)new_udp_mtu;
	int const current = ceiling - floor <= 16 ? floor : (floor + ceiling) / 2;
	test_expect_mtu("reset after 30 min", peer, "RESET", floor, ceiling, current);
	utp_destroy(ctx);
}

// An acked probe raised the floor. The reset 30 minutes later keeps it:
// packets stay at that size rather than drop to the family's starting floor
// until a new search climbs back.
static void check_reset_keeps_floor(const struct test_peer *peer)
{
	struct test_conn c = test_probe_out(peer, 1452);
	int const raised = (int)test_dontfrag_len;
	test_conn_ack(&c, c.probe);
	test_expect_mtu("probe acked", peer, "ACK", raised, 1452, -1);
	test_now_ms += 31 * 60 * 1000;
	(void)utp_write(c.s, test_data, sizeof test_data);
	test_expect_mtu("reset keeps the raised floor", peer, "RESET", raised, 1452, -1);
	utp_destroy(c.ctx);
}

// A probe sent before a reset was sized for the old range. Its ACK after a
// reset to a route narrower than the probe must not raise the floor over
// the new ceiling.
static void check_probe_across_reset(const struct test_peer *peer)
{
	utp_context *ctx = test_context(1452);
	utp_socket *s = test_connect(ctx, peer);
	byte syn[HEADER];
	memcpy(syn, test_sent, HEADER);
	receive_ack(ctx, peer, syn, seq_of(syn));

	// write and ACK until a probe goes out, and leave it unacked
	static byte data[4096];
	memset(data, 'x', sizeof data);
	for (int round = 0; round < 100 && test_dontfrag_len == 0; round++) {
		(void)utp_write(s, data, 500);
		if (test_dontfrag_len != 0) break;
		test_now_ms += 10;
		receive_ack(ctx, peer, syn, seq_of(test_sent));
	}
	uint16 const probe = seq_of(test_dontfrag);
	test_expect(test_dontfrag_len != 0, "probe %s: %zu bytes", peer->name, test_dontfrag_len);

	uint64 const narrower = test_dontfrag_len - 1;
	test_udp_mtu = narrower;
	test_now_ms += 31 * 60 * 1000;
	(void)utp_write(s, data, sizeof data);
	test_expect_mtu("reset with a probe out", peer, "RESET", -1, (int)narrower, -1);

	receive_ack(ctx, peer, syn, probe);
	struct test_mtu const ack = test_last_mtu("ACK");
	test_expect(!ack.seen, "old probe acked %s: floor %d, ceiling %d", peer->name, ack.floor, ack.ceiling);
	utp_destroy(ctx);
}

int main(void)
{
	check_init(&test_ipv4, 576);
	check_init(&test_ipv6, 1232);
	check_init(&test_v4_mapped, 576);

	// narrower than the floor: the floor follows, and the search is done
	check_reset(&test_ipv4, 500, 500);
	check_reset(&test_ipv6, 1200, 1200);
	check_reset(&test_v4_mapped, 500, 500);

	// narrower, but above the floor
	check_reset(&test_ipv4, 1200, 576);
	check_reset(&test_ipv6, 1300, 1232);
	check_reset(&test_v4_mapped, 1200, 576);

	check_reset(&test_ipv4, 1452, 576);
	check_reset(&test_ipv6, 1452, 1232);
	check_reset(&test_v4_mapped, 1452, 576);

	check_reset_keeps_floor(&test_ipv4);
	check_reset_keeps_floor(&test_ipv6);
	check_reset_keeps_floor(&test_v4_mapped);

	check_probe_across_reset(&test_ipv4);
	check_probe_across_reset(&test_ipv6);
	check_probe_across_reset(&test_v4_mapped);
	return test_result();
}
