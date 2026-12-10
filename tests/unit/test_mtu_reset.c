/*
 * The MTU search restarts every 30 minutes (mtu_reset()) and re-reads the
 * host's UDP MTU.
 */
#include "utp_test.h"

#include <string.h>

enum { ST_STATE = 2, HEADER = 20 };

static uint16 seq_of(const byte *pkt) { return (uint16)(pkt[16] << 8 | pkt[17]); }

// A STATE packet from the peer, acking up to `ack_nr`.
static void receive_ack(utp_context *ctx, const struct test_peer *peer, const byte *syn, uint16 ack_nr)
{
	byte pkt[HEADER] = { ST_STATE << 4 | 1, 0, syn[2], syn[3] };
	// the peer's clock, and a steady 1 ms delay of our packets: libutp grows
	// the window only on a non-zero delay sample
	uint32 const usec = (uint32)(test_now_ms * 1000);
	pkt[4] = (byte)(usec >> 24); pkt[5] = (byte)(usec >> 16); pkt[6] = (byte)(usec >> 8); pkt[7] = (byte)usec;
	pkt[10] = 1000 >> 8; pkt[11] = 1000 & 0xff;
	pkt[12] = 0x00; pkt[13] = 0x10; // 1 MiB receive window
	pkt[16] = 0; pkt[17] = 100;     // the peer's seq_nr
	pkt[18] = (byte)(ack_nr >> 8); pkt[19] = (byte)ack_nr;
	test_receive(ctx, peer, pkt, sizeof pkt);
}

// Connect logs the packet size before it sets it: it must start at 0, not
// whatever an earlier socket left in that memory.
static void check_init(const struct test_peer *peer)
{
	utp_context *ctx = test_context(1452);
	test_connect(ctx, peer);
	utp_destroy(ctx);

	ctx = test_context(1452);
	test_connect(ctx, peer);
	test_expect_mtu("connect", peer, "RESET", -1, 1452, 0);
	utp_destroy(ctx);
}

// Thirty minutes after connect the SYN is resent, and send_packet() restarts
// the search with the host's new UDP MTU. The packet size must follow a
// narrower route, and stay put when the route did not change. A size at the
// floor is never probed, so the search must move it to the midpoint.
static void check_reset(const struct test_peer *peer, uint64 udp_mtu, uint64 new_udp_mtu, int current)
{
	utp_context *ctx = test_context(udp_mtu);
	test_connect(ctx, peer);
	test_udp_mtu = new_udp_mtu;
	test_now_ms += 31 * 60 * 1000;
	utp_check_timeouts(ctx);
	test_expect_mtu("reset after 30 min", peer, "RESET", -1, (int)new_udp_mtu, current);
	utp_destroy(ctx);
}

// A probe sent before a reset was sized for the old range. Its ACK after a
// reset to a narrower route must not raise the floor over the new ceiling.
static void check_probe_across_reset(const struct test_peer *peer)
{
	utp_context *ctx = test_context(1452);
	utp_socket *s = test_connect(ctx, peer);
	byte syn[HEADER];
	memcpy(syn, test_sent, HEADER);
	receive_ack(ctx, peer, syn, seq_of(syn));

	// grow the window with packets at the floor, which are never probes, so
	// there is room to send after the probe
	static byte data[4096];
	memset(data, 'x', sizeof data);
	for (int round = 0; round < 100; round++) {
		(void)utp_write(s, data, 500);
		test_now_ms += 10;
		receive_ack(ctx, peer, syn, seq_of(test_sent));
	}
	test_expect(test_dontfrag_len == 0, "probe %s: none before the big write", peer->name);
	(void)utp_write(s, data, sizeof data);
	uint16 const probe = seq_of(test_dontfrag);
	test_expect(test_dontfrag_len == 1452, "probe %s: %zu bytes", peer->name, test_dontfrag_len);

	test_udp_mtu = 1300;
	test_now_ms += 31 * 60 * 1000;
	(void)utp_write(s, data, sizeof data);
	test_expect_mtu("reset with a probe out", peer, "RESET", -1, 1300, -1);

	receive_ack(ctx, peer, syn, probe);
	struct test_mtu const ack = test_last_mtu("ACK");
	test_expect(!ack.seen, "old probe acked %s: floor %d, ceiling %d", peer->name, ack.floor, ack.ceiling);
	utp_destroy(ctx);
}

int main(void)
{
	check_init(&test_ipv4);
	check_init(&test_ipv6);
	check_init(&test_v4_mapped);

	check_reset(&test_ipv4, 1452, 1200, 1200);
	check_reset(&test_ipv6, 1452, 1300, 1300);
	check_reset(&test_v4_mapped, 1452, 1200, 1200);

	check_reset(&test_ipv4, 1452, 1452, 1452);
	check_reset(&test_ipv6, 1452, 1452, 1452);
	check_reset(&test_v4_mapped, 1452, 1452, 1452);

	// the size was the floor: the host reported less at connect, or (IPv6)
	// the search ended at 1232, and the route has widened since
	check_reset(&test_ipv4, 500, 1452, (576 + 1452) / 2);
	check_reset(&test_ipv6, 1232, 1452, (1232 + 1452) / 2);
	check_reset(&test_v4_mapped, 500, 1452, (576 + 1452) / 2);

	check_probe_across_reset(&test_ipv4);
	check_probe_across_reset(&test_ipv6);
	check_probe_across_reset(&test_v4_mapped);
	return test_result();
}
