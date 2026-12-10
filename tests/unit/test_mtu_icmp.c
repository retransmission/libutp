/*
 * ICMP "fragmentation needed" / ICMPv6 "Packet Too Big" report the next
 * hop's IP MTU. The MTU search works in UDP payload sizes, so the IP and
 * UDP headers of the connection's family must come off.
 */
#include "utp_test.h"

static void check(const struct test_peer *peer, uint16 next_hop_mtu, int payload)
{
	utp_context *ctx = test_context(1452);
	test_connect(ctx, peer);
	utp_process_icmp_fragmentation(ctx, test_sent, test_sent_len,
		(const struct sockaddr *)&peer->ss, peer->len, next_hop_mtu);
	test_expect_mtu("icmp next-hop", peer, "ICMP", -1, payload, payload);
	utp_destroy(ctx);
}

int main(void)
{
	check(&test_ipv4, 1420, 1420 - 20 - 8);
	check(&test_ipv6, 1420, 1420 - 40 - 8);
	check(&test_v4_mapped, 1420, 1420 - 20 - 8);

	// The smallest next-hop MTU accepted: below the IPv4 search floor, so
	// the floor must come down with the ceiling.
	check(&test_ipv4, 576, 576 - 20 - 8);
	check(&test_v4_mapped, 576, 576 - 20 - 8);
	// IPv6's minimum MTU (RFC 8200); test_mtu_basics checks one below it.
	check(&test_ipv6, 1280, 1280 - 40 - 8);

	// No common link MTU between the floor and the reported size: the search
	// has probed its ceiling, and must not end before it probes this one.
	check(&test_ipv4, 900, 900 - 20 - 8);
	check(&test_ipv6, 1320, 1320 - 40 - 8);
	return test_result();
}
