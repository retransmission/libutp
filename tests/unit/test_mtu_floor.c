/*
 * The MTU search floor is the largest UDP payload the family is sure to
 * carry: 576 for IPv4, 1232 for IPv6 (1280 - 40 - 8, RFC 8200), but never
 * above the host's UDP MTU. test_mtu_basics checks that an ICMPv6 next-hop
 * MTU below 1280 does not lower the ceiling under that floor.
 */
#include "utp_test.h"

static void check(const struct test_peer *peer, uint64_t udp_mtu, int floor)
{
	utp_context *ctx = test_context(udp_mtu);
	test_connect(ctx, peer);
	test_expect_mtu("floor", peer, "RESET", floor, (int)udp_mtu, -1);
	utp_destroy(ctx);
}

int main(void)
{
	for (int i = 0; i < TEST_FAMILIES; i++)
		check(test_families[i].peer, 1452, test_families[i].floor);

	// The host reports less than the family's floor.
	check(&test_ipv4, 500, 500);
	check(&test_ipv6, 1200, 1200);
	check(&test_v4_mapped, 500, 500);

	return test_result();
}
