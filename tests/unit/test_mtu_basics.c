/*
 * MTU search basics that hold for every family: connect starts the search
 * at the host's UDP MTU, and ICMP reports are matched to their connection.
 */
#include "utp_test.h"

#include <stdio.h>
#include <string.h>

static void check_connect(const struct test_peer *peer)
{
	utp_context *ctx = test_context(1452);
	test_connect(ctx, peer);
	test_expect_mtu("connect", peer, "RESET", -1, 1452, -1);
	utp_destroy(ctx);
}

static void check_icmp_lookup(const struct test_peer *peer)
{
	utp_context *ctx = test_context(1452);
	test_connect(ctx, peer);
	byte quoted[64];
	size_t const len = test_sent_len;
	memcpy(quoted, test_sent, len);
	const struct sockaddr *to = (const struct sockaddr *)&peer->ss;

	test_expect(utp_process_icmp_fragmentation(ctx, quoted, len, to, peer->len, 1420) == 1,
		"icmp %s: own packet is recognised", peer->name);
	test_expect(utp_process_icmp_fragmentation(ctx, quoted, 20, to, peer->len, 1420) == 1,
		"icmp %s: a 20-byte header is enough", peer->name);
	test_expect(utp_process_icmp_fragmentation(ctx, quoted, 19, to, peer->len, 1420) == 0,
		"icmp %s: too short to hold a header is ignored", peer->name);

	// the wrong peer: another port
	struct test_peer const other = test_other_port(peer);
	test_expect(utp_process_icmp_fragmentation(ctx, quoted, len, (const struct sockaddr *)&other.ss, peer->len, 1420) == 0,
		"icmp %s: another peer's address is ignored", peer->name);

	// a data packet carries the send id, the SYN's id + 1 on the connecting side
	uint16 const id = (uint16)(quoted[2] << 8 | quoted[3]);
	quoted[2] = (byte)((id + 1) >> 8);
	quoted[3] = (byte)(id + 1);
	test_expect(utp_process_icmp_fragmentation(ctx, quoted, len, to, peer->len, 1420) == 1,
		"icmp %s: a data packet's connection id is recognised", peer->name);
	quoted[2] ^= 0x55;
	test_expect(utp_process_icmp_fragmentation(ctx, quoted, len, to, peer->len, 1420) == 0,
		"icmp %s: unknown connection id is ignored", peer->name);
	utp_destroy(ctx);
}

// A next-hop MTU below what every link of the family carries (576 for
// IPv4, 1280 for IPv6, RFC 8200) or above 0x1fff halves the search range
// instead, and the search goes on below the new ceiling.
static void check_icmp_bogus_mtu(const struct test_peer *peer, int floor, uint16 next_hop)
{
	utp_context *ctx = test_context(1452);
	test_connect(ctx, peer);
	utp_process_icmp_fragmentation(ctx, test_sent, test_sent_len,
		(const struct sockaddr *)&peer->ss, peer->len, next_hop);
	int const ceiling = (floor + 1452) / 2;
	char what[32];
	(void)snprintf(what, sizeof what, "icmp next-hop %u", (unsigned)next_hop);
	test_expect_mtu(what, peer, "ICMP", floor, ceiling, test_common_size(floor == 1232, floor + TEST_PROBE_PADDING_MIN, ceiling, 1));
	utp_destroy(ctx);
}

int main(void)
{
	check_connect(&test_ipv4);
	check_connect(&test_ipv6);
	check_connect(&test_v4_mapped);
	check_icmp_lookup(&test_ipv4);
	check_icmp_lookup(&test_ipv6);
	check_icmp_lookup(&test_v4_mapped);
	static const uint16 bogus[] = { 0, 575 };
	for (int i = 0; i < TEST_FAMILIES; i++)
		for (size_t j = 0; j < sizeof bogus / sizeof bogus[0]; j++)
			check_icmp_bogus_mtu(test_families[i].peer, test_families[i].floor, bogus[j]);
	check_icmp_bogus_mtu(&test_ipv6, 1232, 1000);
	check_icmp_bogus_mtu(&test_ipv6, 1232, 1279);
	return test_result();
}
