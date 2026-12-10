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

// Packets built at 1452 before a report of 1300 go out again with
// UTP_UDP_FRAGMENT at their old size; new packets fit the new floor and a
// probe never gets the flag.
static void check_old_packets(const struct test_peer *peer)
{
	int const payload = 1300 - (peer == &test_ipv6 ? 40 : 20) - 8;
	struct test_conn c = test_done_at_ceiling(peer);
	(void)utp_write(c.s, test_data, sizeof test_data);
	utp_process_icmp_fragmentation(c.ctx, test_sent, test_sent_len,
		(const struct sockaddr *)&peer->ss, peer->len, 1300);
	test_now_ms += 20 * 1000;
	utp_check_timeouts(c.ctx);
	test_expect(test_fragment_count != 0 && test_fragment_len == 1452,
		"old packets %s: resent at 1452 bytes with UTP_UDP_FRAGMENT (%zu sends, last %zu bytes)", peer->name,
		test_fragment_count, test_fragment_len);
	size_t const queued = test_ack_old_packets(&c);
	(void)utp_write(c.s, test_data, sizeof test_data);
	test_expect(test_sent_len <= (size_t)payload, "old packets %s: new packets of %zu bytes fit %d", peer->name,
		test_sent_len, payload);
	// the report closed the search at its size: the next probe is the
	// ceiling, when the search starts again
	test_now_ms += 30 * 60 * 1000;
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_expect(test_dontfrag_len > (size_t)payload && test_fragment_count == queued,
		"old packets %s: probe of %zu bytes without UTP_UDP_FRAGMENT (%zu sends, %zu before)", peer->name,
		test_dontfrag_len, test_fragment_count, queued);
	utp_destroy(c.ctx);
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

	check_old_packets(&test_ipv4);
	check_old_packets(&test_ipv6);
	check_old_packets(&test_v4_mapped);
	return test_result();
}
