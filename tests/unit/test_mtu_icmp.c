/*
 * ICMP "fragmentation needed" / ICMPv6 "Packet Too Big" report the next
 * hop's IP MTU. The MTU search works in UDP payload sizes, so the IP and
 * UDP headers of the connection's family must come off.
 */
#include "utp_test.h"

static void check(const struct test_peer *peer, uint16_t next_hop_mtu, int payload)
{
	utp_context *ctx = test_context(1452);
	test_connect(ctx, peer);
	utp_process_icmp_fragmentation(ctx, test_sent, test_sent_len,
		(const struct sockaddr *)&peer->ss, peer->len, next_hop_mtu);
	test_expect_mtu("icmp next-hop", peer, "ICMP", -1, payload, payload);
	utp_destroy(ctx);
}

// A connection past its lost try at the ceiling, then a report of
// `next_hop_mtu`
static struct test_conn report_after_ceiling(const struct test_peer *peer, uint16_t next_hop_mtu)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	utp_process_icmp_fragmentation(c.ctx, test_sent, test_sent_len,
		(const struct sockaddr *)&peer->ss, peer->len, next_hop_mtu);
	return c;
}

// A report after the search probed its ceiling once, with no common link
// MTU between the floor and the reported size: the search must probe that
// size before it ends.
static void check_after_ceiling(const struct test_peer *peer, uint16_t next_hop_mtu, int payload)
{
	struct test_conn c = report_after_ceiling(peer, next_hop_mtu);
	test_expect_mtu("icmp after the ceiling try", peer, "ICMP", -1, payload, payload);
	utp_destroy(c.ctx);
}

// A report one byte above a common link MTU, and its size lost twice: the
// common size below is the next probe, not the end of the search.
static void check_one_above_common(const struct test_peer *peer, uint16_t next_hop_mtu, int payload)
{
	struct test_conn c = report_after_ceiling(peer, next_hop_mtu);
	for (int i = 0; i < TEST_MTU_PROBE_TRIES; i++) {
		(void)test_write_until_probe(&c, sizeof test_data, 1);
		test_expect(test_dontfrag_len == (size_t)payload, "icmp one above %s: probe %d is %d bytes (got %zu)",
			peer->name, i + 1, payload, test_dontfrag_len);
		test_lose_probe_sack(&c);
	}
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_expect(test_dontfrag_len == (size_t)payload - 1, "icmp one above %s: then a %d-byte probe (got %zu)",
		peer->name, payload - 1, test_dontfrag_len);
	utp_destroy(c.ctx);
}

// A report one byte above a common link MTU with another less than 12 bytes
// below it (1420 and 1412 bytes IP), on a path of that MTU: once the report's
// size is lost twice, the search probes the common size before the one below
// it, which would leave no room to pad a full packet to it, and ends there.
static void check_one_above_close_common(const struct test_peer *peer, uint16_t next_hop_mtu, int path)
{
	struct test_conn c = report_after_ceiling(peer, next_hop_mtu);
	for (int round = 0; round < 10; round++) {
		uint16_t const probe = test_write_until_probe(&c, sizeof test_data, 1);
		if (test_last_mtu("DONE").seen) break;
		uint16_t const last = test_seq_of(test_sent);
		if ((int)test_dontfrag_len > path) test_conn_sack_lost(&c, probe);
		test_now_ms += 10;
		test_conn_ack(&c, last);
	}
	struct test_mtu const done = test_last_mtu("DONE");
	test_expect(done.seen && done.floor == path, "icmp above a close common size %s: done at %d (want %d)",
		peer->name, done.floor, path);
	utp_destroy(c.ctx);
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
	// longer than every RTO up to the 5th (16 s)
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
	check_after_ceiling(&test_ipv4, 900, 900 - 20 - 8);
	check_after_ceiling(&test_ipv6, 1320, 1320 - 40 - 8);

	// one above SLIP (1006) and a common VPN size (1380)
	check_one_above_common(&test_ipv4, 1007, 1007 - 20 - 8);
	check_one_above_common(&test_ipv6, 1381, 1381 - 40 - 8);
	// one above 1420, with 1412 below it, on a 1420-byte path
	check_one_above_close_common(&test_ipv4, 1421, 1420 - 20 - 8);
	check_one_above_close_common(&test_ipv6, 1421, 1420 - 40 - 8);

	check_old_packets(&test_ipv4);
	check_old_packets(&test_ipv6);
	check_old_packets(&test_v4_mapped);
	return test_result();
}
