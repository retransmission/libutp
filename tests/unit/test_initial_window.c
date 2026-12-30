/*
 * A connection's first flight: RFC 5681 3.1's initial window, 4 packets or 3 of more than 1095
 * bytes, and one packet if the SYN or the SYN-ACK was lost.
 */
#include "utp_test.h"

enum { SYN_SEQ = 0x2001, PEER_SEQ = 200, CONN_ID = 0x3000, RTT_MS = 20 };

// Offer the connection more than its window holds: `want` packets of `udp_len` bytes go out.
static void expect_flight(struct test_conn *c, size_t want, size_t udp_len, const char *what)
{
	uint16_t first;
	size_t const n = test_conn_fill(c, &first);
	test_expect(n == want && test_type_of(test_sent) == TEST_ST_DATA && test_sent_len == udp_len,
		"%s %s: first flight of %zu packets, the last of %zu bytes (want %zu of %zu)",
		what, c->peer->name, n, test_sent_len, want, udp_len);
	test_expect(utp_get_stats(c->s)->loss_cuts == 0, "%s %s: no loss cut", what, c->peer->name);
}

static void check_connected(const struct test_peer *peer, size_t udp_mtu, size_t want,
	const char *what)
{
	struct test_conn c = test_connected(peer, udp_mtu, RTT_MS, SYN_SEQ);
	expect_flight(&c, want, udp_mtu, what);
	utp_destroy(c.ctx);
}

static void check_syn_lost(const struct test_peer *peer)
{
	size_t const floor = (size_t)test_family_floor(peer);
	struct test_conn c = test_syn_sent(peer, floor, SYN_SEQ);
	test_now_ms += 3000; // the SYN's timeout
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == 2 && test_type_of(test_sent) == TEST_ST_SYN,
		"%s: the timeout resends the SYN", peer->name);
	test_now_ms += RTT_MS;
	test_conn_ack(&c, SYN_SEQ);
	expect_flight(&c, 1, floor, "connected, SYN lost");
	utp_destroy(c.ctx);
}

// The peer's first DATA completes the handshake.
static void complete_accept(struct test_conn *c)
{
	struct test_pkt data = test_conn_pkt(c, TEST_ST_DATA, c->peer_seq++);
	data.data = test_data;
	data.len = 10;
	test_receive_pkt(c->ctx, c->peer, &data);
}

static void check_accepted(const struct test_peer *peer)
{
	size_t const floor = (size_t)test_family_floor(peer);
	struct test_conn c = test_accept(peer, CONN_ID, PEER_SEQ);
	complete_accept(&c);
	expect_flight(&c, test_initial_packets(peer), floor, "accepted");
	utp_destroy(c.ctx);

	// the peer resends its SYN, as if our SYN-ACK was lost
	c = test_accept(peer, CONN_ID, PEER_SEQ);
	struct test_pkt const syn = test_pkt(TEST_ST_SYN, CONN_ID, PEER_SEQ, 0);
	test_receive_pkt(c.ctx, peer, &syn);
	complete_accept(&c);
	expect_flight(&c, 1, floor, "accepted, SYN-ACK lost");
	utp_destroy(c.ctx);
}

// A peer window too small for a probe with followers: the probe goes alone, but not as the first
// packet. With no RTT sample yet, its loss would show only at the initial timeout of 3 seconds.
static void check_first_packet_no_probe(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, CONN_ID, PEER_SEQ);
	test_peer_window = 2000;
	complete_accept(&c);
	test_expect(utp_write(c.s, test_data, 100) == 100 && test_dontfrag_count == 0,
		"small peer window %s: the first packet is no MTU probe", peer->name);
	test_now_ms += RTT_MS;
	test_conn_ack(&c, test_seq_of(test_sent));
	test_expect(utp_write(c.s, test_data, 100) == 100 && test_dontfrag_count == 1,
		"small peer window %s: the second packet is an MTU probe", peer->name);
	utp_destroy(c.ctx);
}

static void check_family(const struct test_peer *peer)
{
	check_connected(peer, (size_t)test_family_floor(peer), test_initial_packets(peer), "connected");
	check_syn_lost(peer);
	check_accepted(peer);
	check_first_packet_no_probe(peer);
}

int main(void)
{
	// a host MTU below the family's floor lowers the packet size, which sets how many go out
	enum { MAX_FOUR_PACKETS = 1095 + TEST_HEADER };
	check_connected(&test_ipv6, 576, 4, "small MTU");
	check_connected(&test_ipv6, MAX_FOUR_PACKETS, 4, "largest of 4 packets");
	check_connected(&test_ipv6, MAX_FOUR_PACKETS + 1, 3, "smallest of 3 packets");

	return test_each_family(check_family);
}
