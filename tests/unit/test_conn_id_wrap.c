/*
 * Connection ids across the wrap of their 16 bits. The two ids of a
 * connection are one apart, so when one is 0xffff the other is 0: a SYN
 * with id 0xffff opens a connection that receives on 0, and a connection
 * libutp opens with receive id 0xffff sends on 0. RESETs on either id, and
 * ICMP reports that quote libutp's packets, find the connection.
 */
#include "utp_test.h"

// The test opens the connection with id 0xffff: libutp answers on 0xffff
// and reads the test's DATA on 0.
static void check_accept(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, 0xffff, 300);
	test_expect(test_accept_count == 1 && test_conn_id_of(c.syn) == 0xffff,
		"accept %s: SYN-ACK on id 0x%04x", peer->name, test_conn_id_of(c.syn));

	struct test_pkt const syn = test_pkt(TEST_ST_SYN, 0xffff, 300, 0);
	test_receive_pkt(c.ctx, peer, &syn);
	test_expect(test_sent_count == 2 && test_type_of(test_sent) == TEST_ST_STATE && test_accept_count == 1,
		"accept %s: the SYN again is answered again (%zu sent, %d accepted)", peer->name, test_sent_count,
		test_accept_count);

	struct test_pkt data = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq);
	data.data = (const byte *)"hello";
	data.len = 5;
	test_receive_pkt(c.ctx, peer, &data);
	test_expect(test_read_len == 5, "accept %s: DATA on id 0 is read (%zu bytes)", peer->name, test_read_len);
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_type_of(test_sent) == TEST_ST_STATE && test_conn_id_of(test_sent) == 0xffff
		&& test_ack_of(test_sent) == 301, "accept %s: ACK on id 0x%04x acks %u", peer->name,
		test_conn_id_of(test_sent), test_ack_of(test_sent));
	utp_destroy(c.ctx);
}

// A RESET on `id` ends the connection the test opened with id 0xffff.
static void check_accept_reset(const struct test_peer *peer, uint16 id)
{
	struct test_conn c = test_accept(peer, 0xffff, 300);
	struct test_pkt const rst = test_pkt(TEST_ST_RESET, id, c.peer_seq, c.peer_ack);
	test_receive_pkt(c.ctx, peer, &rst);
	test_expect(test_error == UTP_ECONNRESET, "accept %s: RESET on id 0x%04x, error %d, want ECONNRESET",
		peer->name, id, test_error);
	utp_destroy(c.ctx);
}

// libutp opens the connection with receive id 0xffff, and sends on 0.
static void check_connect(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, 1452, 0, 0);
	test_expect(test_conn_id_of(c.syn) == 0xffff && test_on_connect == 1, "connect %s: SYN on id 0x%04x connects",
		peer->name, test_conn_id_of(c.syn));
	(void)utp_write(c.s, test_data, 10);
	test_expect(test_type_of(test_sent) == TEST_ST_DATA && test_conn_id_of(test_sent) == 0,
		"connect %s: DATA on id 0x%04x", peer->name, test_conn_id_of(test_sent));
	utp_destroy(c.ctx);
}

// A RESET on `id` ends the connection libutp opened with receive id 0xffff.
static void check_connect_reset(const struct test_peer *peer, uint16 id)
{
	struct test_conn c = test_connected(peer, 1452, 0, 0);
	struct test_pkt const rst = test_pkt(TEST_ST_RESET, id, c.peer_seq, c.peer_ack);
	test_receive_pkt(c.ctx, peer, &rst);
	test_expect(test_error == UTP_ECONNRESET, "connect %s: RESET on id 0x%04x, error %d, want ECONNRESET",
		peer->name, id, test_error);
	utp_destroy(c.ctx);
}

// An ICMP port unreachable that quotes libutp's DATA, sent on id 0, ends
// the connection.
static void check_connect_icmp(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, 1452, 0, 0);
	(void)utp_write(c.s, test_data, 10);
	int const known = utp_process_icmp_error(c.ctx, test_sent, TEST_HEADER, (const struct sockaddr *)&peer->ss,
		peer->len);
	test_expect(known == 1 && test_error == UTP_ECONNRESET,
		"connect %s: ICMP on DATA id 0x%04x: recognised %d, error %d, want ECONNRESET", peer->name,
		test_conn_id_of(test_sent), known, test_error);
	utp_destroy(c.ctx);
}

static void check_all(const struct test_peer *peer)
{
	check_accept(peer);
	check_accept_reset(peer, 0); // the id the peer sends on
	check_accept_reset(peer, 0xffff); // the id libutp sends on
	check_connect(peer);
	check_connect_reset(peer, 0xffff); // the id the peer sends on
	check_connect_reset(peer, 0); // the id libutp sends on
	check_connect_icmp(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
