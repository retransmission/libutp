/*
 * An application calls libutp from its UTP_SENDTO callback: an in-memory link
 * hands over the peer's next packet at once, or sends the deferred ACKs. DATA
 * that arrives there gets an ACK of its own, as the packet being sent has the
 * older ack_nr. A deferred ACK goes out once. DATA that arrives while a
 * keepalive goes out, with the ack_nr of one packet less, is read in order.
 */
#include "utp_test.h"

enum { ID = 0x2000, DATA_LEN = 5, WRITE_LEN = 400, MAX_DEPTH = 3 };
// KEEPALIVE_INTERVAL in utp_internal.cpp
enum { KEEPALIVE_MS = 29000 };

static struct test_conn c;
static int depth;

// The peer's next DATA arrives.
static void receive_data(void)
{
	test_send_seq(&c, c.peer_seq++, DATA_LEN);
}

static void receive_in_sendto(utp_callback_arguments *a)
{
	(void)a;
	test_sendto_hook = NULL;
	receive_data();
}

static void issue_in_sendto(utp_callback_arguments *a)
{
	if (++depth < MAX_DEPTH) utp_issue_deferred_acks(a->context);
	depth--;
}

// A connection that has read DATA and acked it.
static void open_conn(const struct test_peer *peer)
{
	c = test_accept(peer, ID, 300);
	receive_data();
	utp_issue_deferred_acks(c.ctx);
}

// The same, and the next write goes out as an MTU probe: there is an RTT sample, and the peer's
// window is too small to wait for packets after the probe.
static void open_conn_for_probe(const struct test_peer *peer)
{
	open_conn(peer);
	test_peer_window = 3000;
	(void)utp_write(c.s, test_data, WRITE_LEN);
	test_now_ms += 10;
	test_conn_ack(&c, test_seq_of(test_sent));
}

// The ACKs scheduled now cover the peer's last DATA.
static void expect_acked(const char *what)
{
	uint16 const last = (uint16)(c.peer_seq - 1);
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_type_of(test_sent) == TEST_ST_STATE && test_ack_of(test_sent) == last,
		"DATA %u arrives as %s goes out %s: then a packet of type %d acks %u",
		last, what, c.peer->name, test_type_of(test_sent), test_ack_of(test_sent));
}

static void check_data_arrives(const struct test_peer *peer)
{
	open_conn(peer);
	receive_data();
	test_sendto_hook = receive_in_sendto;
	utp_issue_deferred_acks(c.ctx);
	expect_acked("an ACK");
	utp_destroy(c.ctx);

	open_conn(peer);
	test_sendto_hook = receive_in_sendto;
	(void)utp_write(c.s, test_data, WRITE_LEN);
	test_expect(test_dontfrag_count == 0, "a data packet, no probe, goes out %s", peer->name);
	expect_acked("a data packet");
	utp_destroy(c.ctx);

	open_conn_for_probe(peer);
	test_sendto_hook = receive_in_sendto;
	(void)utp_write(c.s, test_data, WRITE_LEN);
	test_expect(test_dontfrag_count == 1, "a probe goes out %s", peer->name);
	expect_acked("a probe");
	utp_destroy(c.ctx);
}

static void check_issue_acks(const struct test_peer *peer)
{
	open_conn(peer);
	receive_data();
	size_t before = test_sent_count;
	test_sendto_hook = issue_in_sendto;
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_sent_count == before + 1,
		"ACKs issued as an ACK goes out %s: %zu packets, want 1", peer->name, test_sent_count - before);
	utp_destroy(c.ctx);

	open_conn(peer);
	receive_data();
	before = test_sent_count;
	test_sendto_hook = issue_in_sendto;
	(void)utp_write(c.s, test_data, WRITE_LEN);
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_DATA,
		"ACKs issued as a data packet goes out %s: %zu packets, want 1, which carries the ACK",
		peer->name, test_sent_count - before);
	utp_destroy(c.ctx);

	open_conn_for_probe(peer);
	receive_data();
	before = test_sent_count;
	test_sendto_hook = issue_in_sendto;
	(void)utp_write(c.s, test_data, WRITE_LEN);
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_sent_count == before + 2 && test_dontfrag_count == 1
		&& test_type_of(test_sent) == TEST_ST_STATE,
		"ACKs issued as a probe goes out %s: %zu packets, want 2, the probe and one ACK",
		peer->name, test_sent_count - before);
	utp_destroy(c.ctx);
}

static void check_data_arrives_in_keepalive(const struct test_peer *peer)
{
	open_conn(peer);
	uint16 const acked = test_ack_of(test_sent);
	size_t const before = test_sent_count, read = test_read_len;
	test_sendto_hook = receive_in_sendto;
	test_now_ms += KEEPALIVE_MS;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before + 1 && test_ack_of(test_sent) == (uint16)(acked - 1),
		"a keepalive goes out %s: ack_nr %u after an ACK of %u", peer->name,
		test_ack_of(test_sent), acked);
	test_expect(test_read_len == read + DATA_LEN,
		"DATA arrives as a keepalive goes out %s: %zu bytes read, want %d", peer->name,
		test_read_len - read, DATA_LEN);
	expect_acked("a keepalive");
	utp_destroy(c.ctx);
}

static void checks(const struct test_peer *peer)
{
	check_data_arrives(peer);
	check_issue_acks(peer);
	check_data_arrives_in_keepalive(peer);
}

int main(void)
{
	return test_each_family(checks);
}
