/*
 * BEP 29's handshake, from both ends. The initiator sends SYN with its
 * receive id and sends on id + 1; the acceptor answers with a STATE packet
 * (the SYN-ACK) on the SYN's id and receives on id + 1. An unanswered SYN is
 * resent, then given up; a RESET in answer to it is reported.
 */
#include "utp_test.h"

static uint64 on_firewall_block(utp_callback_arguments *a) { (void)a; return 1; }

// libutp opens the connection; the test's SYN-ACK must carry its receive id
// and ack the SYN.
static void check_initiator(const struct test_peer *peer)
{
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	test_set_random(ctx, 0x1000); // receive id 0x1000, SYN seq_nr 0x1001
	utp_socket *s = test_connect(ctx, peer);
	test_expect(test_type_of(test_sent) == TEST_ST_SYN && test_conn_id_of(test_sent) == 0x1000
		&& test_seq_of(test_sent) == 0x1001, "initiator %s: SYN on the receive id", peer->name);
	test_expect(utp_write(s, test_data, 100) == 0, "initiator %s: no writes before the SYN-ACK", peer->name);

	struct test_pkt synack = test_pkt(TEST_ST_STATE, 0x1001, 300, 0x1001);
	test_receive_pkt(ctx, peer, &synack);
	test_expect(test_on_connect == 0 && test_type_of(test_sent) == TEST_ST_RESET,
		"initiator %s: a SYN-ACK on the send id is for no connection (RESET)", peer->name);

	synack.conn_id = 0x1000;
	struct test_peer const elsewhere = test_other_port(peer);
	test_receive_pkt(ctx, &elsewhere, &synack);
	test_expect(test_on_connect == 0, "initiator %s: a SYN-ACK from another port is ignored", peer->name);

	synack.ack_nr = 0x1005;
	test_receive_pkt(ctx, peer, &synack);
	test_expect(test_on_connect == 0, "initiator %s: a SYN-ACK acking a packet never sent is ignored", peer->name);

	synack.ack_nr = 0x1001;
	test_receive_pkt(ctx, peer, &synack);
	test_expect(test_on_connect == 1, "initiator %s: the SYN-ACK connects", peer->name);

	(void)utp_write(s, test_data, 100);
	test_expect(test_type_of(test_sent) == TEST_ST_DATA && test_conn_id_of(test_sent) == 0x1001
		&& test_seq_of(test_sent) == 0x1002 && test_ack_of(test_sent) == 299,
		"initiator %s: DATA on the send id: id 0x%04x seq_nr 0x%04x ack_nr %u", peer->name,
		test_conn_id_of(test_sent), test_seq_of(test_sent), test_ack_of(test_sent));
	utp_destroy(ctx);
}

// The test opens the connection; libutp answers on the SYN's id and takes
// the test's DATA on id + 1.
static void check_acceptor(const struct test_peer *peer)
{
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	test_set_random(ctx, 0x7000);
	struct test_pkt const syn = test_pkt(TEST_ST_SYN, 0x2000, 300, 0);
	test_receive_pkt(ctx, peer, &syn);
	test_expect(test_accept_count == 1 && test_accepted != NULL, "acceptor %s: SYN is accepted", peer->name);
	test_expect(test_sent_count == 1 && test_type_of(test_sent) == TEST_ST_STATE, "acceptor %s: SYN-ACK is a STATE",
		peer->name);
	test_expect(test_conn_id_of(test_sent) == 0x2000 && test_ack_of(test_sent) == 300 && test_seq_of(test_sent) == 0x7000,
		"acceptor %s: SYN-ACK: id 0x%04x ack_nr %u seq_nr 0x%04x", peer->name, test_conn_id_of(test_sent),
		test_ack_of(test_sent), test_seq_of(test_sent));

	// BEP 29's acceptor counts the SYN-ACK as a packet; libutp's does not, so
	// its first DATA reuses the SYN-ACK's seq_nr and the peer acks 0x6fff
	struct test_pkt data = test_pkt(TEST_ST_DATA, 0x2000, 301, 0x6fff);
	data.data = (const byte *)"hello";
	data.len = 5;
	test_receive_pkt(ctx, peer, &data);
	test_expect(test_read_len == 0 && test_type_of(test_sent) == TEST_ST_RESET,
		"acceptor %s: DATA on the SYN's id is for no connection (RESET)", peer->name);

	data.conn_id = 0x2001;
	test_receive_pkt(ctx, peer, &data);
	test_expect(test_read_len == 5, "acceptor %s: DATA on id + 1 is read (%zu bytes)", peer->name, test_read_len);
	utp_issue_deferred_acks(ctx);
	test_expect(test_type_of(test_sent) == TEST_ST_STATE && test_conn_id_of(test_sent) == 0x2000
		&& test_ack_of(test_sent) == 301, "acceptor %s: ACK on the send id acks 301", peer->name);

	(void)utp_write(test_accepted, test_data, 10);
	test_expect(test_type_of(test_sent) == TEST_ST_DATA && test_seq_of(test_sent) == 0x7000,
		"acceptor %s: first DATA has the SYN-ACK's seq_nr", peer->name);
	utp_destroy(ctx);
}

// A resent SYN means the SYN-ACK was lost: until the peer's DATA connects,
// the SYN libutp accepted is answered with the same SYN-ACK again. Any other
// SYN on the connection's id is ignored, and none opens a second connection.
static void check_repeated_syn(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, 0x2000, 300);
	struct test_pkt const syn = test_pkt(TEST_ST_SYN, 0x2000, 300, 0);

	test_receive_pkt(c.ctx, peer, &syn);
	test_expect(test_sent_count == 2 && test_type_of(test_sent) == TEST_ST_STATE
		&& test_conn_id_of(test_sent) == test_conn_id_of(c.syn) && test_seq_of(test_sent) == test_seq_of(c.syn)
		&& test_ack_of(test_sent) == test_ack_of(c.syn),
		"repeated syn %s: answered with the same SYN-ACK (%zu sent, id 0x%04x seq_nr 0x%04x ack_nr %u)",
		peer->name, test_sent_count, test_conn_id_of(test_sent), test_seq_of(test_sent), test_ack_of(test_sent));

	size_t sent = test_sent_count;
	struct test_pkt other = syn;
	other.seq_nr = 301;
	test_receive_pkt(c.ctx, peer, &other);
	test_expect(test_sent_count == sent, "repeated syn %s: a SYN with another seq_nr is not answered", peer->name);

	struct test_pkt data = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq);
	data.data = (const byte *)"hello";
	data.len = 5;
	test_receive_pkt(c.ctx, peer, &data);
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_read_len == 5, "repeated syn %s: DATA connects", peer->name);
	sent = test_sent_count;
	test_receive_pkt(c.ctx, peer, &syn);
	test_expect(test_sent_count == sent, "repeated syn %s: the SYN after DATA is not answered", peer->name);
	test_expect(test_accept_count == 1, "repeated syn %s: one connection", peer->name);
	utp_destroy(c.ctx);
}

// Without UTP_ON_ACCEPT, or when UTP_ON_FIREWALL says no, a SYN opens nothing.
static void check_refused(const struct test_peer *peer)
{
	struct test_pkt const syn = test_pkt(TEST_ST_SYN, 0x2000, 300, 0);
	utp_context *ctx = test_context(1452);
	test_receive_pkt(ctx, peer, &syn);
	test_expect(test_sent_count == 0, "refused %s: no UTP_ON_ACCEPT, no SYN-ACK", peer->name);
	utp_destroy(ctx);

	ctx = test_context(1452);
	test_track(ctx);
	utp_set_callback(ctx, UTP_ON_FIREWALL, on_firewall_block);
	test_receive_pkt(ctx, peer, &syn);
	test_expect(test_sent_count == 0 && test_accept_count == 0, "refused %s: firewall, no SYN-ACK", peer->name);
	utp_destroy(ctx);
}

// An unanswered SYN is resent after 3 s, again after twice that, and the
// connection fails with UTP_ETIMEDOUT at the third timeout.
static void check_syn_timeout(const struct test_peer *peer)
{
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	test_connect(ctx, peer);
	uint16 const seq = test_seq_of(test_sent);
	uint64 resent_at[4] = { 0 };
	size_t resends = 0;
	uint64 failed_at = 0;
	for (uint64 t = 1500; t <= 30000 && failed_at == 0; t += 500) {
		size_t const before = test_sent_count;
		test_now_ms = t;
		utp_check_timeouts(ctx);
		if (test_sent_count != before && resends < 4) {
			resent_at[resends++] = t;
			test_expect(test_type_of(test_sent) == TEST_ST_SYN && test_seq_of(test_sent) == seq,
				"syn timeout %s: the same SYN is resent", peer->name);
		}
		if (test_error >= 0) failed_at = t;
	}
	test_expect(resends == 2 && resent_at[0] == 4000 && resent_at[1] == 10000,
		"syn timeout %s: %zu resends, at %u and %u ms (want 4000 and 10000)", peer->name, resends,
		(unsigned)resent_at[0], (unsigned)resent_at[1]);
	test_expect(failed_at == 22000 && test_error == UTP_ETIMEDOUT, "syn timeout %s: UTP_ETIMEDOUT at %u ms",
		peer->name, (unsigned)failed_at);
	utp_destroy(ctx);
}

// A RESET in answer to the SYN fails the connection.
static void check_syn_reset(const struct test_peer *peer)
{
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	test_connect(ctx, peer);
	struct test_pkt const rst = test_pkt(TEST_ST_RESET, test_conn_id_of(test_sent), 300, test_seq_of(test_sent));
	test_receive_pkt(ctx, peer, &rst);
	test_expect(test_error >= 0 && test_on_connect == 0, "syn reset %s: reported as error %d", peer->name, test_error);
	utp_destroy(ctx);
}

static void check_all(const struct test_peer *peer)
{
	check_initiator(peer);
	check_acceptor(peer);
	check_repeated_syn(peer);
	check_refused(peer);
	check_syn_timeout(peer);
	check_syn_reset(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
