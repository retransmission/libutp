/*
 * BEP 29's handshake, from both ends. The initiator sends SYN with its
 * receive id and sends on id + 1; the acceptor answers with a STATE packet
 * (the SYN-ACK) on the SYN's id and receives on id + 1. Only the SYN-ACK
 * connects the initiator. An unanswered SYN is resent, then given up; a RESET
 * in answer to it is reported.
 */
#include "utp_test.h"

static uint64_t on_firewall_allow(utp_callback_arguments *a) { (void)a; return 0; }
static uint64_t on_firewall_block(utp_callback_arguments *a) { (void)a; return 1; }
static uint64_t on_firewall_block_high(utp_callback_arguments *a)
{
	(void)a;
	return (uint64_t)1 << 32;
}

// Furthest ack_nr behind the SYN that passes utp_incoming.cpp's outer ack_nr
// window: cur_window_packets (1) + ACK_NR_ALLOWED_WINDOW (3).
enum { SYN_ACK_WINDOW = 4 };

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

	static const uint16_t stale_acks[] = { 0x1001 - 1, 0x1001 - SYN_ACK_WINDOW };
	for (size_t i = 0; i < sizeof stale_acks / sizeof stale_acks[0]; i++) {
		struct test_pkt bogus = synack;
		bogus.seq_nr = 9000;
		bogus.ack_nr = stale_acks[i];
		test_receive_pkt(ctx, peer, &bogus);
		test_expect(test_on_connect == 0,
			"initiator %s: STATE with ack_nr 0x%04x before SYN is ignored",
			peer->name, stale_acks[i]);
	}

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
	data.data = (const uint8_t *)"hello";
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
	uint64_t const nrecv = utp_get_stats(c.s)->nrecv;

	test_receive_pkt(c.ctx, peer, &syn);
	test_expect(utp_get_stats(c.s)->nrecv == nrecv + 1, "repeated syn %s: the SYN is counted as received",
		peer->name);
	test_expect(test_sent_count == 2 && test_type_of(test_sent) == TEST_ST_STATE
		&& test_conn_id_of(test_sent) == test_conn_id_of(c.syn) && test_seq_of(test_sent) == test_seq_of(c.syn)
		&& test_ack_of(test_sent) == test_ack_of(c.syn),
		"repeated syn %s: answered with the same SYN-ACK (%zu sent, id 0x%04x seq_nr 0x%04x ack_nr %u)",
		peer->name, test_sent_count, test_conn_id_of(test_sent), test_seq_of(test_sent), test_ack_of(test_sent));

	size_t const sent = test_sent_count;
	struct test_pkt other = syn;
	other.seq_nr = 301;
	test_receive_pkt(c.ctx, peer, &other);
	test_expect(test_sent_count == sent, "repeated syn %s: a SYN with another seq_nr is not answered", peer->name);

	test_send_str(&c, TEST_ST_DATA, c.peer_seq, "hello");
	test_expect(test_read_len == 5, "repeated syn %s: DATA connects", peer->name);
	test_receive_pkt(c.ctx, peer, &syn);
	test_expect(test_sent_count == sent, "repeated syn %s: the SYN after DATA is not answered", peer->name);
	test_expect(test_accept_count == 1, "repeated syn %s: one connection", peer->name);
	utp_destroy(c.ctx);

	// utp_close() leaves the socket in the hash, ack_nr unchanged, until utp_check_timeouts()
	c = test_accept(peer, 0x2000, 300);
	utp_close(c.s);
	test_receive_pkt(c.ctx, peer, &syn);
	test_expect(test_sent_count == 1, "repeated syn %s: a closed socket's SYN is not answered", peer->name);
	utp_destroy(c.ctx);
}

// A resent SYN is answered at most 4 times, also after UTP_ON_ACCEPT is
// cleared. The answers do not count as timeouts of the connection's DATA.
static void check_repeated_syn_limit(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, 0x2000, 300);
	struct test_pkt const syn = test_pkt(TEST_ST_SYN, 0x2000, 300, 0);
	utp_set_callback(c.ctx, UTP_ON_ACCEPT, NULL);
	for (int i = 0; i < 6; i++)
		test_receive_pkt(c.ctx, peer, &syn);
	test_expect(test_sent_count == 1 + 4, "repeated syn limit %s: 4 more SYN-ACKs, got %zu", peer->name,
		test_sent_count - 1);

	test_send_str(&c, TEST_ST_DATA, c.peer_seq, "hello");
	(void)utp_write(c.s, test_data, 10);
	uint16_t const seq = test_seq_of(test_sent);
	test_now_ms += 5000;
	utp_check_timeouts(c.ctx);
	test_expect(test_error < 0 && test_type_of(test_sent) == TEST_ST_DATA && test_seq_of(test_sent) == seq,
		"repeated syn limit %s: the first timeout resends the DATA (error %d)", peer->name, test_error);
	utp_destroy(c.ctx);
}

// Without UTP_ON_ACCEPT, or when UTP_ON_FIREWALL returns non-zero, a SYN opens
// nothing; a 0 result lets it in.
static void check_refused(const struct test_peer *peer)
{
	utp_context *ctx = test_context(1452);
	struct test_pkt syn = test_pkt(TEST_ST_SYN, 0x2000, 300, 0);
	test_receive_pkt(ctx, peer, &syn);
	test_expect(test_sent_count == 0, "refused %s: no UTP_ON_ACCEPT, no SYN-ACK", peer->name);
	utp_destroy(ctx);

	static const struct { utp_callback_t *cb; int accept; const char *what; } cases[] = {
		{ on_firewall_allow, 1, "firewall allows 0" },
		{ on_firewall_block, 0, "firewall blocks 1" },
		{ on_firewall_block_high, 0, "firewall blocks 1 << 32" },
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		ctx = test_context(1452);
		syn = test_pkt(TEST_ST_SYN, 0x2000, 300, 0);
		test_track(ctx);
		utp_set_callback(ctx, UTP_ON_FIREWALL, cases[i].cb);
		test_receive_pkt(ctx, peer, &syn);
		test_expect(test_sent_count == (size_t)cases[i].accept
			&& test_accept_count == cases[i].accept,
			"refused %s: %s", peer->name, cases[i].what);
		utp_destroy(ctx);
	}
}

enum { NO_PACKET = -1, SYN_SEQ = 0x1001 };

// DATA or FIN that comes before the SYN-ACK, whether lost or reordered, is
// ignored: it neither acks the SYN nor pollutes delay, RTT or ack_nr.
static void check_before_synack(const struct test_peer *peer, int type)
{
	const char *const payload = type == TEST_ST_DATA ? "hello" : NULL;

	// Lost SYN-ACK: the early packet is ignored, the SYN is resent with no
	// delay echo, and the SYN-ACK that answers it connects.
	struct test_conn c = test_syn_sent(peer, 1452, SYN_SEQ);
	c.peer_ack = SYN_SEQ;
	test_now_ms += 50;
	test_send_str(&c, type, c.peer_seq, payload);
	test_expect(test_on_connect == 0 && test_read_len == 0 && test_on_eof == 0
		&& utp_get_rtt(c.s, NULL) == -1 && !test_flush_ack(&c),
		"before SYN-ACK %s: type %d is ignored", peer->name, type);

	size_t const sent = test_sent_count;
	test_now_ms += 3000;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == sent + 1 && test_type_of(test_sent) == TEST_ST_SYN
		&& test_seq_of(test_sent) == SYN_SEQ && test_be32(test_sent + 8) == 0,
		"before SYN-ACK %s: after type %d the SYN is resent (%zu sent)",
		peer->name, type, test_sent_count - sent);

	test_conn_ack(&c, SYN_SEQ);
	test_expect(test_on_connect == 1,
		"before SYN-ACK %s: the SYN-ACK connects after type %d", peer->name, type);
	test_send_str(&c, type, c.peer_seq, payload);
	test_expect(type == TEST_ST_DATA ? test_read_len == 5 : test_on_eof == 1,
		"before SYN-ACK %s: type %d is taken when resent", peer->name, type);
	utp_destroy(c.ctx);

	// Reordered SYN-ACK before RTO: an out-of-order early packet leaves
	// RTT and the peer's stream start intact.
	c = test_syn_sent(peer, 1452, SYN_SEQ);
	c.peer_ack = SYN_SEQ;
	test_now_ms += 50;
	test_send_str(&c, type, (uint16_t)(c.peer_seq + 1), payload);
	test_now_ms += 20;
	test_conn_ack(&c, SYN_SEQ);
	uint32_t rtt_us = 0;
	int const got_rtt = utp_get_rtt(c.s, &rtt_us);
	test_expect(test_on_connect == 1 && got_rtt == 0 && rtt_us == 70000,
		"reordered SYN-ACK %s: type %d leaves SYN RTT intact (%u us)",
		peer->name, type, (unsigned)rtt_us);
	test_expect(utp_write(c.s, test_data, 10) == 10
		&& test_ack_of(test_sent) == (uint16_t)(c.peer_seq - 1),
		"reordered SYN-ACK %s: type %d leaves ack_nr intact", peer->name, type);
	test_send_str(&c, TEST_ST_DATA, c.peer_seq, "hello");
	test_expect(test_read_len == 5 && test_on_eof == 0,
		"reordered SYN-ACK %s: earlier DATA after type %d is read", peer->name, type);
	test_send_str(&c, type, (uint16_t)(c.peer_seq + 1), payload);
	test_expect(type == TEST_ST_DATA ? test_read_len == 10 : test_on_eof == 1,
		"reordered SYN-ACK %s: resent type %d is taken", peer->name, type);
	utp_destroy(c.ctx);
}

// Wraparound around 0: STATE with ack_nr behind or ahead of the SYN is
// ignored, and the matching SYN-ACK still connects.
static void check_syn_ack_wrap(const struct test_peer *peer)
{
	static const uint16_t syn_seqs[] = { 0, 0xffff };
	for (size_t i = 0; i < sizeof syn_seqs / sizeof syn_seqs[0]; i++) {
		uint16_t const seq = syn_seqs[i];
		struct test_conn c = test_syn_sent(peer, 1452, seq);
		test_conn_ack(&c, (uint16_t)(seq - 1));
		test_conn_ack(&c, (uint16_t)(seq - SYN_ACK_WINDOW));
		test_conn_ack(&c, (uint16_t)(seq + 1));
		test_expect(test_on_connect == 0,
			"syn ack wrap %s: SYN 0x%04x ignores non-matching STATE",
			peer->name, seq);
		test_conn_ack(&c, seq);
		test_expect(test_on_connect == 1,
			"syn ack wrap %s: SYN 0x%04x connects on matching SYN-ACK",
			peer->name, seq);
		utp_destroy(c.ctx);
	}
}

// An unanswered SYN is resent after 3 s, again after twice that, and the
// connection fails with UTP_ETIMEDOUT at the third timeout. `early` is the
// type of a non-SYN-ACK packet the peer sends first, or NO_PACKET: it changes
// nothing.
static void check_syn_timeout(const struct test_peer *peer, int early)
{
	struct test_conn c = test_syn_sent(peer, 1452, SYN_SEQ);
	if (early != NO_PACKET) {
		c.peer_ack = early == TEST_ST_STATE ? (uint16_t)(SYN_SEQ - 1) : SYN_SEQ;
		test_send_str(&c, early, c.peer_seq, early == TEST_ST_DATA ? "hello" : NULL);
	}
	uint64_t resent_at[4] = { 0 };
	size_t resends = 0;
	uint64_t failed_at = 0;
	for (uint64_t t = 1500; t <= 30000 && failed_at == 0; t += 500) {
		size_t const before = test_sent_count;
		test_now_ms = t;
		utp_check_timeouts(c.ctx);
		if (test_sent_count != before && resends < 4) {
			resent_at[resends++] = t;
			test_expect(test_type_of(test_sent) == TEST_ST_SYN
				&& test_seq_of(test_sent) == SYN_SEQ,
				"syn timeout %s: the same SYN is resent", peer->name);
		}
		if (test_error >= 0) failed_at = t;
	}
	test_expect(resends == 2 && resent_at[0] == 4000 && resent_at[1] == 10000,
		"syn timeout %s, early type %d: %zu resends, at %u and %u ms "
		"(want 4000 and 10000)", peer->name, early, resends,
		(unsigned)resent_at[0], (unsigned)resent_at[1]);
	test_expect(failed_at == 22000 && test_error == UTP_ETIMEDOUT,
		"syn timeout %s, early type %d: UTP_ETIMEDOUT at %u ms",
		peer->name, early, (unsigned)failed_at);
	utp_destroy(c.ctx);
}

// A RESET in answer to the SYN refuses the connection.
static void check_syn_reset(const struct test_peer *peer)
{
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	test_connect(ctx, peer);
	struct test_pkt const rst = test_pkt(TEST_ST_RESET, test_conn_id_of(test_sent), 300, test_seq_of(test_sent));
	test_receive_pkt(ctx, peer, &rst);
	test_expect(test_error == UTP_ECONNREFUSED && test_on_connect == 0, "syn reset %s: UTP_ECONNREFUSED, got %d",
		peer->name, test_error);
	utp_destroy(ctx);
}

static void check_all(const struct test_peer *peer)
{
	check_initiator(peer);
	check_acceptor(peer);
	check_repeated_syn(peer);
	check_repeated_syn_limit(peer);
	check_refused(peer);
	check_syn_timeout(peer, NO_PACKET);
	check_syn_timeout(peer, TEST_ST_DATA);
	check_syn_timeout(peer, TEST_ST_FIN);
	check_syn_timeout(peer, TEST_ST_STATE);
	check_before_synack(peer, TEST_ST_DATA);
	check_before_synack(peer, TEST_ST_FIN);
	check_syn_ack_wrap(peer);
	check_syn_reset(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
