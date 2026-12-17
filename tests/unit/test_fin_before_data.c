/*
 * A peer that closes a connection libutp accepted before sending any DATA.
 * Its FIN completes the handshake, as DATA would, if it acks the SYN-ACK:
 * libutp acks it and reports EOF once every packet before it is read.
 */
#include "utp_test.h"

#include <string.h>

enum { ID = 0x2000, SEQ = 1000 };

static void send_seq(struct test_conn *c, int type, uint16 seq, const char *data)
{
	struct test_pkt p = test_conn_pkt(c, type, seq);
	p.data = (const byte *)data;
	p.len = data ? strlen(data) : 0;
	test_receive_pkt(c->ctx, c->peer, &p);
}

// FIN right after the SYN: acked at once, then EOF; utp_close() frees the socket.
static void check_fin_first(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, SEQ);
	size_t before = test_sent_count;
	send_seq(&c, TEST_ST_FIN, SEQ + 1, NULL);
	test_expect(test_on_eof == 1 && test_error < 0, "fin first %s: EOF (%d), no error (%d)", peer->name,
		test_on_eof, test_error);
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_STATE
		&& test_ack_of(test_sent) == SEQ + 1, "fin first %s: the FIN is acked at once", peer->name);
	before = test_sent_count;
	utp_close(c.s);
	test_now_ms += 500;
	utp_check_timeouts(c.ctx);
	test_expect(test_on_destroying == 1 && test_sent_count == before, "fin first %s: close frees it, %zu sent",
		peer->name, test_sent_count - before);
	utp_destroy(c.ctx);
}

// A FIN whose ack_nr is older than the SYN-ACK's proves nothing: ignored.
static void check_fin_old_ack(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, SEQ);
	size_t const before = test_sent_count;
	struct test_pkt fin = test_conn_pkt(&c, TEST_ST_FIN, SEQ + 1);
	fin.ack_nr = (uint16)(c.peer_ack - 1);
	test_receive_pkt(c.ctx, c.peer, &fin);
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_on_eof == 0 && test_sent_count == before, "fin old ack %s: no EOF, %zu sent", peer->name,
		test_sent_count - before);
	send_seq(&c, TEST_ST_FIN, SEQ + 1, NULL);
	test_expect(test_on_eof == 1, "fin old ack %s: EOF once a FIN acks the SYN-ACK", peer->name);
	utp_destroy(c.ctx);
}

// The FIN overtakes the peer's only DATA: held, and EOF waits for the DATA.
static void check_fin_before_missing_data(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, SEQ);
	send_seq(&c, TEST_ST_FIN, SEQ + 2, NULL);
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_on_eof == 0, "fin before data %s: no EOF while %d is missing", peer->name, SEQ + 1);
	// held: bit 0 of the selective ACK (ack_nr + 2)
	test_expect(test_type_of(test_sent) == TEST_ST_STATE && test_ack_of(test_sent) == SEQ && test_sent[1] == 1
		&& test_be32(test_sent + TEST_HEADER + 2) == 0x01000000, "fin before data %s: the FIN is held",
		peer->name);
	send_seq(&c, TEST_ST_DATA, SEQ + 1, "ab");
	test_expect(test_read_len == 2 && memcmp(test_read, "ab", 2) == 0 && test_on_eof == 1,
		"fin before data %s: the DATA read, then EOF", peer->name);
	test_expect(test_type_of(test_sent) == TEST_ST_STATE && test_ack_of(test_sent) == SEQ + 2,
		"fin before data %s: the FIN is acked", peer->name);
	utp_destroy(c.ctx);
}

static void check_all(const struct test_peer *peer)
{
	check_fin_first(peer);
	check_fin_old_ack(peer);
	check_fin_before_missing_data(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
