/*
 * The end of a BEP 29 connection. A FIN's seq_nr is the last of the stream:
 * EOF is reported once every packet before it is read, and packets past it
 * are dropped. utp_close() queues a FIN after the data written; once the
 * peer acks it, the socket is destroyed. A RESET ends the connection at once.
 */
#include "utp_test.h"

#include <string.h>

enum { ID = 0x2000, MTU = 576, SYN_SEQ = 0x1001 };

static void send_seq(struct test_conn *c, int type, uint16 seq, const char *data)
{
	struct test_pkt p = test_conn_pkt(c, type, seq);
	p.data = (const byte *)data;
	p.len = data ? strlen(data) : 0;
	test_receive_pkt(c->ctx, c->peer, &p);
}

static int read_is(const char *want)
{
	return test_read_len == strlen(want) && memcmp(test_read, want, test_read_len) == 0;
}

// FIN after the data: EOF, and an ACK of the FIN at once.
static void check_fin(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, 1000);
	send_seq(&c, TEST_ST_DATA, 1001, "abc");
	size_t const before = test_sent_count;
	send_seq(&c, TEST_ST_FIN, 1002, NULL);
	test_expect(read_is("abc") && test_on_eof == 1, "fin %s: data read, then EOF", peer->name);
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_STATE
		&& test_ack_of(test_sent) == 1002, "fin %s: the FIN is acked at once", peer->name);
	send_seq(&c, TEST_ST_DATA, 1003, "late");
	test_expect(read_is("abc"), "fin %s: DATA after EOF is dropped", peer->name);
	utp_destroy(c.ctx);
}

// The FIN overtakes the data before it, and DATA past the FIN arrives too.
static void check_fin_out_of_order(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, 1000);
	send_seq(&c, TEST_ST_DATA, 1001, "ab");
	send_seq(&c, TEST_ST_FIN, 1003, NULL);
	send_seq(&c, TEST_ST_DATA, 1004, "past");
	test_expect(read_is("ab") && test_on_eof == 0, "fin out of order %s: no EOF while 1002 is missing",
		peer->name);
	// held: the FIN alone, bit 0 of the selective ACK (ack_nr + 2)
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_ack_of(test_sent) == 1001 && test_sent[1] == 1 && test_be32(test_sent + TEST_HEADER + 2) == 0x01000000,
		"fin out of order %s: 1004, past the FIN, is not held", peer->name);
	send_seq(&c, TEST_ST_DATA, 1002, "cd");
	test_expect(read_is("abcd") && test_on_eof == 1, "fin out of order %s: 1002 read, then EOF; 1004 dropped",
		peer->name);
	utp_destroy(c.ctx);
}

// As above, across the seq_nr wrap: 0xffff is before a FIN at 0, and 0 is past a FIN at 0xffff.
static void check_fin_wrap(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, 0xfffc);
	send_seq(&c, TEST_ST_DATA, 0xfffd, "ab");
	send_seq(&c, TEST_ST_FIN, 0x0000, NULL);
	send_seq(&c, TEST_ST_DATA, 0xffff, "ef");
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_on_eof == 0 && test_ack_of(test_sent) == 0xfffd && test_sent[1] == 1 && test_be32(test_sent + TEST_HEADER + 2) == 0x03000000,
		"fin wrap %s: no EOF, and 0xffff, before the FIN at 0, is held", peer->name);
	send_seq(&c, TEST_ST_DATA, 0xfffe, "cd");
	test_expect(read_is("abcdef") && test_on_eof == 1, "fin wrap %s: 0xfffe read, then 0xffff, then EOF", peer->name);
	utp_destroy(c.ctx);

	c = test_accept(peer, ID, 0xfffc);
	send_seq(&c, TEST_ST_DATA, 0xfffd, "ab");
	send_seq(&c, TEST_ST_FIN, 0xffff, NULL);
	send_seq(&c, TEST_ST_DATA, 0x0000, "past");
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_ack_of(test_sent) == 0xfffd && test_sent[1] == 1 && test_be32(test_sent + TEST_HEADER + 2) == 0x01000000,
		"fin wrap %s: 0, past the FIN at 0xffff, is not held", peer->name);
	send_seq(&c, TEST_ST_DATA, 0xfffe, "cd");
	test_expect(read_is("abcd") && test_on_eof == 1, "fin wrap %s: 0xfffe read, then EOF", peer->name);
	utp_destroy(c.ctx);
}

// Closing after EOF destroys the socket without a FIN of libutp's own.
static void check_close_after_fin(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, 1000);
	send_seq(&c, TEST_ST_DATA, 1001, "ab");
	send_seq(&c, TEST_ST_FIN, 1002, NULL);
	utp_issue_deferred_acks(c.ctx);
	size_t const before = test_sent_count;
	utp_close(c.s);
	test_now_ms += 500;
	utp_check_timeouts(c.ctx);
	test_expect(test_on_destroying == 1 && test_sent_count == before, "close after fin %s: destroyed, %zu sent",
		peer->name, test_sent_count - before);
	utp_destroy(c.ctx);
}

// utp_close() with DATA in flight: the FIN waits for it to be acked, follows
// it in seq_nr, and the socket goes once the FIN is acked.
static void check_close(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	(void)utp_write(c.s, test_data, 100);
	uint16 const data = test_seq_of(test_sent);
	size_t const before = test_sent_count;
	utp_close(c.s);
	test_expect(test_sent_count == before, "close %s: the FIN waits for the DATA's ACK", peer->name);
	test_now_ms += 10;
	test_conn_ack(&c, data);
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_FIN
		&& test_seq_of(test_sent) == (uint16)(data + 1) && test_sent_len == TEST_HEADER,
		"close %s: then FIN, seq_nr %u, no payload", peer->name, test_seq_of(test_sent));
	test_now_ms += 10;
	test_conn_ack(&c, (uint16)(data + 1));
	test_now_ms += 500;
	utp_check_timeouts(c.ctx);
	test_expect(test_on_destroying == 1 && test_error < 0, "close %s: destroyed once the FIN is acked", peer->name);
	utp_destroy(c.ctx);
}

// An unacked FIN is resent like DATA.
static void check_fin_resent(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	utp_close(c.s);
	test_expect(test_type_of(test_sent) == TEST_ST_FIN, "fin resent %s: an idle socket sends FIN at once",
		peer->name);
	uint16 const fin = test_seq_of(test_sent);
	size_t const before = test_sent_count;
	for (int i = 0; i < 4 && test_sent_count == before; i++) {
		test_now_ms += 500;
		utp_check_timeouts(c.ctx);
	}
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_FIN && test_seq_of(test_sent) == fin,
		"fin resent %s: the FIN again after the timeout", peer->name);
	utp_destroy(c.ctx);
}

// RESET on the receive id ends the connection with UTP_ECONNRESET; from
// another port, or on another id, it is ignored.
static void check_reset(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	struct test_pkt rst = test_conn_pkt(&c, TEST_ST_RESET, c.peer_seq);
	struct test_peer const elsewhere = test_other_port(peer);
	test_receive_pkt(c.ctx, &elsewhere, &rst);
	rst.conn_id = (uint16)(c.conn_id + 7);
	test_receive_pkt(c.ctx, c.peer, &rst);
	test_expect(test_error < 0 && utp_write(c.s, test_data, 10) == 10, "reset %s: a stray RESET is ignored",
		peer->name);
	rst.conn_id = c.conn_id;
	test_receive_pkt(c.ctx, c.peer, &rst);
	test_expect(test_error == UTP_ECONNRESET, "reset %s: UTP_ECONNRESET (%d)", peer->name, test_error);
	test_expect(utp_write(c.s, test_data, 10) == 0, "reset %s: no more writes", peer->name);
	test_error = -1;
	test_receive_pkt(c.ctx, c.peer, &rst);
	test_expect(test_error < 0, "reset %s: a second RESET reports no error (%d)", peer->name, test_error);
	utp_destroy(c.ctx);
}

// Closed while connecting, then a RESET: one error, and the socket is freed.
static void check_reset_after_close(const struct test_peer *peer)
{
	utp_context *ctx = test_context(MTU);
	test_track(ctx);
	utp_socket *s = test_connect(ctx, peer);
	struct test_pkt const rst = test_pkt(TEST_ST_RESET, test_conn_id_of(test_sent), 300, test_seq_of(test_sent));
	utp_close(s);
	test_receive_pkt(ctx, peer, &rst);
	test_expect(test_error == UTP_ECONNRESET, "reset after close %s: UTP_ECONNRESET (%d)", peer->name, test_error);
	test_now_ms += 60 * 1000;
	utp_check_timeouts(ctx);
	test_expect(test_on_destroying == 1, "reset after close %s: freed %d times, want 1", peer->name,
		test_on_destroying);
	utp_destroy(ctx);
}

static void check_all(const struct test_peer *peer)
{
	check_fin(peer);
	check_fin_out_of_order(peer);
	check_fin_wrap(peer);
	check_close_after_fin(peer);
	check_close(peer);
	check_fin_resent(peer);
	check_reset(peer);
	check_reset_after_close(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
