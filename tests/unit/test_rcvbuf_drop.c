/*
 * Payloads larger than the current receive window (UTP_RCVBUF minus
 * UTP_GET_READ_BUFFER_SIZE) are dropped without advancing ack_nr or SACKing
 * them, and an ACK is scheduled so the sender learns the window. Empty
 * payloads (payloadless ST_FIN) and closed sockets (CS_FIN_SENT) deliver no
 * bytes to the application and are not dropped for a full read buffer.
 */
#include "utp_test.h"

#include <string.h>

enum { ID = 0x2000, SEQ = 1000, RCVBUF = 1000 };

static size_t app_buffered;
static size_t app_read_total;

static uint64_t on_get_rbuf(utp_callback_arguments *a)
{
	(void)a;
	return app_buffered;
}

static uint64_t on_read_count(utp_callback_arguments *a)
{
	app_buffered += a->len;
	app_read_total += a->len;
	return 0;
}

static struct test_conn open_buffered(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, SEQ);
	app_buffered = 0;
	app_read_total = 0;
	utp_set_callback(c.ctx, UTP_GET_READ_BUFFER_SIZE, on_get_rbuf);
	utp_set_callback(c.ctx, UTP_ON_READ, on_read_count);
	test_expect(utp_setsockopt(c.s, UTP_RCVBUF, RCVBUF) == 0, "%s: UTP_RCVBUF", peer->name);
	return c;
}

// In-order DATA: exact fit is delivered; a payload over the remaining window is
// dropped and answered with an ACK advertising the current window, then accepted
// once the application drains and the peer resends it.
static void check_in_order_drop(const struct test_peer *peer)
{
	struct test_conn c = open_buffered(peer);

	test_send_seq(&c, SEQ + 1, 600);
	int acked = test_flush_ack(&c);
	test_expect(acked && app_buffered == 600 && test_ack_of(test_sent) == SEQ + 1
		&& test_wnd_size_of(test_sent) == 400,
		"in-order %s: 600B accepted (buf %zu, ack %u, wnd %u)",
		peer->name, app_buffered, test_ack_of(test_sent), test_wnd_size_of(test_sent));

	// 1 byte over remaining window (400): dropped, ACK still advertises 400.
	test_send_seq(&c, SEQ + 2, 401);
	acked = test_flush_ack(&c);
	test_expect(acked && app_buffered == 600 && test_ack_of(test_sent) == SEQ + 1
		&& test_wnd_size_of(test_sent) == 400,
		"in-order %s: 401B dropped (buf %zu, ack %u, wnd %u)",
		peer->name, app_buffered, test_ack_of(test_sent), test_wnd_size_of(test_sent));

	// Exact fit fills the window to 0.
	test_send_seq(&c, SEQ + 2, 400);
	acked = test_flush_ack(&c);
	test_expect(acked && app_buffered == RCVBUF && test_ack_of(test_sent) == SEQ + 2
		&& test_wnd_size_of(test_sent) == 0,
		"in-order %s: 400B exact fit (buf %zu, ack %u, wnd %u)",
		peer->name, app_buffered, test_ack_of(test_sent), test_wnd_size_of(test_sent));

	// 1 byte into a 0 window: dropped, ACK advertises 0.
	test_send_seq(&c, SEQ + 3, 1);
	acked = test_flush_ack(&c);
	test_expect(acked && app_buffered == RCVBUF && test_ack_of(test_sent) == SEQ + 2
		&& test_wnd_size_of(test_sent) == 0,
		"in-order %s: 1B dropped at zero window (buf %zu, ack %u, wnd %u)",
		peer->name, app_buffered, test_ack_of(test_sent), test_wnd_size_of(test_sent));

	// After draining, the resent packet is delivered.
	app_buffered = 0;
	utp_read_drained(c.s);
	test_send_seq(&c, SEQ + 3, 100);
	acked = test_flush_ack(&c);
	test_expect(acked && app_buffered == 100 && test_ack_of(test_sent) == SEQ + 3
		&& test_wnd_size_of(test_sent) == RCVBUF - 100,
		"in-order %s: resend accepted after drain (buf %zu, ack %u)",
		peer->name, app_buffered, test_ack_of(test_sent));
	utp_destroy(c.ctx);
}

// Out-of-order DATA larger than the receive window is dropped without being
// SACKed; duplicates of already-held packets still drop silently without an ACK.
static void check_out_of_order_drop(const struct test_peer *peer)
{
	struct test_conn c = open_buffered(peer);
	app_buffered = 600; // 400B window left

	test_send_seq(&c, SEQ + 2, 401);
	int acked = test_flush_ack(&c);
	test_expect(acked && test_ack_of(test_sent) == SEQ && test_sent[1] == 0
		&& test_wnd_size_of(test_sent) == 400,
		"ooo %s: 401B dropped without SACK (ack %u, ext %u, wnd %u)",
		peer->name, test_ack_of(test_sent), (unsigned)test_sent[1], test_wnd_size_of(test_sent));

	test_send_seq(&c, SEQ + 2, 400);
	acked = test_flush_ack(&c);
	test_expect(acked && test_ack_of(test_sent) == SEQ && test_sack_of_sent(NULL) == 0x1u,
		"ooo %s: 400B held and SACKed (0x%x)", peer->name, (unsigned)test_sack_of_sent(NULL));

	// Window closes to 0: a new out-of-order packet is dropped without SACK,
	// while a duplicate of held SEQ + 2 counts nduprecv and sends no ACK.
	app_buffered = RCVBUF;
	test_send_seq(&c, SEQ + 3, 1);
	acked = test_flush_ack(&c);
	test_expect(acked && test_ack_of(test_sent) == SEQ && test_sack_of_sent(NULL) == 0x1u
		&& test_wnd_size_of(test_sent) == 0,
		"ooo %s: new packet dropped at zero window (sack 0x%x, wnd %u)",
		peer->name, (unsigned)test_sack_of_sent(NULL), test_wnd_size_of(test_sent));

	uint32_t const dups = utp_get_stats(c.s)->nduprecv;
	test_send_seq(&c, SEQ + 2, 400);
	test_expect(utp_get_stats(c.s)->nduprecv == dups + 1 && !test_flush_ack(&c),
		"ooo %s: duplicate of held packet at zero window sends no ACK (dups +%u)",
		peer->name, utp_get_stats(c.s)->nduprecv - dups);

	// Drain and finish the stream.
	app_buffered = 0;
	test_send_seq(&c, SEQ + 3, 400);
	test_send_seq(&c, SEQ + 1, 400);
	acked = test_flush_ack(&c);
	test_expect(acked && app_read_total == 1200 && test_ack_of(test_sent) == SEQ + 3
		&& test_sent[1] == 0,
		"ooo %s: all three delivered after drain (%zu bytes, ack %u)",
		peer->name, app_read_total, test_ack_of(test_sent));
	utp_destroy(c.ctx);
}

// Held out-of-order bytes past UTP_RCVBUF (within reorder_cap()) must not stop
// the missing packet from being accepted when the application buffer has room.
static void check_reorder_hole_no_deadlock(const struct test_peer *peer)
{
	struct test_conn c = open_buffered(peer);
	test_send_seq(&c, SEQ + 2, 600);
	test_send_seq(&c, SEQ + 3, 600); // 1200B held > RCVBUF (1000)
	int acked = test_flush_ack(&c);
	test_expect(acked && test_ack_of(test_sent) == SEQ && test_sack_of_sent(NULL) == 0x3u,
		"no deadlock %s: both held packets SACKed (0x%x)", peer->name,
		(unsigned)test_sack_of_sent(NULL));

	test_send_seq(&c, SEQ + 1, 600);
	acked = test_flush_ack(&c);
	test_expect(acked && app_read_total == 1800 && test_ack_of(test_sent) == SEQ + 3
		&& test_sent[1] == 0,
		"no deadlock %s: hole-filling packet drains all 1800B (%zu, ack %u)",
		peer->name, app_read_total, test_ack_of(test_sent));
	utp_destroy(c.ctx);
}

// Payloadless ST_FIN is accepted at a 0 window; a payload-bearing ST_FIN that
// does not fit is dropped without latching eof_pkt or pruning held packets.
static void check_fin_when_full(const struct test_peer *peer)
{
	// In-order payloadless FIN at window 0.
	struct test_conn c = open_buffered(peer);
	app_buffered = RCVBUF;
	test_send_str(&c, TEST_ST_FIN, SEQ + 1, NULL);
	test_expect(test_on_eof == 1 && test_ack_of(test_sent) == SEQ + 1,
		"fin %s: in-order empty FIN accepted at zero window (eof %d, ack %u)",
		peer->name, test_on_eof, test_ack_of(test_sent));
	utp_destroy(c.ctx);

	// Out-of-order payloadless FIN at window 0, plus a packet past EOF.
	c = open_buffered(peer);
	test_send_seq(&c, SEQ + 2, 600);
	(void)test_flush_ack(&c);
	app_buffered = RCVBUF;
	test_send_str(&c, TEST_ST_FIN, SEQ + 3, NULL);
	int acked = test_flush_ack(&c);
	test_expect(acked && test_sack_of_sent(NULL) == 0x3u,
		"fin %s: out-of-order empty FIN held at zero window (sack 0x%x)",
		peer->name, (unsigned)test_sack_of_sent(NULL));

	// Packet past EOF at zero window drops silently without scheduling an ACK.
	test_send_seq(&c, SEQ + 4, 100);
	test_expect(!test_flush_ack(&c), "fin %s: packet past EOF at zero window sends no ACK",
		peer->name);

	app_buffered = 0;
	test_send_seq(&c, SEQ + 1, 100);
	test_expect(test_on_eof == 1 && app_read_total == 700 && test_ack_of(test_sent) == SEQ + 3,
		"fin %s: filling hole delivers data and posts EOF (%zu bytes, eof %d)",
		peer->name, app_read_total, test_on_eof);
	utp_destroy(c.ctx);

	// Out-of-order payload-bearing FIN rejected at zero window does not latch
	// eof_pkt or prune held packets past it.
	c = open_buffered(peer);
	test_send_seq(&c, SEQ + 3, 100);
	(void)test_flush_ack(&c);
	app_buffered = RCVBUF;
	struct test_pkt fin = test_conn_pkt(&c, TEST_ST_FIN, SEQ + 2);
	fin.data = test_data;
	fin.len = 100;
	test_receive_pkt(c.ctx, peer, &fin);
	acked = test_flush_ack(&c);
	test_expect(acked && test_ack_of(test_sent) == SEQ && test_sack_of_sent(NULL) == 0x2u,
		"fin %s: rejected payload FIN keeps SEQ + 3 held (sack 0x%x)",
		peer->name, (unsigned)test_sack_of_sent(NULL));

	// Once drained, the resent payload FIN is accepted and prunes SEQ + 3.
	app_buffered = 0;
	test_receive_pkt(c.ctx, peer, &fin);
	acked = test_flush_ack(&c);
	test_expect(acked && test_ack_of(test_sent) == SEQ && test_sack_of_sent(NULL) == 0x1u,
		"fin %s: accepted payload FIN prunes SEQ + 3 (sack 0x%x)",
		peer->name, (unsigned)test_sack_of_sent(NULL));

	test_send_seq(&c, SEQ + 1, 100);
	test_expect(test_on_eof == 1 && app_read_total == 200 && test_ack_of(test_sent) == SEQ + 2,
		"fin %s: payload FIN delivered with EOF (%zu bytes, eof %d, ack %u)",
		peer->name, app_read_total, test_on_eof, test_ack_of(test_sent));
	utp_destroy(c.ctx);
}

// In CS_FIN_SENT nothing is delivered to UTP_ON_READ, so a full read buffer
// must not stop incoming DATA or payload-bearing FIN from being acknowledged.
static void check_closed_socket_ignores_rcvbuf(const struct test_peer *peer)
{
	int const types[] = { TEST_ST_DATA, TEST_ST_FIN };
	for (size_t i = 0; i < sizeof types / sizeof *types; i++) {
		struct test_conn c = open_buffered(peer);
		// Complete handshake (CS_SYN_RECV -> CS_CONNECTED) and fill buffer.
		test_send_seq(&c, SEQ + 1, RCVBUF);
		test_expect(test_flush_ack(&c) && app_buffered == RCVBUF,
			"closed %s (type %d): filled buffer", peer->name, types[i]);
		utp_close(c.s);
		test_expect(test_type_of(test_sent) == TEST_ST_FIN,
			"closed %s (type %d): local FIN sent", peer->name, types[i]);
		c.peer_ack = test_seq_of(test_sent);

		size_t const before = test_sent_count;
		size_t const read_before = app_read_total;
		test_send_str(&c, types[i], SEQ + 2, "ab");
		utp_issue_deferred_acks(c.ctx);
		test_expect(test_sent_count > before && test_type_of(test_sent) == TEST_ST_STATE
			&& test_ack_of(test_sent) == SEQ + 2 && app_read_total == read_before,
			"closed %s (type %d): packet acked without reading (sent +%zu, ack %u, read +%zu)",
			peer->name, types[i], test_sent_count - before, test_ack_of(test_sent),
			app_read_total - read_before);

		test_now_ms += 500;
		utp_check_timeouts(c.ctx);
		test_expect(test_on_destroying == 1, "closed %s (type %d): socket destroyed",
			peer->name, types[i]);
		utp_destroy(c.ctx);
	}
}

enum reentrant_action { RE_DUP, RE_RESET, RE_CLOSE };
static struct test_conn *re_conn;
static enum reentrant_action re_action;
static size_t re_return;
static int re_fired;

static uint64_t on_get_rbuf_reentrant(utp_callback_arguments *a)
{
	(void)a;
	if (!re_fired && re_conn != NULL) {
		re_fired = 1;
		if (re_action == RE_DUP) {
			test_send_seq(re_conn, SEQ + 1, 10);
		} else if (re_action == RE_RESET) {
			struct test_pkt const rst = test_conn_pkt(re_conn, TEST_ST_RESET, SEQ + 1);
			test_receive_pkt(re_conn->ctx, re_conn->peer, &rst);
		} else if (re_action == RE_CLOSE) {
			utp_close(re_conn->s);
		}
		return re_return;
	}
	return 0;
}

// UTP_GET_READ_BUFFER_SIZE may re-enter libutp and deliver the same packet,
// abort the connection, or close it.
static void check_reentrant_get_read_buffer_size(const struct test_peer *peer)
{
	// Re-entrant delivery of the same packet, with outer callback returning fits or !fits.
	for (int full = 0; full < 2; full++) {
		struct test_conn c = open_buffered(peer);
		utp_set_callback(c.ctx, UTP_GET_READ_BUFFER_SIZE, on_get_rbuf_reentrant);
		re_conn = &c;
		re_action = RE_DUP;
		re_return = full ? RCVBUF : 0;
		re_fired = 0;

		test_send_seq(&c, SEQ + 1, 10);
		re_conn = NULL;
		int const acked = test_flush_ack(&c);
		test_expect(acked && test_sent[1] == 0 && app_read_total == 10
			&& test_ack_of(test_sent) == SEQ + 1 && utp_get_stats(c.s)->nduprecv == 1,
			"re-entrant dup (full %d) %s: read %zu, ack %u, dups %u, ext %u",
			full, peer->name, app_read_total, test_ack_of(test_sent),
			utp_get_stats(c.s)->nduprecv, (unsigned)test_sent[1]);
		test_now_ms += 200;
		utp_check_timeouts(c.ctx);
		utp_destroy(c.ctx);
	}

	// Re-entrant ST_RESET inside UTP_GET_READ_BUFFER_SIZE: no read and no ACK after reset.
	for (int full = 0; full < 2; full++) {
		struct test_conn c = open_buffered(peer);
		utp_set_callback(c.ctx, UTP_GET_READ_BUFFER_SIZE, on_get_rbuf_reentrant);
		size_t const before = test_sent_count;
		re_conn = &c;
		re_action = RE_RESET;
		re_return = full ? RCVBUF : 0;
		re_fired = 0;

		test_send_seq(&c, SEQ + 1, 10);
		re_conn = NULL;
		utp_issue_deferred_acks(c.ctx);
		test_expect(test_error == UTP_ECONNRESET && app_read_total == 0
			&& test_sent_count == before,
			"re-entrant reset (full %d) %s: err %d, read %zu, sent +%zu",
			full, peer->name, test_error, app_read_total, test_sent_count - before);
		utp_destroy(c.ctx);
	}

	// Re-entrant utp_close() returning a full buffer: CS_FIN_SENT still acks the packet
	// without delivering its payload.
	{
		struct test_conn c = open_buffered(peer);
		utp_set_callback(c.ctx, UTP_GET_READ_BUFFER_SIZE, on_get_rbuf_reentrant);
		re_conn = &c;
		re_action = RE_CLOSE;
		re_return = RCVBUF;
		re_fired = 0;

		test_send_seq(&c, SEQ + 1, 10);
		re_conn = NULL;
		int const acked = test_flush_ack(&c);
		test_expect(acked && app_read_total == 0 && test_ack_of(test_sent) == SEQ + 1,
			"re-entrant close %s: CS_FIN_SENT acks without reading (acked %d, read %zu, ack %u)",
			peer->name, acked, app_read_total, test_ack_of(test_sent));
		utp_destroy(c.ctx);
	}
}

static void check_all(const struct test_peer *peer)
{
	check_in_order_drop(peer);
	check_out_of_order_drop(peer);
	check_reorder_hole_no_deadlock(peer);
	check_fin_when_full(peer);
	check_closed_socket_ignores_rcvbuf(peer);
	check_reentrant_get_read_buffer_size(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
