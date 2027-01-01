/*
 * Receive window updates must neither emit stray ACKs nor get silently dropped:
 * - utp_read_drained() sends nothing before the SYN-ACK (where a peer that lost the SYN would
 *   reply with a RESET), after the peer's FIN or RESET, after utp_close()/utp_destroy(), or
 *   inside UTP_ON_READ (where the packet's ACK carries the window).
 * - A window that opened during CS_SYN_SENT is advertised once the SYN-ACK arrives unless a
 *   fresh non-probe packet already carried it.
 * - Resends, oversized MTU probes, and DATA packets below window_sent_seq_nr must neither
 *   falsely raise last_rcv_win nor cancel a scheduled ACK.
 */
#include "utp_test.h"

#include <stdio.h>

enum { RCVBUF = 1 << 20 };

static size_t read_buffered;
static uint64_t on_get_read_buffer_size(utp_callback_arguments *a)
{
	(void)a;
	return read_buffered;
}

static int sent_window(uint32_t window)
{
	return test_type_of(test_sent) == TEST_ST_STATE && test_wnd_size_of(test_sent) == window;
}

static uint64_t on_read_buffer(utp_callback_arguments *a)
{
	read_buffered += a->len;
	return 0;
}

// A connection whose ACK of the peer's DATA advertised a window of 0.
static struct test_conn advertised_full(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, 77, 500);
	utp_set_callback(c.ctx, UTP_GET_READ_BUFFER_SIZE, on_get_read_buffer_size);
	utp_set_callback(c.ctx, UTP_ON_READ, on_read_buffer);
	read_buffered = RCVBUF - 100;
	test_send_seq(&c, c.peer_seq, 100);
	test_expect(test_flush_ack(&c) && sent_window(0), "%s: the ACK advertises 0", peer->name);
	return c;
}

// The application reads its whole buffer, and no update is due.
static void check_no_update(struct test_conn *c, const char *what)
{
	read_buffered = 0;
	size_t const before = test_sent_count;
	utp_read_drained(c->s);
	test_expect(test_sent_count == before && !test_flush_ack(c), "%s, %s: no update is due",
		c->peer->name, what);
}

// The application reads its whole buffer, and an immediate ST_STATE advertises the open window.
static void check_immediate_update(struct test_conn *c, const char *what)
{
	read_buffered = 0;
	size_t const before = test_sent_count;
	utp_read_drained(c->s);
	test_expect(test_sent_count == before + 1 && sent_window(RCVBUF) && !test_flush_ack(c),
		"%s, %s: immediate update sent", c->peer->name, what);
}

// Open data-receiving states still advertise a reopened zero window immediately: CS_CONNECTED,
// CS_CONNECTED_FULL, and CS_CONNECTED with an out-of-order FIN awaiting a missing packet.
static void check_open(const struct test_peer *peer)
{
	struct test_conn c = advertised_full(peer);
	check_immediate_update(&c, "CS_CONNECTED");
	utp_destroy(c.ctx);

	c = advertised_full(peer);
	uint16_t first;
	(void)test_conn_fill(&c, &first);
	test_expect(utp_write(c.s, test_data, 1) == 0,
		"%s: socket is CS_CONNECTED_FULL", peer->name);
	check_immediate_update(&c, "CS_CONNECTED_FULL");
	utp_destroy(c.ctx);

	c = advertised_full(peer);
	test_send_str(&c, TEST_ST_FIN, (uint16_t)(c.peer_seq + 2), NULL);
	(void)test_flush_ack(&c);
	test_expect(test_on_eof == 0, "%s: out-of-order FIN does not post EOF", peer->name);
	check_immediate_update(&c, "out-of-order FIN");
	utp_destroy(c.ctx);
}

// The peer has sent its FIN, or a RESET: no more data can come.
static void check_ended(const struct test_peer *peer, int type, const char *what)
{
	struct test_conn c = advertised_full(peer);
	test_send_str(&c, type, (uint16_t)(c.peer_seq + 1), NULL);
	if (type == TEST_ST_FIN)
		test_expect(test_on_eof == 1, "%s, %s: EOF posted", peer->name, what);
	else
		test_expect(test_error == UTP_ECONNRESET,
			"%s, %s: RESET reported", peer->name, what);
	(void)test_flush_ack(&c);
	check_no_update(&c, what);
	utp_destroy(c.ctx);
}

static uint64_t on_read_drain(utp_callback_arguments *a)
{
	read_buffered = 0;
	utp_read_drained(a->socket);
	return 0;
}

// The application reads all in UTP_ON_READ (in-order or from the reorder buffer): one ACK has
// the new window and acks the packet.
static void check_in_on_read(const struct test_peer *peer)
{
	struct test_conn c = advertised_full(peer);
	read_buffered = RCVBUF - 1;
	utp_set_callback(c.ctx, UTP_ON_READ, on_read_drain);
	size_t const before = test_sent_count;
	uint16_t const seq = (uint16_t)(c.peer_seq + 1);
	test_send_seq(&c, seq, 1);
	(void)test_flush_ack(&c);
	test_expect(test_sent_count == before + 1 && sent_window(RCVBUF)
		&& test_ack_of(test_sent) == seq,
		"%s, read in UTP_ON_READ: %zu packets (want 1), ack_nr %u", peer->name,
		test_sent_count - before, test_ack_of(test_sent));
	utp_destroy(c.ctx);

	// Reordered packet delivered via deliver_held_packet()
	c = advertised_full(peer);
	read_buffered = RCVBUF - 1;
	test_send_seq(&c, (uint16_t)(c.peer_seq + 2), 1);
	read_buffered = RCVBUF;
	test_expect(test_flush_ack(&c) && sent_window(0), "%s: SACK advertises 0", peer->name);
	read_buffered = RCVBUF - 1;
	utp_set_callback(c.ctx, UTP_ON_READ, on_read_drain);
	size_t const before_held = test_sent_count;
	test_send_seq(&c, (uint16_t)(c.peer_seq + 1), 1);
	(void)test_flush_ack(&c);
	test_expect(test_sent_count == before_held + 1 && sent_window(RCVBUF)
		&& test_ack_of(test_sent) == (uint16_t)(c.peer_seq + 2),
		"%s, held packet in UTP_ON_READ: %zu packets (want 1), ack_nr %u", peer->name,
		test_sent_count - before_held, test_ack_of(test_sent));
	utp_destroy(c.ctx);
}

// When flush_packets() sends a queued DATA packet whose seq_nr is below an earlier ST_STATE,
// the scheduled ST_STATE still follows so a peer ignoring older DATA windows sees both a
// reopened window and a closed window.
static void check_in_on_read_held_data(const struct test_peer *peer)
{
	for (int reopen = 0; reopen < 2; reopen++) {
		const char *const dir = reopen ? "reopen" : "close";
		uint32_t const init_win = reopen ? 0 : RCVBUF;
		uint32_t const next_win = reopen ? RCVBUF : 0;
		struct test_conn c = test_connected(peer, 576, 10, 1000);
		utp_set_callback(c.ctx, UTP_GET_READ_BUFFER_SIZE, on_get_read_buffer_size);
		read_buffered = 0;

		// Send pkt 1001 and hold pkt 1002 behind Nagle; seq_nr is now 1003.
		test_expect(utp_write(c.s, test_data, 100) == 100,
			"%s (%s): first write sent", peer->name, dir);
		uint16_t const first_seq = test_seq_of(test_sent);
		size_t const before_hold = test_sent_count;
		test_expect(utp_write(c.s, test_data, 100) == 100
			&& test_sent_count == before_hold,
			"%s (%s): second write held by Nagle", peer->name, dir);

		// Peer's DATA elicits ST_STATE(seq_nr=1003, window=init_win).
		if (reopen) {
			read_buffered = RCVBUF - 10;
			utp_set_callback(c.ctx, UTP_ON_READ, on_read_buffer);
		} else {
			read_buffered = 0;
		}
		test_send_seq(&c, c.peer_seq, 10);
		test_expect(test_flush_ack(&c) && sent_window(init_win)
			&& test_seq_of(test_sent) == (uint16_t)(first_seq + 2),
			"%s (%s): ST_STATE(seq %u) advertises %u", peer->name, dir,
			(uint16_t)(first_seq + 2), init_win);

		// Peer's next DATA acks pkt 1001; window changes to next_win and flush_packets()
		// releases pkt 1002 (lower seq_nr than ST_STATE 1003). The deferred ST_STATE must
		// still go out.
		read_buffered = RCVBUF - 10;
		utp_set_callback(c.ctx, UTP_ON_READ, reopen ? on_read_drain : on_read_buffer);
		size_t const before = test_sent_count;
		c.peer_ack = first_seq;
		test_send_seq(&c, (uint16_t)(c.peer_seq + 1), 10);
		test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_DATA
			&& test_seq_of(test_sent) == (uint16_t)(first_seq + 1),
			"%s (%s): flush sends held DATA %u", peer->name, dir,
			(uint16_t)(first_seq + 1));
		test_expect(test_flush_ack(&c) && sent_window(next_win)
			&& test_seq_of(test_sent) == (uint16_t)(first_seq + 2)
			&& test_ack_of(test_sent) == (uint16_t)(c.peer_seq + 1),
			"%s (%s): deferred ST_STATE updates window past older DATA",
			peer->name, dir);
		utp_destroy(c.ctx);
	}
}

// A resend or an oversized MTU probe cannot be relied on to confirm a window change: a peer may
// drop duplicates before reading the window, and the path may drop an MTU probe for its size.
static void check_resend_and_probe(const struct test_peer *peer)
{
	// Resent DATA at window_sent_seq_nr must not cancel a scheduled ACK before check_timeouts()
	// flushes it.
	struct test_conn c = test_connected(peer, 576, 10, 1000);
	utp_set_callback(c.ctx, UTP_GET_READ_BUFFER_SIZE, on_get_read_buffer_size);
	read_buffered = RCVBUF;
	test_expect(utp_write(c.s, test_data, 100) == 100, "%s: resend first write", peer->name);
	uint16_t const seq = test_seq_of(test_sent);
	test_expect(test_wnd_size_of(test_sent) == 0, "%s: first write advertises 0", peer->name);

	// Schedule a deferred ACK via incoming DATA, drain buffer, and trigger a tail loss probe.
	test_send_seq(&c, c.peer_seq++, 10);
	read_buffered = 0;
	size_t const before_tlp = test_sent_count;
	test_now_ms += 100;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before_tlp + 2,
		"%s: TLP resend preserves scheduled ACK for timer (%zu sent, want 2)",
		peer->name, test_sent_count - before_tlp);
	const struct test_sent_packet *const resend_pkt = test_sent_nth(before_tlp);
	const struct test_sent_packet *const ack_pkt = test_sent_nth(before_tlp + 1);
	test_expect(resend_pkt != NULL && test_type_of(resend_pkt->head) == TEST_ST_DATA
		&& test_seq_of(resend_pkt->head) == seq
		&& test_wnd_size_of(resend_pkt->head) == RCVBUF,
		"%s: TLP resend carries current window", peer->name);
	test_expect(ack_pkt != NULL && test_type_of(ack_pkt->head) == TEST_ST_STATE
		&& test_wnd_size_of(ack_pkt->head) == RCVBUF && !test_flush_ack(&c),
		"%s: timer sends preserved ST_STATE after TLP resend", peer->name);
	utp_destroy(c.ctx);

	// A second resend when rcvwin returns to last_rcv_win must still keep the scheduled ACK.
	c = test_connected(peer, 576, 10, 1000);
	utp_set_callback(c.ctx, UTP_GET_READ_BUFFER_SIZE, on_get_read_buffer_size);
	read_buffered = RCVBUF;
	test_conn_grow(&c, 2);
	uint16_t first = 0;
	size_t const n = test_conn_fill(&c, &first);
	test_expect(n >= 8 && test_wnd_size_of(test_sent) == 0,
		"%s: multi-resend flight advertises 0 (%zu packets)", peer->name, n);
	test_send_seq(&c, c.peer_seq++, 10);
	read_buffered = 0;
	size_t const before_r1 = test_sent_count;
	test_conn_sack_lost(&c, first);
	test_expect(test_sent_count == before_r1 + 1 && test_type_of(test_sent) == TEST_ST_DATA
		&& test_seq_of(test_sent) == first && test_wnd_size_of(test_sent) == RCVBUF,
		"%s: first fast resend carries current window", peer->name);
	read_buffered = RCVBUF;
	size_t const before_r2 = test_sent_count;
	test_conn_sack_lost(&c, (uint16_t)(first + 4));
	test_expect(test_sent_count == before_r2 + 1 && test_type_of(test_sent) == TEST_ST_DATA
		&& test_seq_of(test_sent) == (uint16_t)(first + 4)
		&& test_wnd_size_of(test_sent) == 0,
		"%s: second fast resend advertises 0", peer->name);
	test_expect(test_flush_ack(&c) && sent_window(0),
		"%s: scheduled ACK survives unconfirmed resends", peer->name);
	utp_destroy(c.ctx);

	// Resent DATA at window_sent_seq_nr carrying a reopened window must not hide a drain.
	c = test_connected(peer, 576, 10, 1000);
	utp_set_callback(c.ctx, UTP_GET_READ_BUFFER_SIZE, on_get_read_buffer_size);
	read_buffered = RCVBUF;
	test_expect(utp_write(c.s, test_data, 100) == 100, "%s: drain resend write", peer->name);
	uint16_t const drain_seq = test_seq_of(test_sent);
	test_expect(test_wnd_size_of(test_sent) == 0, "%s: drain first write advertises 0",
		peer->name);
	read_buffered = 0;
	test_now_ms += 100;
	utp_check_timeouts(c.ctx);
	test_expect(test_type_of(test_sent) == TEST_ST_DATA && test_seq_of(test_sent) == drain_seq
		&& test_wnd_size_of(test_sent) == RCVBUF,
		"%s: drain resend carries current window", peer->name);
	check_immediate_update(&c, "after resend");
	utp_destroy(c.ctx);

	// MTU probes: growing window must not suppress utp_read_drained(); closing window must
	// lower last_rcv_win so utp_read_drained() still reopens it.
	for (int reopen = 0; reopen < 2; reopen++) {
		const char *const dir = reopen ? "reopen" : "close";
		uint32_t const probe_win = reopen ? RCVBUF : 0;
		c = test_connected(peer, 1452, 10, 1000);
		utp_set_callback(c.ctx, UTP_GET_READ_BUFFER_SIZE, on_get_read_buffer_size);
		if (reopen) {
			read_buffered = RCVBUF;
			test_send_seq(&c, c.peer_seq++, 10);
			test_expect(test_flush_ack(&c) && sent_window(0),
				"%s (%s): probe test ACK 0", peer->name, dir);
		} else {
			read_buffered = 0;
		}
		// Small peer window arms a lone MTU probe on the first write.
		test_peer_window = 2000;
		test_conn_ack(&c, test_seq_of(c.syn));
		read_buffered = RCVBUF - probe_win;
		size_t const before_probe = test_dontfrag_count;
		test_expect(utp_write(c.s, test_data, 100) == 100
			&& test_dontfrag_count == before_probe + 1
			&& test_wnd_size_of(test_dontfrag) == probe_win,
			"%s (%s): write sent as MTU probe advertising %u",
			peer->name, dir, probe_win);
		check_immediate_update(&c, reopen ? "after reopen MTU probe"
			: "after zero-window MTU probe");
		utp_destroy(c.ctx);
	}
}

// Queuing a Nagle-held write must not advance last_rcv_win before the packet goes on the wire.
static void check_held_write(const struct test_peer *peer)
{
	struct test_conn c = advertised_full(peer);
	test_expect(utp_write(c.s, test_data, 100) == 100, "%s: first write sent", peer->name);
	read_buffered = 0;
	size_t const before_hold = test_sent_count;
	test_expect(utp_write(c.s, test_data, 100) == 100 && test_sent_count == before_hold,
		"%s: held write sends nothing", peer->name);
	check_immediate_update(&c, "after Nagle-held write");
	utp_destroy(c.ctx);
}

static void on_destroying_drain(utp_socket *s, int state)
{
	if (state != UTP_STATE_DESTROYING)
		return;
	read_buffered = 0;
	utp_read_drained(s);
}

// The application has closed or is destroying the socket, and libutp delivers no more payload.
static void check_closed(const struct test_peer *peer)
{
	// CS_FIN_SENT: utp_close() from CS_CONNECTED
	struct test_conn c = advertised_full(peer);
	utp_close(c.s);
	test_expect(test_type_of(test_sent) == TEST_ST_FIN,
		"%s: utp_close() sends a FIN", peer->name);
	check_no_update(&c, "after utp_close() (CS_FIN_SENT)");
	utp_destroy(c.ctx);

	// CS_DESTROY_DELAY: utp_close() from CS_GOT_FIN
	c = advertised_full(peer);
	test_send_str(&c, TEST_ST_FIN, (uint16_t)(c.peer_seq + 1), NULL);
	(void)test_flush_ack(&c);
	utp_close(c.s);
	check_no_update(&c, "after utp_close() in CS_GOT_FIN (CS_DESTROY_DELAY)");
	utp_destroy(c.ctx);

	// CS_DESTROY_DELAY: utp_close() from CS_SYN_SENT
	utp_context *ctx = test_context(1452);
	utp_set_callback(ctx, UTP_GET_READ_BUFFER_SIZE, on_get_read_buffer_size);
	read_buffered = RCVBUF;
	struct test_conn cs = { .ctx = ctx, .s = test_connect(ctx, peer), .peer = peer };
	utp_close(cs.s);
	check_no_update(&cs, "after utp_close() in CS_SYN_SENT (CS_DESTROY_DELAY)");
	utp_destroy(ctx);

	// CS_DESTROY: utp_close() from CS_SYN_RECV after SYN-ACK advertised 0
	ctx = test_context(1452);
	test_track(ctx);
	utp_set_callback(ctx, UTP_GET_READ_BUFFER_SIZE, on_get_read_buffer_size);
	read_buffered = RCVBUF;
	struct test_pkt const syn = test_pkt(TEST_ST_SYN, 77, 500, 0);
	test_receive_pkt(ctx, peer, &syn);
	test_expect(sent_window(0), "%s: SYN-ACK advertises 0", peer->name);
	struct test_conn ca = { .ctx = ctx, .s = test_accepted, .peer = peer };
	utp_close(ca.s);
	check_no_update(&ca, "after utp_close() in CS_SYN_RECV (CS_DESTROY)");
	utp_destroy(ctx);

	// utp_destroy() on a live socket: UTP_STATE_DESTROYING must not send a stray ACK
	c = advertised_full(peer);
	size_t const before = test_sent_count;
	test_on_state = on_destroying_drain;
	utp_destroy(c.ctx);
	test_on_state = NULL;
	test_expect(test_on_destroying == 1 && test_sent_count == before,
		"%s, utp_read_drained() in UTP_STATE_DESTROYING: %zu packets (want 0)",
		peer->name, test_sent_count - before);
}

// The SYN-ACK is out, and the peer has sent no data yet: it has the connection, so the update
// goes out.
static void check_accepted(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, 77, 500);
	test_expect(utp_setsockopt(c.s, UTP_RCVBUF, 2 * RCVBUF) == 0, "%s: UTP_RCVBUF", peer->name);
	utp_read_drained(c.s);
	test_expect(test_flush_ack(&c) && sent_window(2 * RCVBUF),
		"%s, accepted with no data yet: the update goes out", peer->name);
	utp_destroy(c.ctx);
}

static uint64_t on_connect_write(utp_callback_arguments *a)
{
	(void)utp_write(a->socket, test_data, 10);
	return 0;
}

static uint64_t on_connect_close(utp_callback_arguments *a)
{
	utp_close(a->socket);
	return 0;
}

// Before the SYN-ACK, with a window of `window` in the SYN: nothing goes out before the SYN-ACK,
// and once the SYN-ACK arrives the reopened window is advertised (or carried by an initial write).
static void check_connecting(const struct test_peer *peer, uint32_t window, int write_on_connect)
{
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	utp_set_callback(ctx, UTP_GET_READ_BUFFER_SIZE, on_get_read_buffer_size);
	if (write_on_connect)
		utp_set_callback(ctx, UTP_ON_CONNECT, on_connect_write);
	read_buffered = RCVBUF - window;
	struct test_conn c = { .ctx = ctx, .s = test_connect(ctx, peer), .peer = peer };
	test_expect(test_sent_count == 1 && test_type_of(test_sent) == TEST_ST_SYN
		&& test_wnd_size_of(test_sent) == window,
		"%s: the SYN advertises %u", peer->name, window);
	uint16_t const syn_id = test_conn_id_of(test_sent);
	uint16_t const syn_seq = test_seq_of(test_sent);

	char what[64];
	(void)snprintf(what, sizeof what, "before the SYN-ACK, window %u", window);
	check_no_update(&c, what);

	size_t const before = test_sent_count;
	struct test_pkt const synack = test_pkt(TEST_ST_STATE, syn_id, 100, syn_seq);
	test_receive_pkt(ctx, peer, &synack);
	if (write_on_connect) {
		test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_DATA
			&& test_wnd_size_of(test_sent) == RCVBUF && !test_flush_ack(&c),
			"%s, after SYN-ACK with write (win %u): DATA carries window, no extra ACK",
			peer->name, window);
	} else {
		test_expect(test_sent_count == before && test_flush_ack(&c) && sent_window(RCVBUF)
			&& test_ack_of(test_sent) == 99,
			"%s, after SYN-ACK (win %u): deferred ACK advertises open window",
			peer->name, window);
	}
	utp_destroy(ctx);
}

// Post-SYN-ACK edge cases: closing in UTP_ON_CONNECT, sending a lone MTU probe in UTP_ON_CONNECT,
// and resending the SYN after the window opened before the SYN-ACK arrives.
static void check_connecting_edge_cases(const struct test_peer *peer)
{
	// UTP_ON_CONNECT calls utp_close(): no deferred ACK scheduled after FIN.
	{
		utp_context *ctx = test_context(1452);
		test_track(ctx);
		utp_set_callback(ctx, UTP_GET_READ_BUFFER_SIZE, on_get_read_buffer_size);
		utp_set_callback(ctx, UTP_ON_CONNECT, on_connect_close);
		read_buffered = RCVBUF;
		struct test_conn c = { .ctx = ctx, .s = test_connect(ctx, peer), .peer = peer };
		uint16_t const syn_id = test_conn_id_of(test_sent);
		uint16_t const syn_seq = test_seq_of(test_sent);
		read_buffered = 0;
		struct test_pkt const synack = test_pkt(TEST_ST_STATE, syn_id, 100, syn_seq);
		test_receive_pkt(ctx, peer, &synack);
		test_expect(test_type_of(test_sent) == TEST_ST_FIN && !test_flush_ack(&c),
			"%s: utp_close() in UTP_ON_CONNECT sends FIN and schedules no ACK", peer->name);
		utp_destroy(ctx);
	}

	// UTP_ON_CONNECT writes a lone MTU probe: the probe may be dropped, so the deferred ACK
	// must still go out to confirm the reopened window.
	{
		utp_context *ctx = test_context(1452);
		test_track(ctx);
		utp_set_callback(ctx, UTP_GET_READ_BUFFER_SIZE, on_get_read_buffer_size);
		utp_set_callback(ctx, UTP_ON_CONNECT, on_connect_write);
		read_buffered = RCVBUF;
		struct test_conn c = { .ctx = ctx, .s = test_connect(ctx, peer), .peer = peer };
		uint16_t const syn_id = test_conn_id_of(test_sent);
		uint16_t const syn_seq = test_seq_of(test_sent);
		read_buffered = 0;
		test_now_ms += 10;
		test_peer_window = 2000;
		struct test_pkt const synack = test_pkt(TEST_ST_STATE, syn_id, 100, syn_seq);
		size_t const before_probe = test_dontfrag_count;
		test_receive_pkt(ctx, peer, &synack);
		test_expect(test_dontfrag_count == before_probe + 1
			&& test_wnd_size_of(test_dontfrag) == RCVBUF,
			"%s: UTP_ON_CONNECT write sent as lone MTU probe", peer->name);
		test_expect(test_flush_ack(&c) && sent_window(RCVBUF),
			"%s: deferred ACK still follows after MTU probe in UTP_ON_CONNECT", peer->name);
		utp_destroy(ctx);
	}

	// Resent SYN carrying a reopened window must not suppress the post-SYN-ACK update (the
	// SYN-ACK may answer the first SYN, which carried 0).
	{
		utp_context *ctx = test_context(1452);
		test_track(ctx);
		utp_set_callback(ctx, UTP_GET_READ_BUFFER_SIZE, on_get_read_buffer_size);
		read_buffered = RCVBUF;
		struct test_conn c = { .ctx = ctx, .s = test_connect(ctx, peer), .peer = peer };
		uint16_t const syn_id = test_conn_id_of(test_sent);
		uint16_t const syn_seq = test_seq_of(test_sent);
		read_buffered = 0;
		test_now_ms += 4000;
		utp_check_timeouts(ctx);
		test_expect(test_type_of(test_sent) == TEST_ST_SYN
			&& test_wnd_size_of(test_sent) == RCVBUF,
			"%s: resent SYN carries current open window", peer->name);
		struct test_pkt const synack = test_pkt(TEST_ST_STATE, syn_id, 100, syn_seq);
		test_receive_pkt(ctx, peer, &synack);
		test_expect(test_flush_ack(&c) && sent_window(RCVBUF),
			"%s: deferred ACK still advertises open window after resent SYN", peer->name);
		utp_destroy(ctx);
	}
}

// Lower-seq held DATA across 16-bit seq_nr wraparound (0xFFFF < 0x0000): when flushed by an
// ST_STATE (no scheduled ACK), it must not hide a later utp_read_drained(); when flushed during
// incoming DATA, it must keep the scheduled ST_STATE.
static void check_older_data_wrap(const struct test_peer *peer)
{
	for (int with_data = 0; with_data < 2; with_data++) {
		struct test_conn c = test_connected(peer, 576, 10, 0xFFFD);
		utp_set_callback(c.ctx, UTP_GET_READ_BUFFER_SIZE, on_get_read_buffer_size);
		read_buffered = 0;

		// Send 0xFFFE and hold 0xFFFF behind Nagle; seq_nr wraps to 0x0000.
		test_expect(utp_write(c.s, test_data, 100) == 100 && test_seq_of(test_sent) == 0xFFFE,
			"%s (wrap %d): first write is 0xFFFE", peer->name, with_data);
		size_t const before_hold = test_sent_count;
		test_expect(utp_write(c.s, test_data, 100) == 100 && test_sent_count == before_hold,
			"%s (wrap %d): second write 0xFFFF held by Nagle", peer->name, with_data);

		// Peer's DATA elicits ST_STATE(seq_nr=0x0000, window=0).
		read_buffered = RCVBUF;
		test_send_seq(&c, c.peer_seq, 10);
		test_expect(test_flush_ack(&c) && sent_window(0) && test_seq_of(test_sent) == 0x0000,
			"%s (wrap %d): ST_STATE(seq 0) advertises 0", peer->name, with_data);

		// Reopen window and ack 0xFFFE so flush_packets() sends held 0xFFFF (< 0x0000).
		read_buffered = 0;
		size_t const before = test_sent_count;
		if (with_data) {
			c.peer_ack = 0xFFFE;
			test_send_seq(&c, (uint16_t)(c.peer_seq + 1), 10);
			test_expect(test_sent_count == before + 1
				&& test_type_of(test_sent) == TEST_ST_DATA
				&& test_seq_of(test_sent) == 0xFFFF,
				"%s (wrap data): flush sends held DATA 0xFFFF", peer->name);
			test_expect(test_flush_ack(&c) && sent_window(RCVBUF)
				&& test_seq_of(test_sent) == 0x0000,
				"%s (wrap data): deferred ST_STATE(0) survives older DATA 0xFFFF",
				peer->name);
		} else {
			c.peer_seq++;
			test_conn_ack(&c, 0xFFFE);
			test_expect(test_sent_count == before + 1
				&& test_type_of(test_sent) == TEST_ST_DATA
				&& test_seq_of(test_sent) == 0xFFFF
				&& test_wnd_size_of(test_sent) == RCVBUF,
				"%s (wrap ack): flush sends held DATA 0xFFFF with RCVBUF", peer->name);
			check_immediate_update(&c, "after wrapped older DATA 0xFFFF");
		}
		utp_destroy(c.ctx);
	}
}

static void check_all(const struct test_peer *peer)
{
	check_connecting(peer, 0, 0);
	check_connecting(peer, 2000, 0);
	check_connecting(peer, 0, 1);
	check_connecting_edge_cases(peer);
	check_open(peer);
	check_ended(peer, TEST_ST_FIN, "after the peer's FIN");
	check_ended(peer, TEST_ST_RESET, "after the peer's RESET");
	check_closed(peer);
	check_in_on_read(peer);
	check_in_on_read_held_data(peer);
	check_older_data_wrap(peer);
	check_resend_and_probe(peer);
	check_held_write(peer);
	check_accepted(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
