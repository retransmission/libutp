/*
 * BEP 29's packet header, as libutp writes and reads it: version 1 and the
 * type, the connection id, the timestamp and timestamp difference in
 * microseconds, the receive window, seq_nr and ack_nr. Packets libutp cannot
 * parse are dropped, and a packet for no connection is answered with RESET.
 */
#include "utp_test.h"

#include <string.h>

static size_t read_buffered;

static uint64_t on_get_read_buffer_size(utp_callback_arguments *a)
{
	(void)a;
	return read_buffered;
}

// The SYN: random connection id and seq_nr (BEP 29 starts seq_nr at 1; libutp
// draws it), the clock, no timestamp difference yet, and the receive window.
static void check_syn(const struct test_peer *peer)
{
	utp_context *ctx = test_context(1452);
	test_set_random(ctx, 0x12345678);
	test_now_ms = 2000;
	test_connect(ctx, peer);
	test_expect(test_sent_len == TEST_HEADER, "syn %s: header only (%zu bytes)", peer->name, test_sent_len);
	test_expect(test_sent[0] == (TEST_ST_SYN << 4 | 1), "syn %s: type SYN, version 1 (0x%02x)",
		peer->name, test_sent[0]);
	test_expect(test_sent[1] == 0, "syn %s: no extension", peer->name);
	// the first random number seeds the 16-bit receive id, the second is seq_nr
	test_expect(test_conn_id_of(test_sent) == 0x5678, "syn %s: connection id is the receive id (0x%04x)",
		peer->name, test_conn_id_of(test_sent));
	test_expect(test_seq_of(test_sent) == 0x5679, "syn %s: seq_nr (0x%04x)", peer->name, test_seq_of(test_sent));
	test_expect(test_ack_of(test_sent) == 0, "syn %s: ack_nr 0", peer->name);
	test_expect(test_tv_usec_of(test_sent) == 2000000, "syn %s: timestamp in microseconds (%u)",
		peer->name, (unsigned)test_tv_usec_of(test_sent));
	test_expect(test_reply_micro_of(test_sent) == 0,
		"syn %s: no timestamp difference yet", peer->name);
	test_expect(test_wnd_size_of(test_sent) == 1024 * 1024,
		"syn %s: window is the 1 MiB receive buffer (%u)",
		peer->name, (unsigned)test_wnd_size_of(test_sent));
	utp_destroy(ctx);
}

// Handshake IDs and sequence numbers shared by the SYN-ACK accept tests.
enum {
	SYN_ID = 0x2000,
	SYN_SEQ = 300,
	SYN_ACK_SEQ = 0x7000,
};

static uint64_t accept_socket_us = 5000000;
static const struct test_peer *accept_peer;

static uint64_t on_accept_socket_us(utp_callback_arguments *a)
{
	const uint64_t *now = a->socket ? utp_get_userdata(a->socket) : NULL;
	test_expect(now != NULL, "syn ack custom clock: UTP_GET_MICROSECONDS sees socket userdata");
	return now ? *now : 0;
}

static uint64_t on_accept_set_userdata(utp_callback_arguments *a)
{
	utp_set_userdata(a->socket, &accept_socket_us);
	return 0;
}

static uint64_t on_accept_install_clock(utp_callback_arguments *a)
{
	utp_set_userdata(a->socket, &accept_socket_us);
	utp_set_callback(a->context, UTP_GET_MICROSECONDS, on_accept_socket_us);
	return 0;
}

static uint64_t on_accept_reset_same_clock(utp_callback_arguments *a)
{
	accept_socket_us = 1000000;
	utp_set_userdata(a->socket, &accept_socket_us);
	utp_set_callback(a->context, UTP_GET_MICROSECONDS, on_accept_socket_us);
	return 0;
}

static uint64_t on_accept_receive_data(utp_callback_arguments *a)
{
	utp_set_userdata(a->socket, &accept_socket_us);
	// Out-of-order DATA (past a hole at SYN_SEQ + 1) on the peer's send id (SYN_ID + 1),
	// acking before the SYN-ACK's seq_nr so the SYN-ACK stays the only packet sent.
	struct test_pkt data = test_pkt(TEST_ST_DATA, SYN_ID + 1, SYN_SEQ + 2, SYN_ACK_SEQ - 1);
	data.tv_usec = (uint32_t)(accept_socket_us - 4000);
	data.data = test_data;
	data.len = 5;
	test_receive_pkt(a->context, accept_peer, &data);
	return 0;
}

static uint64_t on_accept_receive_syn(utp_callback_arguments *a)
{
	utp_set_userdata(a->socket, &accept_socket_us);
	struct test_pkt syn = test_pkt(TEST_ST_SYN, SYN_ID, SYN_SEQ, 0);
	syn.tv_usec = (uint32_t)(accept_socket_us - 3000);
	test_receive_pkt(a->context, accept_peer, &syn);
	return 0;
}

static uint64_t on_accept_clear_held(utp_callback_arguments *a)
{
	utp_set_userdata(a->socket, &accept_socket_us);
	utp_context_clear_time(a->context);
	accept_socket_us += 25000;
	return 0;
}

// The SYN-ACK reports how long the SYN took, as does the one that answers a
// resent SYN: including a 0 timestamp, 32-bit wrap, and a receive timestamp.
static void check_syn_ack(const struct test_peer *peer)
{
	static const struct {
		const char *what;
		uint64_t now_us, received_us;
		uint32_t syn_usec, want_diff;
	} cases[] = {
		{ "7 ms delay", 1000000, 0, 993000, 7000 },
		{ "0 timestamp", 1000000, 0, 0, 0 },
		// 64-bit clock past UINT32_MAX wrapping across 0 on the wire (3000 - 0xfffff000 = 7096).
		{ "32-bit wrap", 0x100000000ULL + 3000, 0, 0xfffff000u, 7096 },
		{ "received_us", 2000000, 1995000, 1988000, 7000 },
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		utp_context *ctx = test_context(1452);
		test_track(ctx);
		test_now_ms = cases[i].now_us / 1000;
		test_now_extra_us = cases[i].now_us % 1000;
		test_received_us = cases[i].received_us;
		struct test_pkt syn = test_pkt(TEST_ST_SYN, SYN_ID, SYN_SEQ, 0);
		syn.tv_usec = cases[i].syn_usec;
		test_receive_pkt(ctx, peer, &syn);
		test_expect(test_sent_count == 1 && test_type_of(test_sent) == TEST_ST_STATE
			&& test_tv_usec_of(test_sent) == (uint32_t)cases[i].now_us
			&& test_reply_micro_of(test_sent) == cases[i].want_diff,
			"syn ack %s: %s: tv_usec %u, diff %u (want %u, %u)", peer->name, cases[i].what,
			(unsigned)test_tv_usec_of(test_sent), (unsigned)test_reply_micro_of(test_sent),
			(unsigned)(uint32_t)cases[i].now_us, (unsigned)cases[i].want_diff);

		if (i == 0) {
			test_now_ms += 1000;
			syn.tv_usec = (uint32_t)(test_now_ms * 1000 - 9000);
			test_receive_pkt(ctx, peer, &syn);
			test_expect(test_sent_count == 2 && test_reply_micro_of(test_sent) == 9000,
				"syn ack %s: resent SYN: timestamp difference 9000 us (%u)", peer->name,
				(unsigned)test_reply_micro_of(test_sent));

			// A resent SYN with received_us uses received_us while stamping with the clock.
			test_now_ms += 1000;
			test_received_us = test_now_ms * 1000 - 5000;
			syn.tv_usec = (uint32_t)(test_received_us - 6000);
			test_receive_pkt(ctx, peer, &syn);
			test_expect(test_sent_count == 3
				&& test_tv_usec_of(test_sent) == (uint32_t)(test_now_ms * 1000)
				&& test_reply_micro_of(test_sent) == 6000,
				"syn ack %s: resent SYN received_us: tv_usec %u, diff %u", peer->name,
				(unsigned)test_tv_usec_of(test_sent), (unsigned)test_reply_micro_of(test_sent));

			// A resent SYN without a timestamp clears reply_micro back to 0.
			test_received_us = 0;
			syn.tv_usec = 0;
			test_receive_pkt(ctx, peer, &syn);
			test_expect(test_sent_count == 4 && test_reply_micro_of(test_sent) == 0,
				"syn ack %s: resent SYN without timestamp: 0 (%u)", peer->name,
				(unsigned)test_reply_micro_of(test_sent));
		}
		utp_destroy(ctx);
	}
}

// Per-socket UTP_GET_MICROSECONDS is not called before UTP_ON_ACCEPT gives the
// application the socket; clock changes, held time, and re-entrant packets
// during UTP_ON_ACCEPT keep the SYN-ACK's timestamp difference consistent.
static void check_syn_ack_accept_clock(const struct test_peer *peer)
{
	accept_peer = peer;
	static const struct {
		const char *what;
		int default_clock;
		uint64_t received_us;
		utp_callback_t *on_accept;
		size_t want_sent;
		uint32_t syn_usec, want_diff;
	} cases[] = {
		{ "per-socket clock", 0, 0, on_accept_set_userdata, 1, 5000000 - 7000, 7000 },
		{ "DATA in accept", 0, 0, on_accept_receive_data, 1, 5000000 - 7000, 4000 },
		{ "resent SYN in accept", 0, 0, on_accept_receive_syn, 2, 5000000 - 7000, 3000 },
		{ "clock installed in accept", 1, 0, on_accept_install_clock, 1, 5000000 - 7000, 7000 },
		{ "clock installed with received_us", 1, 1995000, on_accept_install_clock, 1,
			5000000 - 7000, 7000 },
		{ "same-pointer clock reset with received_us", 0, 5000000, on_accept_reset_same_clock, 1,
			1000000 - 7000, 7000 },
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		accept_socket_us = 5000000;
		utp_context *ctx;
		if (cases[i].default_clock) {
			utp_destroy(test_context(1452));
			ctx = utp_init(2);
			utp_set_callback(ctx, UTP_SENDTO, test_on_sendto);
		} else {
			ctx = test_context(1452);
			test_set_random(ctx, SYN_ACK_SEQ);
			utp_set_callback(ctx, UTP_GET_MICROSECONDS, on_accept_socket_us);
		}
		utp_set_callback(ctx, UTP_ON_ACCEPT, cases[i].on_accept);
		test_received_us = cases[i].received_us;
		struct test_pkt syn = test_pkt(TEST_ST_SYN, SYN_ID, SYN_SEQ, 0);
		syn.tv_usec = cases[i].syn_usec;
		test_receive_pkt(ctx, peer, &syn);
		test_expect(test_sent_count == cases[i].want_sent
			&& test_tv_usec_of(test_sent) == (uint32_t)accept_socket_us
			&& test_reply_micro_of(test_sent) == cases[i].want_diff,
			"syn ack accept clock %s: %s: sent %zu, tv_usec %u, diff %u", peer->name,
			cases[i].what, test_sent_count, (unsigned)test_tv_usec_of(test_sent),
			(unsigned)test_reply_micro_of(test_sent));
		utp_destroy(ctx);
	}

	// Held time with a custom clock snapshots arrival time before UTP_ON_ACCEPT;
	// resetting the same callback pointer drops that held snapshot.
	static const struct {
		const char *what;
		utp_callback_t *on_accept;
		uint32_t syn_usec;
	} held_cases[] = {
		{ "held time cleared in accept", on_accept_clear_held, 5000000 - 7000 },
		{ "same-pointer clock reset with held time", on_accept_reset_same_clock, 1000000 - 7000 },
	};
	for (size_t i = 0; i < sizeof held_cases / sizeof held_cases[0]; i++) {
		accept_socket_us = 5000000;
		utp_context *ctx = test_context(1452);
		utp_set_callback(ctx, UTP_GET_MICROSECONDS, on_accept_socket_us);
		utp_set_callback(ctx, UTP_ON_ACCEPT, held_cases[i].on_accept);
		test_expect(utp_context_set_time(ctx, 5000, accept_socket_us) == 1,
			"syn ack accept clock %s: %s: hold time", peer->name, held_cases[i].what);
		struct test_pkt syn = test_pkt(TEST_ST_SYN, SYN_ID, SYN_SEQ, 0);
		syn.tv_usec = held_cases[i].syn_usec;
		test_receive_pkt(ctx, peer, &syn);
		test_expect(test_sent_count == 1
			&& test_tv_usec_of(test_sent) == (uint32_t)accept_socket_us
			&& test_reply_micro_of(test_sent) == 7000,
			"syn ack accept clock %s: %s: tv_usec %u, diff %u", peer->name, held_cases[i].what,
			(unsigned)test_tv_usec_of(test_sent), (unsigned)test_reply_micro_of(test_sent));
		utp_destroy(ctx);
	}
}

// DATA after the handshake: the send id (receive id + 1), the next seq_nr,
// the peer's last seq_nr as ack_nr, and the timestamp difference of the
// peer's last packet.
static void check_data(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, 1452, 0, 0x1001);
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.ack_nr = test_seq_of(c.syn);
	p.tv_usec = (uint32_t)(test_now_ms * 1000 - 7000); // the packet took 7 ms on the peer's clock
	test_receive_pkt(c.ctx, c.peer, &p);
	test_now_ms += 5;
	(void)utp_write(c.s, test_data, 100);
	test_expect(test_type_of(test_sent) == TEST_ST_DATA && (test_sent[0] & 15) == 1,
		"data %s: type DATA, version 1 (0x%02x)", peer->name, test_sent[0]);
	test_expect(test_conn_id_of(test_sent) == (uint16_t)(c.conn_id + 1), "data %s: connection id is the send id",
		peer->name);
	test_expect(test_seq_of(test_sent) == (uint16_t)(test_seq_of(c.syn) + 1), "data %s: seq_nr follows the SYN's",
		peer->name);
	// the SYN-ACK's seq_nr is the peer's next one, so nothing is acked yet
	test_expect(test_ack_of(test_sent) == (uint16_t)(c.peer_seq - 1), "data %s: ack_nr %u (want %u)", peer->name,
		test_ack_of(test_sent), (uint16_t)(c.peer_seq - 1));
	test_expect(test_tv_usec_of(test_sent) == (uint32_t)(test_now_ms * 1000),
		"data %s: timestamp", peer->name);
	test_expect(test_reply_micro_of(test_sent) == 7000,
		"data %s: timestamp difference 7000 us (%u)", peer->name,
		(unsigned)test_reply_micro_of(test_sent));
	test_expect(test_sent_len == TEST_HEADER + 100, "data %s: header and payload (%zu bytes)", peer->name,
		test_sent_len);
	utp_destroy(c.ctx);
}

// The advertised window is the receive buffer less what the application has
// not read yet.
static void check_window(const struct test_peer *peer)
{
	static const struct { size_t buffered; uint32_t window; } cases[] = {
		{ 0, 50000 }, { 20000, 30000 }, { 50000, 0 }, { 60000, 0 },
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		utp_context *ctx = test_context(1452);
		utp_set_callback(ctx, UTP_GET_READ_BUFFER_SIZE, on_get_read_buffer_size);
		utp_context_set_option(ctx, UTP_RCVBUF, 50000);
		read_buffered = cases[i].buffered;
		test_connect(ctx, peer);
		test_expect(test_wnd_size_of(test_sent) == cases[i].window,
			"window %s: %zu buffered of 50000: %u (want %u)",
			peer->name, cases[i].buffered, (unsigned)test_wnd_size_of(test_sent),
			(unsigned)cases[i].window);
		utp_destroy(ctx);
	}
}

// A SYN whose extension chain is broken is not taken for uTP either: it opens
// nothing, and as a resend of a SYN that opened a connection, it is not
// answered. A SYN whose chain is whole opens a connection.
static void check_syn_extensions(const struct test_peer *peer)
{
	static const struct { const char *what; uint8_t ext; uint8_t chain[16]; size_t len; } cases[] = {
		{ "extension bits", 2, { 0, 8 }, 10 },
		{ "extension bits, then an unknown extension", 2, { 255, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 }, 14 },
		{ "a selective ACK that is not there", 1, { 0 }, 0 },
		{ "extension bits that are not there", 2, { 0 }, 0 },
		{ "an unknown extension that is not there", 255, { 0 }, 0 },
		{ "extension bits past the end", 2, { 0, 8, 0, 0, 0, 0 }, 6 },
		{ "extension bits of 4 bytes", 2, { 0, 4 }, 6 },
		{ "a next extension that is not there", 2, { 1, 8 }, 10 },
	};
	const struct sockaddr *const to = (const struct sockaddr *)&peer->ss;
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		utp_context *ctx = test_context(1452);
		test_track(ctx);
		uint8_t pkt[TEST_HEADER + sizeof cases[0].chain] = { TEST_ST_SYN << 4 | 1, 0, 0x20, 0x00 };
		pkt[17] = 1; // seq_nr 1
		pkt[1] = cases[i].ext;
		memcpy(pkt + TEST_HEADER, cases[i].chain, cases[i].len);
		int const valid = i < 2;
		int taken = utp_process_udp(ctx, pkt, TEST_HEADER + cases[i].len, to, peer->len);
		test_expect(taken == valid && test_accept_count == valid && (test_sent_count != 0) == valid,
			"syn extensions %s: %s: taken %d, accepted %d, sent %zu", peer->name, cases[i].what, taken,
			test_accept_count, test_sent_count);
		if (!valid) {
			pkt[1] = 0;
			(void)utp_process_udp(ctx, pkt, TEST_HEADER, to, peer->len);
			size_t const sent = test_sent_count;
			pkt[1] = cases[i].ext;
			taken = utp_process_udp(ctx, pkt, TEST_HEADER + cases[i].len, to, peer->len);
			test_expect(taken == 0 && test_accept_count == 1 && test_sent_count == sent,
				"syn extensions %s: %s, resent: taken %d, accepted %d, %zu sent", peer->name, cases[i].what,
				taken, test_accept_count, test_sent_count - sent);
		}
		utp_destroy(ctx);
	}
}

// A SYN that is malformed in one way is not taken for uTP and opens nothing.
static void check_malformed(const struct test_peer *peer)
{
	static const struct { const char *what; size_t at; uint8_t value; size_t len; } cases[] = {
		{ "a valid SYN", 0, TEST_ST_SYN << 4 | 1, TEST_HEADER },
		{ "shorter than a header", 0, TEST_ST_SYN << 4 | 1, TEST_HEADER - 1 },
		{ "version 0", 0, TEST_ST_SYN << 4, TEST_HEADER },
		{ "version 2", 0, TEST_ST_SYN << 4 | 2, TEST_HEADER },
		{ "type 5", 0, 5 << 4 | 1, TEST_HEADER },
		{ "selective ACK missing", 1, 1, TEST_HEADER },
		{ "unknown extension missing", 1, 3, TEST_HEADER },
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		utp_context *ctx = test_context(1452);
		test_track(ctx);
		uint8_t pkt[TEST_HEADER] = { TEST_ST_SYN << 4 | 1, 0, 0x20, 0x00 };
		pkt[17] = 1; // seq_nr 1
		pkt[cases[i].at] = cases[i].value;
		int const valid = i == 0;
		int const taken = utp_process_udp(ctx, pkt, cases[i].len, (const struct sockaddr *)&peer->ss, peer->len);
		test_expect(taken == valid && test_accept_count == valid && (test_sent_count != 0) == valid,
			"malformed %s: %s: taken %d, accepted %d, sent %zu", peer->name, cases[i].what, taken,
			test_accept_count, test_sent_count);
		utp_destroy(ctx);
	}
}

// An extension libutp does not know is skipped, whether it comes first in the
// packet, before a selective ACK, or after one.
static void check_unknown_extension(const struct test_peer *peer)
{
	static const int exts[] = { 3, 255 };
	for (size_t i = 0; i < sizeof exts / sizeof exts[0]; i++) {
		int const ext = exts[i];
		utp_context *out = test_context(1452);
		test_track(out);
		(void)test_connect(out, peer);
		struct test_pkt p = test_pkt(TEST_ST_STATE, test_conn_id_of(test_sent), 500, test_seq_of(test_sent));
		p.ext = ext;
		test_receive_pkt(out, peer, &p);
		test_expect(test_on_connect == 1, "unknown extension %s: SYN-ACK with type %d connects",
			peer->name, ext);
		utp_destroy(out);

		struct test_conn c;
		memset(&c, 0, sizeof c);
		c.ctx = test_context(1452);
		test_track(c.ctx);
		c.peer = peer;
		p = test_pkt(TEST_ST_SYN, 0x2000, 1000, 0);
		p.ext = ext;
		test_receive_pkt(c.ctx, peer, &p);
		test_expect(test_accept_count == 1 && test_sent_count == 1 && test_ack_of(test_sent) == 1000,
			"unknown extension %s: SYN with type %d opens a connection", peer->name, ext);
		c.s = test_accepted;
		memcpy(c.syn, test_sent, sizeof c.syn);
		c.conn_id = 0x2001;
		c.peer_seq = 1001;
		c.peer_ack = (uint16_t)(test_seq_of(c.syn) - 1);

		p = test_conn_pkt(&c, TEST_ST_DATA, 1001);
		p.ext = ext;
		p.sack_len = 4;
		p.data = (const uint8_t *)"ab";
		p.len = 2;
		test_receive_pkt(c.ctx, c.peer, &p);
		test_expect(test_read_len == 2 && memcmp(test_read, "ab", 2) == 0,
			"unknown extension %s: DATA with type %d after a selective ACK is read (%zu bytes)", peer->name,
			ext, test_read_len);

		p.seq_nr = 1002;
		p.sack_len = 0;
		p.data = (const uint8_t *)"cd";
		test_receive_pkt(c.ctx, c.peer, &p);
		test_expect(test_read_len == 4 && memcmp(test_read, "abcd", 4) == 0,
			"unknown extension %s: DATA with type %d first is read (%zu bytes)", peer->name, ext,
			test_read_len);

		size_t const before_write = test_sent_count;
		ssize_t const written = utp_write(c.s, test_data, 100);
		test_expect(written == 100 && test_sent_count == before_write + 1
			&& test_type_of(test_sent) == TEST_ST_DATA,
			"unknown extension %s: DATA sent on connection opened with type %d", peer->name, ext);
		p = test_conn_pkt(&c, TEST_ST_STATE, 1003);
		p.ack_nr = test_seq_of(test_sent);
		p.ext = ext;
		test_receive_pkt(c.ctx, c.peer, &p);
		c.peer_seq = 1003;
		c.peer_ack = p.ack_nr;
		size_t const before = test_sent_count;
		test_now_ms += 5000;
		utp_check_timeouts(c.ctx);
		test_expect(test_sent_count == before, "unknown extension %s: STATE with type %d acks (%zu resent)",
			peer->name, ext, test_sent_count - before);

		test_conn_grow(&c, 2);
		uint16_t first;
		size_t const flight = test_conn_fill(&c, &first);
		uint16_t const ack = (uint16_t)(first - 1);
		uint8_t sack_pkt[TEST_HEADER + 6 + 6] = {
			TEST_ST_STATE << 4 | 1, (uint8_t)ext,
			(uint8_t)(c.conn_id >> 8), (uint8_t)c.conn_id,
			0, 0, 0, 0, 0, 0, 0, 0,
			0, 0x10, 0, 0,
			(uint8_t)(c.peer_seq >> 8), (uint8_t)c.peer_seq,
			(uint8_t)(ack >> 8), (uint8_t)ack,
			1, 4, 0xff, 0xff, 0xff, 0xff,
			0, 4, 0x07, 0, 0, 0,
		};
		size_t const before_sack = test_sent_count;
		test_receive(c.ctx, c.peer, sack_pkt, sizeof sack_pkt);
		test_expect(flight >= 4 && test_sent_count > before_sack
			&& test_seq_of(test_sent_nth(before_sack)->head) == first,
			"unknown extension %s: selective ACK after type %d resends %u", peer->name, ext, first);
		utp_destroy(c.ctx);
	}
}

// A packet other than SYN for no connection gets one RESET carrying its
// connection id and its seq_nr as ack_nr. Repeats are not answered until the
// RESET is forgotten, 10 s later; a RESET is never answered.
static void check_reset_unknown(const struct test_peer *peer)
{
	utp_context *ctx = test_context(1452);
	struct test_pkt p = test_pkt(TEST_ST_DATA, 0x4321, 777, 55);
	test_receive_pkt(ctx, peer, &p);
	test_expect(test_sent_count == 1 && test_type_of(test_sent) == TEST_ST_RESET,
		"unknown %s: DATA is answered with RESET (%zu sent)", peer->name, test_sent_count);
	test_expect(test_conn_id_of(test_sent) == 0x4321 && test_ack_of(test_sent) == 777,
		"unknown %s: RESET carries id 0x%04x and ack_nr %u", peer->name, test_conn_id_of(test_sent),
		test_ack_of(test_sent));
	test_expect(test_wnd_size_of(test_sent) == 0,
		"unknown %s: RESET advertises no window", peer->name);

	test_receive_pkt(ctx, peer, &p);
	test_expect(test_sent_count == 1, "unknown %s: the same packet again is not answered", peer->name);

	p.type = TEST_ST_STATE;
	p.seq_nr = 778;
	test_receive_pkt(ctx, peer, &p);
	test_expect(test_sent_count == 2 && test_type_of(test_sent) == TEST_ST_RESET && test_ack_of(test_sent) == 778,
		"unknown %s: STATE with another seq_nr is answered", peer->name);

	p.type = TEST_ST_RESET;
	p.seq_nr = 779;
	test_receive_pkt(ctx, peer, &p);
	test_expect(test_sent_count == 2, "unknown %s: RESET is not answered", peer->name);

	test_now_ms += 9000;
	utp_check_timeouts(ctx);
	p.type = TEST_ST_DATA;
	p.seq_nr = 777;
	test_receive_pkt(ctx, peer, &p);
	test_expect(test_sent_count == 2, "unknown %s: still not answered after 9 s", peer->name);

	test_now_ms += 10500;
	utp_check_timeouts(ctx);
	p.type = TEST_ST_DATA;
	p.seq_nr = 777;
	test_receive_pkt(ctx, peer, &p);
	test_expect(test_sent_count == 3, "unknown %s: answered again once 10 s have passed", peer->name);

	uint8_t truncated[TEST_HEADER] = { TEST_ST_DATA << 4 | 1, 3, 0x43, 0x21 };
	truncated[17] = 1;
	int const taken = utp_process_udp(ctx, truncated, sizeof truncated,
		(const struct sockaddr *)&peer->ss, peer->len);
	test_expect(taken == 0 && test_sent_count == 3,
		"unknown %s: broken extension chain is not taken (%d) or answered (%zu sent)", peer->name, taken,
		test_sent_count - 3);

	p.seq_nr = 780;
	p.ext = 3;
	test_receive_pkt(ctx, peer, &p);
	test_expect(test_sent_count == 4 && test_type_of(test_sent) == TEST_ST_RESET && test_ack_of(test_sent) == 780,
		"unknown %s: DATA with unknown extension is answered with RESET", peer->name);
	utp_destroy(ctx);
}

static void check_all(const struct test_peer *peer)
{
	check_syn(peer);
	check_syn_ack(peer);
	check_syn_ack_accept_clock(peer);
	check_data(peer);
	check_window(peer);
	check_syn_extensions(peer);
	check_malformed(peer);
	check_unknown_extension(peer);
	check_reset_unknown(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
