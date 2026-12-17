/*
 * BEP 29's packet header, as libutp writes and reads it: version 1 and the
 * type, the connection id, the timestamp and timestamp difference in
 * microseconds, the receive window, seq_nr and ack_nr. Packets libutp cannot
 * parse are dropped, and a packet for no connection is answered with RESET.
 */
#include "utp_test.h"

#include <string.h>

static size_t read_buffered;

static uint64 on_get_read_buffer_size(utp_callback_arguments *a) { (void)a; return read_buffered; }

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
	test_expect(test_be32(test_sent + 4) == 2000000, "syn %s: timestamp in microseconds (%u)",
		peer->name, (unsigned)test_be32(test_sent + 4));
	test_expect(test_be32(test_sent + 8) == 0, "syn %s: no timestamp difference yet", peer->name);
	test_expect(test_be32(test_sent + 12) == 1024 * 1024, "syn %s: window is the 1 MiB receive buffer (%u)",
		peer->name, (unsigned)test_be32(test_sent + 12));
	utp_destroy(ctx);
}

// DATA after the handshake: the send id (receive id + 1), the next seq_nr,
// the peer's last seq_nr as ack_nr, and the timestamp difference of the
// peer's last packet.
static void check_data(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, 1452, 0, 0x1001);
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.ack_nr = test_seq_of(c.syn);
	p.tv_usec = (uint32)(test_now_ms * 1000 - 7000); // the packet took 7 ms on the peer's clock
	test_receive_pkt(c.ctx, c.peer, &p);
	test_now_ms += 5;
	(void)utp_write(c.s, test_data, 100);
	test_expect(test_type_of(test_sent) == TEST_ST_DATA && (test_sent[0] & 15) == 1,
		"data %s: type DATA, version 1 (0x%02x)", peer->name, test_sent[0]);
	test_expect(test_conn_id_of(test_sent) == (uint16)(c.conn_id + 1), "data %s: connection id is the send id",
		peer->name);
	test_expect(test_seq_of(test_sent) == (uint16)(test_seq_of(c.syn) + 1), "data %s: seq_nr follows the SYN's",
		peer->name);
	// the SYN-ACK's seq_nr is the peer's next one, so nothing is acked yet
	test_expect(test_ack_of(test_sent) == (uint16)(c.peer_seq - 1), "data %s: ack_nr %u (want %u)", peer->name,
		test_ack_of(test_sent), (uint16)(c.peer_seq - 1));
	test_expect(test_be32(test_sent + 4) == (uint32)(test_now_ms * 1000), "data %s: timestamp", peer->name);
	test_expect(test_be32(test_sent + 8) == 7000, "data %s: timestamp difference 7000 us (%u)", peer->name,
		(unsigned)test_be32(test_sent + 8));
	test_expect(test_sent_len == TEST_HEADER + 100, "data %s: header and payload (%zu bytes)", peer->name,
		test_sent_len);
	utp_destroy(c.ctx);
}

// The advertised window is the receive buffer less what the application has
// not read yet.
static void check_window(const struct test_peer *peer)
{
	static const struct { size_t buffered; uint32 window; } cases[] = {
		{ 0, 50000 }, { 20000, 30000 }, { 50000, 0 }, { 60000, 0 },
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		utp_context *ctx = test_context(1452);
		utp_set_callback(ctx, UTP_GET_READ_BUFFER_SIZE, on_get_read_buffer_size);
		utp_context_set_option(ctx, UTP_RCVBUF, 50000);
		read_buffered = cases[i].buffered;
		test_connect(ctx, peer);
		test_expect(test_be32(test_sent + 12) == cases[i].window, "window %s: %zu buffered of 50000: %u (want %u)",
			peer->name, cases[i].buffered, (unsigned)test_be32(test_sent + 12), (unsigned)cases[i].window);
		utp_destroy(ctx);
	}
}

// A SYN whose extension chain is broken is not taken for uTP either: it opens
// nothing, and as a resend of a SYN that opened a connection, it is not
// answered. A SYN whose chain is whole opens a connection.
static void check_syn_extensions(const struct test_peer *peer)
{
	static const struct { const char *what; byte ext; byte chain[16]; size_t len; } cases[] = {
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
		byte pkt[TEST_HEADER + sizeof cases[0].chain] = { TEST_ST_SYN << 4 | 1, 0, 0x20, 0x00 };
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
	static const struct { const char *what; size_t at; byte value; size_t len; } cases[] = {
		{ "a valid SYN", 0, TEST_ST_SYN << 4 | 1, TEST_HEADER },
		{ "shorter than a header", 0, TEST_ST_SYN << 4 | 1, TEST_HEADER - 1 },
		{ "version 0", 0, TEST_ST_SYN << 4, TEST_HEADER },
		{ "version 2", 0, TEST_ST_SYN << 4 | 2, TEST_HEADER },
		{ "type 5", 0, 5 << 4 | 1, TEST_HEADER },
		{ "extension type 3", 1, 3, TEST_HEADER },
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		utp_context *ctx = test_context(1452);
		test_track(ctx);
		byte pkt[TEST_HEADER] = { TEST_ST_SYN << 4 | 1, 0, 0x20, 0x00 };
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
	test_expect(test_be32(test_sent + 12) == 0, "unknown %s: RESET advertises no window", peer->name);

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

	test_now_ms += 10500;
	utp_check_timeouts(ctx);
	p.type = TEST_ST_DATA;
	p.seq_nr = 777;
	test_receive_pkt(ctx, peer, &p);
	test_expect(test_sent_count == 3, "unknown %s: answered again once 10 s have passed", peer->name);
	utp_destroy(ctx);
}

static void check_all(const struct test_peer *peer)
{
	check_syn(peer);
	check_data(peer);
	check_window(peer);
	check_syn_extensions(peer);
	check_malformed(peer);
	check_reset_unknown(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
