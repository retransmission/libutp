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

// A SYN that is malformed in one way is not taken for uTP and opens nothing.
static void check_malformed(const struct test_peer *peer)
{
	static const struct { const char *what; size_t at; byte value; size_t len; } cases[] = {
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
		c.peer_ack = (uint16)(test_seq_of(c.syn) - 1);

		p = test_conn_pkt(&c, TEST_ST_DATA, 1001);
		p.ext = ext;
		p.sack_len = 4;
		p.data = (const byte *)"ab";
		p.len = 2;
		test_receive_pkt(c.ctx, c.peer, &p);
		test_expect(test_read_len == 2 && memcmp(test_read, "ab", 2) == 0,
			"unknown extension %s: DATA with type %d after a selective ACK is read (%zu bytes)", peer->name,
			ext, test_read_len);

		p.seq_nr = 1002;
		p.sack_len = 0;
		p.data = (const byte *)"cd";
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
		uint16 first;
		size_t const flight = test_conn_fill(&c, &first);
		uint16 const ack = (uint16)(first - 1);
		byte sack_pkt[TEST_HEADER + 6 + 6] = {
			TEST_ST_STATE << 4 | 1, (byte)ext,
			(byte)(c.conn_id >> 8), (byte)c.conn_id,
			0, 0, 0, 0, 0, 0, 0, 0,
			0, 0x10, 0, 0,
			(byte)(c.peer_seq >> 8), (byte)c.peer_seq,
			(byte)(ack >> 8), (byte)ack,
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

	byte truncated[TEST_HEADER] = { TEST_ST_DATA << 4 | 1, 3, 0x43, 0x21 };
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
	check_data(peer);
	check_window(peer);
	check_malformed(peer);
	check_unknown_extension(peer);
	check_reset_unknown(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
