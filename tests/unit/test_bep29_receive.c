/*
 * libutp as the receiver of BEP 29 DATA: packets are read in seq_nr order,
 * held while one before them is missing, read once however often they
 * arrive, and acked with STATE packets whose ack_nr is the last packet read
 * and whose selective ACK marks the ones held: its mask is as long as they
 * need, up to 252 bytes. seq_nr wraps at 16 bits.
 */
#include "utp_test.h"

enum { ID = 0x2000 };

// Whether test_read holds 10 bytes of each seq_nr from `first` to `last`.
static int read_in_order(uint16_t first, uint16_t last)
{
	size_t at = 0;
	for (uint16_t seq = first;; seq++) {
		for (int i = 0; i < 10; i++, at++)
			if (at >= test_read_len || test_read[at] != 'a' + seq % 26) return 0;
		if (seq == last) break;
	}
	return at == test_read_len;
}

// Whether the last packet sent has a selective ACK of `len` bytes and nothing
// after it, in which bit `bit` is one of `count` set.
static int sack_has(size_t len, size_t bit, size_t count)
{
	size_t n;
	const uint8_t *m = test_sent_sack(&n);
	return m != NULL && n == len && test_sent_len == TEST_HEADER + 2 + len && bit < len * 8
		&& test_sack_bit_count(NULL) == count && (m[bit / 8] >> (bit % 8) & 1);
}

static void check_in_order(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, 1000);
	test_send_seq(&c, 1001, 10);
	test_send_seq(&c, 1002, 10);
	test_send_seq(&c, 1003, 10);
	test_expect(read_in_order(1001, 1003), "in order %s: all read (%zu bytes)", peer->name, test_read_len);
	size_t const before = test_sent_count;
	test_expect(test_flush_ack(&c) && test_sent_count == before + 1,
		"in order %s: one ACK for all three", peer->name);
	test_expect(test_ack_of(test_sent) == 1003 && test_sent[1] == 0 && test_sent_len == TEST_HEADER,
		"in order %s: ack_nr %u, no selective ACK", peer->name, test_ack_of(test_sent));
	test_expect(test_seq_of(test_sent) == test_seq_of(c.syn), "in order %s: a STATE takes no seq_nr", peer->name);
	utp_destroy(c.ctx);
}

// 1003 and 1004 arrive first: held, and marked in the selective ACK (bit i:
// ack_nr + 2 + i) until 1001 and 1002 let them through.
static void check_out_of_order(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, 1000);
	test_send_seq(&c, 1003, 10);
	test_send_seq(&c, 1004, 10);
	test_expect(test_read_len == 0, "out of order %s: held", peer->name);
	size_t len;
	test_expect(test_flush_ack(&c) && test_ack_of(test_sent) == 1000,
		"out of order %s: ack_nr still 1000", peer->name);
	uint32_t const bits = test_sack_of_sent(&len);
	test_expect(len == 4 && bits == 0x6, "out of order %s: selective ACK of 1003, 1004: len %zu bits 0x%x",
		peer->name, len, (unsigned)bits);

	test_send_seq(&c, 1002, 10);
	test_expect(test_read_len == 0, "out of order %s: still held behind 1001", peer->name);
	(void)test_flush_ack(&c);
	test_expect(test_sack_of_sent(NULL) == 0x7,
		"out of order %s: 1002 joins the selective ACK", peer->name);

	test_send_seq(&c, 1001, 10);
	test_expect(read_in_order(1001, 1004), "out of order %s: all read in order", peer->name);
	(void)test_flush_ack(&c);
	test_expect(test_ack_of(test_sent) == 1004 && test_sent[1] == 0, "out of order %s: ack_nr 1004, no selective ACK",
		peer->name);
	utp_destroy(c.ctx);
}

// The selective ACK's mask has a bit for every packet held, and is the
// multiple of 4 bytes (BEP 29) that reaches the furthest, up to 252 bytes.
static void check_sack_length(const struct test_peer *peer)
{
	static const struct { size_t bit, len; } cases[] = {
		{ 0, 4 }, { 29, 4 }, { 31, 4 }, { 32, 8 }, { 63, 8 }, { 64, 12 }, { 991, 124 },
		{ 2015, 252 },
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		struct test_conn c = test_accept(peer, ID, 1000);
		test_send_seq(&c, (uint16_t)(1002 + cases[i].bit), 10);
		test_expect(test_flush_ack(&c) && test_ack_of(test_sent) == 1000
			&& sack_has(cases[i].len, cases[i].bit, 1),
			"sack length %s: a packet held at bit %zu makes a mask of %zu bytes, got %u", peer->name,
			cases[i].bit, cases[i].len, (unsigned)test_sent[TEST_HEADER + 1]);
		utp_destroy(c.ctx);
	}

	// Packets held near and far: one mask marks them all, and gets shorter
	// as the packets before them arrive.
	struct test_conn c = test_accept(peer, ID, 1000);
	test_send_seq(&c, 1003, 10);
	test_send_seq(&c, 1002 + 40, 10);
	test_send_seq(&c, 1002 + 500, 10);
	test_expect(test_flush_ack(&c) && sack_has(64, 1, 3) && sack_has(64, 40, 3)
		&& sack_has(64, 500, 3),
		"sack length %s: bits 1, 40 and 500 in one mask of 64 bytes, got %u", peer->name,
		(unsigned)test_sent[TEST_HEADER + 1]);
	test_send_seq(&c, 1001, 10);
	test_send_seq(&c, 1002, 10);
	// 1003 is read: ack_nr 1003, and 1042 and 1502 are 3 bits lower
	test_expect(test_flush_ack(&c) && test_ack_of(test_sent) == 1003 && sack_has(64, 37, 2)
		&& sack_has(64, 497, 2),
		"sack length %s: the bits follow ack_nr %u", peer->name, test_ack_of(test_sent));
	for (uint16_t seq = 1004; seq < 1002 + 40; seq++) test_send_seq(&c, seq, 10);
	// 1042 is read: only 1502 is held, 458 past ack_nr 1042 + 2
	test_expect(test_flush_ack(&c) && test_ack_of(test_sent) == 1042 && sack_has(60, 458, 1),
		"sack length %s: one packet left, a mask of 60 bytes, got %u", peer->name,
		(unsigned)test_sent[TEST_HEADER + 1]);
	utp_destroy(c.ctx);
}

// A keepalive acks one packet less than libutp has read, so its mask starts
// one packet earlier: a packet held at the far end of the reorder buffer is
// one bit further along, and still in it. The buffer has 16 slots at first,
// and the furthest packet reported is the last bit of the longest mask.
static void check_keepalive_sack(const struct test_peer *peer)
{
	// `past` the next packet expected, 1002
	static const struct { size_t past, len; } cases[] = { { 14, 4 }, { 991, 124 }, { 2015, 252 } };
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		size_t const past = cases[i].past, len = cases[i].len;
		struct test_conn c = test_accept(peer, ID, 1000);
		test_send_seq(&c, 1001, 10);
		test_send_seq(&c, (uint16_t)(1002 + past), 10);
		test_expect(test_flush_ack(&c) && test_ack_of(test_sent) == 1001
			&& sack_has(len, past - 1, 1),
			"keepalive %s: %zu is bit %zu past ack_nr 1001", peer->name, 1002 + past, past - 1);
		size_t const before = test_sent_count;
		test_now_ms += 29000;
		utp_check_timeouts(c.ctx);
		test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_STATE
			&& test_ack_of(test_sent) == 1000 && sack_has(len, past, 1),
			"keepalive %s: ack_nr 1000, and %zu is bit %zu of %zu bytes (%zu sent, ack_nr %u, %u bytes)", peer->name,
			1002 + past, past, len, test_sent_count - before, test_ack_of(test_sent),
			(unsigned)test_sent[TEST_HEADER + 1]);
		utp_destroy(c.ctx);
	}
}

// DATA arrives after 29 s without a send, and the timer runs before the
// application asks for the deferred ACKs: the ACK goes out in place of the
// keepalive, which would ack one packet less.
static void check_keepalive_with_ack_due(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, 1000);
	test_send_seq(&c, 1001, 10);
	(void)test_flush_ack(&c);
	test_now_ms += 29000;
	test_send_seq(&c, 1002, 10);
	size_t const before = test_sent_count;
	utp_check_timeouts(c.ctx);
	(void)test_flush_ack(&c);
	test_expect(test_sent_count == before + 1 && test_ack_of(test_sent) == 1002,
		"keepalive with an ACK due %s: %zu packets, ack_nr %u, want 1 packet with 1002", peer->name,
		test_sent_count - before, test_ack_of(test_sent));
	utp_destroy(c.ctx);
}

// The peer's DATA acks the packet in flight, which lets out the one Nagle held behind it. That one
// acks the DATA, so no STATE follows. It fits the peer's window, though a full packet does not.
static void check_held_packet_acks_data(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, 1000);
	test_send_seq(&c, 1001, 10);
	(void)utp_write(c.s, test_data, 100);
	c.peer_ack = test_seq_of(test_sent);
	(void)utp_write(c.s, test_data, 100);
	test_peer_window = 100;
	size_t const before = test_sent_count;
	test_send_seq(&c, 1002, 10);
	test_expect(!test_flush_ack(&c) && test_sent_count == before + 1
		&& test_type_of(test_sent) == TEST_ST_DATA && test_ack_of(test_sent) == 1002,
		"held packet %s: acks %u, want 1002 (%zu sent)", peer->name, test_ack_of(test_sent),
		test_sent_count - before);
	utp_destroy(c.ctx);
}

// libutp's own DATA carries ack_nr, so it replaces a scheduled ACK. Not while
// packets are held past a hole: DATA has no selective ACK, and without the
// STATE the peer would not learn which packets to resend.
static void check_sack_after_data(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, 1000);
	test_send_seq(&c, 1001, 10);
	size_t before = test_sent_count;
	test_expect(utp_write(c.s, test_data, 100) == 100 && test_sent_count == before + 1
		&& test_type_of(test_sent) == TEST_ST_DATA && test_ack_of(test_sent) == 1001,
		"sack after data %s: libutp's DATA acks 1001", peer->name);
	test_expect(!test_flush_ack(&c) && test_sent_count == before + 1,
		"sack after data %s: nothing held, so no STATE follows the DATA", peer->name);

	// 1003 arrives before 1002, and acks libutp's DATA
	c.peer_ack = test_seq_of(test_sent);
	test_send_seq(&c, 1003, 10);
	before = test_sent_count;
	test_expect(utp_write(c.s, test_data, 100) == 100 && test_sent_count == before + 1
		&& test_type_of(test_sent) == TEST_ST_DATA && test_ack_of(test_sent) == 1001 && test_sent[1] == 0,
		"sack after data %s: DATA with 1003 held has ack_nr 1001 and no selective ACK", peer->name);
	test_expect(test_flush_ack(&c) && test_sent_count == before + 2
		&& test_ack_of(test_sent) == 1001 && sack_has(4, 0, 1),
		"sack after data %s: the STATE with the selective ACK of 1003 still goes out", peer->name);

	// The same when a STATE from the peer makes libutp send: it acks the DATA
	// in flight, which lets out the one Nagle held behind it.
	uint16_t const in_flight = test_seq_of(test_sent_nth(before)->head);
	test_expect(utp_write(c.s, test_data, 100) == 100 && test_sent_count == before + 2,
		"sack after data %s: a second small DATA waits for the first's ACK", peer->name);
	test_send_seq(&c, 1004, 10);
	c.peer_seq = 1005;
	before = test_sent_count;
	test_conn_ack(&c, in_flight);
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_DATA,
		"sack after data %s: the peer's STATE lets the held DATA out", peer->name);
	test_expect(test_flush_ack(&c) && test_sent_count == before + 2 && sack_has(4, 0, 2)
		&& sack_has(4, 1, 2),
		"sack after data %s: the STATE with 1003 and 1004 follows it", peer->name);

	// The same after libutp's FIN: the peer still sends, and must learn what
	// arrived. 1005 acks the DATA in flight, or the FIN would wait behind it.
	c.peer_ack = test_seq_of(test_sent_nth(before)->head);
	test_send_seq(&c, 1005, 10);
	before = test_sent_count;
	utp_close(c.s);
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_FIN,
		"sack after data %s: libutp's FIN goes out", peer->name);
	test_expect(test_flush_ack(&c) && test_sent_count == before + 2 && sack_has(4, 2, 3),
		"sack after data %s: after libutp's FIN, the STATE with 1003 to 1005 (%zu sent)", peer->name,
		test_sent_count - before);
	utp_destroy(c.ctx);

	// And when the FIN waits behind DATA in flight.
	c = test_accept(peer, ID, 1000);
	test_send_seq(&c, 1001, 10);
	(void)test_flush_ack(&c);
	test_send_seq(&c, 1003, 10);
	before = test_sent_count;
	test_expect(utp_write(c.s, test_data, 100) == 100 && test_sent_count == before + 1
		&& test_type_of(test_sent) == TEST_ST_DATA,
		"sack after data %s: DATA with 1003 held, before the close", peer->name);
	utp_close(c.s);
	test_expect(test_flush_ack(&c) && test_sent_count == before + 2
		&& test_ack_of(test_sent) == 1001 && sack_has(4, 0, 1),
		"sack after data %s: a FIN waiting behind DATA, and the STATE with 1003 (%zu sent)", peer->name,
		test_sent_count - before);
	utp_destroy(c.ctx);
}

// Packets numbered past eof_pkt may arrive before the FIN does. Once ack_nr
// reaches eof_pkt, those packets are ignored and the ACK sent for the FIN
// carries no selective ACK, both before and after libutp's own utp_close().
static void check_data_past_eof_before_fin(const struct test_peer *peer)
{
	for (int closing = 0; closing < 2; closing++) {
		struct test_conn c = test_accept(peer, ID, 1000);
		test_send_seq(&c, 1001, 10);
		if (closing) {
			utp_close(c.s);
			test_expect(test_type_of(test_sent) == TEST_ST_FIN,
				"past eof %s (closing=1): libutp's FIN goes out", peer->name);
		}
		test_send_seq(&c, 1003, 10);
		size_t const before = test_sent_count;
		struct test_pkt fin = test_conn_pkt(&c, TEST_ST_FIN, 1002);
		test_receive_pkt(c.ctx, c.peer, &fin);
		test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_STATE
			&& test_ack_of(test_sent) == 1002 && test_sent[1] == 0,
			"past eof %s (closing=%d): FIN ACK has no selective ACK (sent %zu, ext %u)",
			peer->name, closing, test_sent_count - before, (unsigned)test_sent[1]);
		utp_destroy(c.ctx);
	}
}

static void check_duplicates(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, 1000);
	test_send_seq(&c, 1001, 10);
	(void)test_flush_ack(&c);
	test_send_seq(&c, 1001, 10);
	test_expect(test_read_len == 10, "duplicate %s: read once", peer->name);
	test_expect(test_flush_ack(&c) && test_ack_of(test_sent) == 1001,
		"duplicate %s: acked again", peer->name);

	test_send_seq(&c, 1003, 10);
	test_send_seq(&c, 1003, 10);
	test_send_seq(&c, 1002, 10);
	test_expect(read_in_order(1001, 1003), "duplicate %s: a held packet sent twice is read once", peer->name);
	utp_destroy(c.ctx);
}

// libutp holds packets up to 2047 ahead of the next one it expects.
static void check_far_ahead(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, 1000);
	test_send_seq(&c, 1001 + 2048, 10);
	test_expect(!test_flush_ack(&c), "far ahead %s: 2048 ahead is dropped unacked", peer->name);
	test_send_seq(&c, 1001 + 2047, 10);
	test_expect(test_flush_ack(&c) && test_sent[1] == 1,
		"far ahead %s: 2047 ahead is held", peer->name);
	utp_destroy(c.ctx);
}

// seq_nr and ack_nr wrap from 0xffff to 0, also in the selective ACK.
static void check_wrap(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, 0xfffd);
	test_send_seq(&c, 0xfffe, 10);
	test_send_seq(&c, 0x0000, 10);
	test_expect(test_flush_ack(&c) && test_ack_of(test_sent) == 0xfffe
		&& test_sack_of_sent(NULL) == 1,
		"wrap %s: ack_nr 0xfffe, 0x0000 selectively acked", peer->name);
	test_send_seq(&c, 0xffff, 10);
	test_send_seq(&c, 0x0001, 10);
	test_expect(read_in_order(0xfffe, 0x0001), "wrap %s: read across the wrap", peer->name);
	test_expect(test_flush_ack(&c) && test_ack_of(test_sent) == 0x0001,
		"wrap %s: ack_nr 0x0001", peer->name);
	utp_destroy(c.ctx);
}

// Before the connection is up, a packet whose ack_nr acks something libutp
// never sent, or is more than 3 behind the last packet it sent, is dropped.
static void check_ack_range(const struct test_peer *peer)
{
	static const struct { const char *what; int offset; int read; } cases[] = {
		{ "the last packet libutp sent", 0, 1 },
		{ "3 behind", -3, 1 },
		{ "4 behind", -4, 0 },
		{ "one past what libutp sent", 1, 0 },
		{ "far ahead", 1000, 0 },
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		struct test_conn c = test_accept(peer, ID, 1000);
		c.peer_ack = (uint16_t)(c.peer_ack + cases[i].offset);
		test_send_seq(&c, 1001, 10);
		test_expect((test_read_len == 10) == cases[i].read, "ack range %s: ack_nr %s: %s", peer->name,
			cases[i].what, cases[i].read ? "read" : "dropped");
		utp_destroy(c.ctx);
	}
}

static void check_all(const struct test_peer *peer)
{
	check_in_order(peer);
	check_out_of_order(peer);
	check_sack_length(peer);
	check_keepalive_sack(peer);
	check_keepalive_with_ack_due(peer);
	check_held_packet_acks_data(peer);
	check_sack_after_data(peer);
	check_data_past_eof_before_fin(peer);
	check_duplicates(peer);
	check_far_ahead(peer);
	check_wrap(peer);
	check_ack_range(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
