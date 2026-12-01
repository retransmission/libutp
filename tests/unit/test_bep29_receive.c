/*
 * libutp as the receiver of BEP 29 DATA: packets are read in seq_nr order,
 * held while one before them is missing, read once however often they
 * arrive, and acked with STATE packets whose ack_nr is the last packet read
 * and whose selective ACK marks the ones held. seq_nr wraps at 16 bits.
 */
#include "utp_test.h"

#include <string.h>

enum { ID = 0x2000 };

// DATA numbered `seq`, of `len` bytes of 'a' + seq % 26.
static void send_seq(struct test_conn *c, uint16 seq, size_t len)
{
	static byte payload[256];
	memset(payload, 'a' + seq % 26, len);
	struct test_pkt p = test_conn_pkt(c, TEST_ST_DATA, seq);
	p.data = payload;
	p.len = len;
	test_receive_pkt(c->ctx, c->peer, &p);
}

// Whether test_read holds 10 bytes of each seq_nr from `first` to `last`.
static int read_in_order(uint16 first, uint16 last)
{
	size_t at = 0;
	for (uint16 seq = first;; seq++) {
		for (int i = 0; i < 10; i++, at++)
			if (at >= test_read_len || test_read[at] != 'a' + seq % 26) return 0;
		if (seq == last) break;
	}
	return at == test_read_len;
}

// Send libutp's deferred ACK; returns whether there was one.
static int flush_ack(struct test_conn *c)
{
	size_t const before = test_sent_count;
	utp_issue_deferred_acks(c->ctx);
	return test_sent_count != before && test_type_of(test_sent) == TEST_ST_STATE;
}

// The selective ACK of the last packet sent: its length and bits, or 0.
static uint32 sack_of_sent(size_t *len)
{
	*len = 0;
	if (test_sent[1] != 1 || test_sent_len < TEST_HEADER + 2) return 0;
	*len = test_sent[TEST_HEADER + 1];
	const byte *m = test_sent + TEST_HEADER + 2;
	return (uint32)m[0] | (uint32)m[1] << 8 | (uint32)m[2] << 16 | (uint32)m[3] << 24;
}

static void check_in_order(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, 1000);
	send_seq(&c, 1001, 10);
	send_seq(&c, 1002, 10);
	send_seq(&c, 1003, 10);
	test_expect(read_in_order(1001, 1003), "in order %s: all read (%zu bytes)", peer->name, test_read_len);
	size_t const before = test_sent_count;
	test_expect(flush_ack(&c) && test_sent_count == before + 1, "in order %s: one ACK for all three", peer->name);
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
	send_seq(&c, 1003, 10);
	send_seq(&c, 1004, 10);
	test_expect(test_read_len == 0, "out of order %s: held", peer->name);
	size_t len;
	test_expect(flush_ack(&c) && test_ack_of(test_sent) == 1000, "out of order %s: ack_nr still 1000", peer->name);
	uint32 const bits = sack_of_sent(&len);
	test_expect(len == 4 && bits == 0x6, "out of order %s: selective ACK of 1003, 1004: len %zu bits 0x%x",
		peer->name, len, (unsigned)bits);

	send_seq(&c, 1002, 10);
	test_expect(test_read_len == 0, "out of order %s: still held behind 1001", peer->name);
	(void)flush_ack(&c);
	test_expect(sack_of_sent(&len) == 0x7, "out of order %s: 1002 joins the selective ACK", peer->name);

	send_seq(&c, 1001, 10);
	test_expect(read_in_order(1001, 1004), "out of order %s: all read in order", peer->name);
	(void)flush_ack(&c);
	test_expect(test_ack_of(test_sent) == 1004 && test_sent[1] == 0, "out of order %s: ack_nr 1004, no selective ACK",
		peer->name);
	utp_destroy(c.ctx);
}

static void check_duplicates(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, 1000);
	send_seq(&c, 1001, 10);
	(void)flush_ack(&c);
	send_seq(&c, 1001, 10);
	test_expect(test_read_len == 10, "duplicate %s: read once", peer->name);
	test_expect(flush_ack(&c) && test_ack_of(test_sent) == 1001, "duplicate %s: acked again", peer->name);

	send_seq(&c, 1003, 10);
	send_seq(&c, 1003, 10);
	send_seq(&c, 1002, 10);
	test_expect(read_in_order(1001, 1003), "duplicate %s: a held packet sent twice is read once", peer->name);
	utp_destroy(c.ctx);
}

// libutp holds packets up to 1023 ahead of the next one it expects.
static void check_far_ahead(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, 1000);
	send_seq(&c, 1001 + 1024, 10);
	test_expect(!flush_ack(&c), "far ahead %s: 1024 ahead is dropped unacked", peer->name);
	send_seq(&c, 1001 + 1023, 10);
	test_expect(flush_ack(&c) && test_sent[1] == 1, "far ahead %s: 1023 ahead is held", peer->name);
	utp_destroy(c.ctx);
}

// seq_nr and ack_nr wrap from 0xffff to 0, also in the selective ACK.
static void check_wrap(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, 0xfffd);
	send_seq(&c, 0xfffe, 10);
	send_seq(&c, 0x0000, 10);
	size_t len;
	test_expect(flush_ack(&c) && test_ack_of(test_sent) == 0xfffe && sack_of_sent(&len) == 1,
		"wrap %s: ack_nr 0xfffe, 0x0000 selectively acked", peer->name);
	send_seq(&c, 0xffff, 10);
	send_seq(&c, 0x0001, 10);
	test_expect(read_in_order(0xfffe, 0x0001), "wrap %s: read across the wrap", peer->name);
	test_expect(flush_ack(&c) && test_ack_of(test_sent) == 0x0001, "wrap %s: ack_nr 0x0001", peer->name);
	utp_destroy(c.ctx);
}

// A packet whose ack_nr acks something libutp never sent, or is more than 3
// behind the last packet it sent, is dropped.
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
		c.peer_ack = (uint16)(c.peer_ack + cases[i].offset);
		send_seq(&c, 1001, 10);
		test_expect((test_read_len == 10) == cases[i].read, "ack range %s: ack_nr %s: %s", peer->name,
			cases[i].what, cases[i].read ? "read" : "dropped");
		utp_destroy(c.ctx);
	}
}

static void check_all(const struct test_peer *peer)
{
	check_in_order(peer);
	check_out_of_order(peer);
	check_duplicates(peer);
	check_far_ahead(peer);
	check_wrap(peer);
	check_ack_range(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
