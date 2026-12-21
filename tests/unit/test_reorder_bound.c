/*
 * libutp's reorder buffer: payload bytes held while an earlier packet is
 * missing are bounded by max(2 * UTP_RCVBUF, 1023 * 1452) bytes: a window
 * SACKed and another in flight, or the 1023 out-of-order slots of inbuf at
 * Ethernet's 1452-byte uTP payload. Packets past the cap are dropped and the
 * ACK that answers them does not SACK them, so the peer resends them. Once the
 * socket is closed nothing more is read, so utp_close() frees held payloads and
 * packets arriving in CS_FIN_SENT keep only their sequence numbers.
 */
#include "utp_test.h"

#include <string.h>

#if defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define TEST_SANITIZER_HEAP 1
#endif
#endif
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define TEST_SANITIZER_HEAP 1
#endif

#if defined(TEST_SANITIZER_HEAP)
// <sanitizer/allocator_interface.h> declares it, but GCC does not install that header
size_t __sanitizer_get_current_allocated_bytes(void);
#elif defined(__APPLE__)
#include <malloc/malloc.h>
#elif defined(__GLIBC__)
#include <malloc.h>
#endif

enum {
	ID = 0x2000,
	SEQ = 1000,
	MAX_ETH_PAYLOAD = 1500 - 20 - 8 - 20, // Ethernet MTU less IPv4, UDP and uTP headers
	SMALL_RCVBUF = 60 * 1024,
	REORDER_CAP = 1023 * MAX_ETH_PAYLOAD, // the cap with SMALL_RCVBUF: 1,485,396 bytes
	BIG_PKT = 60000
};

// Bytes currently allocated on the heap, or -1 where the platform or an
// interposed allocator does not report them.
static long heap_in_use(void)
{
#if defined(TEST_SANITIZER_HEAP)
	return (long)__sanitizer_get_current_allocated_bytes();
#elif defined(__APPLE__)
	malloc_statistics_t st;
	malloc_zone_statistics(NULL, &st);
	return st.size_in_use > 0 ? (long)st.size_in_use : -1;
#elif defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 33))
	struct mallinfo2 mi = mallinfo2();
	size_t const used = mi.uordblks + mi.hblkhd;
	return used > 0 ? (long)used : -1;
#else
	return -1;
#endif
}

// Streaming read verifier: checks total bytes read and that each packet's bytes
// match 'a' + seq % 26 starting at SEQ + 1, without needing a multi-MiB buffer.
static size_t read_total;
static size_t read_pkt_len;
static int read_mismatch;
static int close_on_read_count;
static int read_callbacks;

static uint64 on_read_verify(utp_callback_arguments *a)
{
	read_callbacks++;
	if (read_pkt_len > 0) {
		for (size_t i = 0; i < a->len; i++) {
			uint16 const seq = (uint16)(SEQ + 1 + (read_total + i) / read_pkt_len);
			if (a->buf[i] != (byte)('a' + seq % 26)) read_mismatch = 1;
		}
	}
	read_total += a->len;
	if (close_on_read_count > 0 && read_callbacks == close_on_read_count) {
		utp_close(a->socket);
	}
	return 0;
}

static struct test_conn accept_verified(const struct test_peer *peer, size_t pkt_len)
{
	struct test_conn c = test_accept(peer, ID, SEQ);
	read_total = 0;
	read_pkt_len = pkt_len;
	read_mismatch = 0;
	close_on_read_count = 0;
	read_callbacks = 0;
	utp_set_callback(c.ctx, UTP_ON_READ, on_read_verify);
	return c;
}

// DATA numbered `seq`, of `len` bytes of 'a' + seq % 26.
static void send_seq(struct test_conn *c, uint16 seq, size_t len)
{
	static byte payload[BIG_PKT];
	memset(payload, 'a' + seq % 26, len);
	struct test_pkt p = test_conn_pkt(c, TEST_ST_DATA, seq);
	p.data = payload;
	p.len = len;
	test_receive_pkt(c->ctx, c->peer, &p);
}

// Send libutp's deferred ACK; returns whether there was one.
static int flush_ack(struct test_conn *c)
{
	size_t const before = test_sent_count;
	utp_issue_deferred_acks(c->ctx);
	return test_sent_count != before && test_type_of(test_sent) == TEST_ST_STATE;
}

// Pointer to the selective ACK bitmask of the last packet sent, or NULL.
// Writes the mask length in bytes to *len if len != NULL.
static const byte *sent_sack(size_t *len)
{
	if (len != NULL) *len = 0;
	if (test_sent[1] != 1 || test_sent_len < TEST_HEADER + 2) return NULL;
	size_t const n = test_sent[TEST_HEADER + 1];
	if (test_sent_len < TEST_HEADER + 2 + n) return NULL;
	if (len != NULL) *len = n;
	return test_sent + TEST_HEADER + 2;
}

// First 32 bits of the selective ACK of the last packet sent, or 0.
static uint32 sack_of_sent(size_t *len)
{
	size_t n;
	const byte *m = sent_sack(&n);
	if (len != NULL) *len = n;
	if (m == NULL || n < 4) return 0;
	return (uint32)m[0] | (uint32)m[1] << 8 | (uint32)m[2] << 16 | (uint32)m[3] << 24;
}

// Count total set bits in the selective ACK of the last packet sent.
static size_t sack_bit_count(size_t *len)
{
	size_t n;
	const byte *m = sent_sack(&n);
	if (len != NULL) *len = n;
	if (m == NULL) return 0;
	size_t set = 0;
	for (size_t i = 0; i < n * 8; i++) set += (m[i / 8] >> (i % 8)) & 1;
	return set;
}

// REORDER_CAP holds 24 packets of 60,000 bytes (1,440,000 bytes); the 25th would
// exceed the cap and is dropped without being SACKed. Filling the hole delivers the
// held packets in order, and resending the dropped ones delivers the rest.
static void check_bounded(const struct test_peer *peer)
{
	enum { HELD = REORDER_CAP / BIG_PKT, TOTAL = HELD + 6 };
	struct test_conn c = accept_verified(peer, BIG_PKT);
	utp_setsockopt(c.s, UTP_RCVBUF, SMALL_RCVBUF);

	for (uint16 seq = SEQ + 2; seq < (uint16)(SEQ + 2 + TOTAL); seq++) send_seq(&c, seq, BIG_PKT);
	int acked = flush_ack(&c);
	test_expect(acked && test_ack_of(test_sent) == SEQ,
		"bounded %s: ack_nr still %d", peer->name, SEQ);
	size_t sack_len;
	uint32 const expected_mask = (1u << HELD) - 1u;
	uint32 const mask = sack_of_sent(&sack_len);
	test_expect(sack_len == 4 && mask == expected_mask,
		"bounded %s: only %d packets SACKed (len %zu mask 0x%x, want 0x%x)",
		peer->name, HELD, sack_len, (unsigned)mask, (unsigned)expected_mask);

	// Fill the hole: SEQ + 1 plus the HELD buffered packets are delivered in order.
	send_seq(&c, SEQ + 1, BIG_PKT);
	test_expect(read_total == (size_t)(HELD + 1) * BIG_PKT && !read_mismatch,
		"bounded %s: 1001..%d read in order (%zu bytes, mismatch %d)",
		peer->name, SEQ + 1 + HELD, read_total, read_mismatch);
	acked = flush_ack(&c);
	test_expect(acked && test_ack_of(test_sent) == (uint16)(SEQ + 1 + HELD) && test_sent[1] == 0,
		"bounded %s: ack_nr %d with no SACK (%u, ext %u)",
		peer->name, SEQ + 1 + HELD, test_ack_of(test_sent), (unsigned)test_sent[1]);

	// The peer resends the dropped packets.
	for (uint16 seq = (uint16)(SEQ + 2 + HELD); seq < (uint16)(SEQ + 2 + TOTAL); seq++) send_seq(&c, seq, BIG_PKT);
	test_expect(read_total == (size_t)(TOTAL + 1) * BIG_PKT && !read_mismatch,
		"bounded %s: resent packets read (%zu bytes, mismatch %d)",
		peer->name, read_total, read_mismatch);
	acked = flush_ack(&c);
	test_expect(acked && test_ack_of(test_sent) == (uint16)(SEQ + 1 + TOTAL),
		"bounded %s: ack_nr %d (%u)", peer->name, SEQ + 1 + TOTAL, test_ack_of(test_sent));

	// The drain gave back the whole cap: as many packets fit behind a new hole.
	for (uint16 seq = SEQ + 3 + TOTAL; seq < (uint16)(SEQ + 3 + TOTAL + HELD); seq++) send_seq(&c, seq, BIG_PKT);
	acked = flush_ack(&c);
	test_expect(acked && sack_of_sent(NULL) == expected_mask,
		"bounded %s: %d packets SACKed again after the drain (0x%x)",
		peer->name, HELD, (unsigned)sack_of_sent(NULL));
	utp_destroy(c.ctx);
}

// Exact boundary: REORDER_CAP bytes fit, REORDER_CAP + 1 is dropped.
static void check_exact_cap(const struct test_peer *peer)
{
	enum { HELD = REORDER_CAP / BIG_PKT, REM = REORDER_CAP - HELD * BIG_PKT };
	struct test_conn c = accept_verified(peer, 0);
	utp_setsockopt(c.s, UTP_RCVBUF, SMALL_RCVBUF);

	for (uint16 seq = SEQ + 2; seq < (uint16)(SEQ + 2 + HELD); seq++) send_seq(&c, seq, BIG_PKT);
	(void)flush_ack(&c);

	// 1 byte over the cap is dropped and answered with an ACK without SACKing it.
	send_seq(&c, (uint16)(SEQ + 2 + HELD), REM + 1);
	int acked = flush_ack(&c);
	test_expect(acked && test_ack_of(test_sent) == SEQ && sack_of_sent(NULL) == ((1u << HELD) - 1u),
		"exact cap %s: 1 byte over cap dropped and acked", peer->name);

	// Exactly filling the remaining bytes succeeds and is SACKed.
	send_seq(&c, (uint16)(SEQ + 2 + HELD), REM);
	acked = flush_ack(&c);
	test_expect(acked && test_ack_of(test_sent) == SEQ && sack_of_sent(NULL) == ((1u << (HELD + 1)) - 1u),
		"exact cap %s: exact cap held and SACKed", peer->name);

	// A 1-byte packet past the full cap is dropped.
	send_seq(&c, (uint16)(SEQ + 3 + HELD), 1);
	acked = flush_ack(&c);
	test_expect(acked && test_ack_of(test_sent) == SEQ && sack_of_sent(NULL) == ((1u << (HELD + 1)) - 1u),
		"exact cap %s: 1 byte past full cap dropped", peer->name);

	send_seq(&c, SEQ + 1, 10);
	test_expect(read_total == 10 + REORDER_CAP, "exact cap %s: all %d held bytes delivered (%zu)",
		peer->name, REORDER_CAP, read_total);
	utp_destroy(c.ctx);
}

// A well-behaved Ethernet sender (1452-byte payload) fills all 1023 out-of-order
// slots without hitting the cap, even with a small UTP_RCVBUF.
static void check_ethernet_full_window(const struct test_peer *peer)
{
	struct test_conn c = accept_verified(peer, MAX_ETH_PAYLOAD);
	utp_setsockopt(c.s, UTP_RCVBUF, SMALL_RCVBUF);

	for (uint16 seq = SEQ + 2; seq <= SEQ + 1 + 1023; seq++) send_seq(&c, seq, MAX_ETH_PAYLOAD);
	int acked = flush_ack(&c);
	test_expect(acked && test_ack_of(test_sent) == SEQ,
		"ethernet %s: ack_nr still %d", peer->name, SEQ);
	size_t sack_len;
	size_t const sent_bits = sack_bit_count(&sack_len);
	test_expect(sack_len == 124 && sent_bits == 992,
		"ethernet %s: all 992 SACK bits set (len %zu, bits %zu)", peer->name, sack_len, sent_bits);

	send_seq(&c, SEQ + 1, MAX_ETH_PAYLOAD);
	test_expect(read_total == (size_t)1024 * MAX_ETH_PAYLOAD && !read_mismatch,
		"ethernet %s: all 1024 Ethernet packets read (%zu bytes, mismatch %d)",
		peer->name, read_total, read_mismatch);
	acked = flush_ack(&c);
	test_expect(acked && test_ack_of(test_sent) == SEQ + 1 + 1023 && test_sent[1] == 0,
		"ethernet %s: ack_nr %u with no SACK", peer->name, test_ack_of(test_sent));
	utp_destroy(c.ctx);
}

// A larger UTP_RCVBUF raises the cap to twice its size: a sender with one packet lost
// can have a window SACKed and another in flight.
static void check_large_rcvbuf(const struct test_peer *peer)
{
	enum { RCVBUF = 1024 * 1024, HELD = 2 * RCVBUF / BIG_PKT };
	struct test_conn c = accept_verified(peer, BIG_PKT);
	utp_setsockopt(c.s, UTP_RCVBUF, RCVBUF);

	for (uint16 seq = SEQ + 2; seq < (uint16)(SEQ + 2 + HELD + 4); seq++) send_seq(&c, seq, BIG_PKT);
	int const acked = flush_ack(&c);
	test_expect(acked && test_ack_of(test_sent) == SEQ,
		"large rcvbuf %s: ack_nr still %d", peer->name, SEQ);
	size_t const bits = sack_bit_count(NULL);
	test_expect(bits == HELD, "large rcvbuf %s: %d packets held and SACKed (got %zu)",
		peer->name, HELD, bits);

	send_seq(&c, SEQ + 1, BIG_PKT);
	test_expect(read_total == (size_t)(HELD + 1) * BIG_PKT && !read_mismatch,
		"large rcvbuf %s: %d packets read (%zu bytes)", peer->name, HELD + 1, read_total);
	utp_destroy(c.ctx);
}

// Destroying the context of an open socket frees what it holds.
static void check_destroy_frees_payload(const struct test_peer *peer)
{
	long const before = heap_in_use();
	struct test_conn c = test_accept(peer, ID, SEQ);
	for (uint16 seq = SEQ + 2; seq <= SEQ + 16; seq++) send_seq(&c, seq, BIG_PKT);
	utp_destroy(c.ctx);
	if (before >= 0) {
		long const kept = heap_in_use() - before;
		test_expect(kept < 64 * 1024, "destroy %s: held payloads freed (%ld bytes kept)", peer->name, kept);
	}
}

// The sequence numbers kept after utp_close() still advance ack_nr and SACKs.
static void check_close(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, SEQ);
	utp_setsockopt(c.s, UTP_RCVBUF, SMALL_RCVBUF);

	for (uint16 seq = SEQ + 2; seq <= SEQ + 16; seq++) send_seq(&c, seq, BIG_PKT);
	(void)flush_ack(&c);
	uint32 const before_mask = sack_of_sent(NULL);
	test_expect(before_mask == 0x7fff,
		"close %s: 1002..1016 held (selective ACK 0x%x)", peer->name, (unsigned)before_mask);

	long const held = heap_in_use();
	utp_close(c.s);
	long const closed = heap_in_use();
	// More bytes than the cap: none of them count toward it.
	for (uint16 seq = SEQ + 17; seq <= SEQ + 42; seq++) send_seq(&c, seq, BIG_PKT);
	long const after = heap_in_use();
	if (held >= 0) {
		test_expect(held - closed > 800000,
			"close %s: utp_close() frees held payloads (%ld bytes)", peer->name, held - closed);
		test_expect(after - closed < 64 * 1024,
			"close %s: packets after close add almost nothing (%ld bytes)", peer->name, after - closed);
	}

	int acked = flush_ack(&c);
	size_t const after_bits = sack_bit_count(NULL);
	test_expect(acked && test_ack_of(test_sent) == SEQ && after_bits == 41,
		"close %s: SACK still tracks 1002..1042 after close (%zu bits)", peer->name, after_bits);

	send_seq(&c, SEQ + 1, BIG_PKT);
	test_expect(test_read_len == 0, "close %s: nothing read once closed (%zu bytes)", peer->name, test_read_len);
	acked = flush_ack(&c);
	test_expect(acked && test_ack_of(test_sent) == SEQ + 42 && test_sent[1] == 0,
		"close %s: ack_nr 1042 with no SACK (%u)", peer->name, test_ack_of(test_sent));
	utp_destroy(c.ctx);
}

// Calling utp_close() from inside UTP_ON_READ while draining held packets frees
// the remaining payloads, also those past the next hole, and ack_nr still
// advances through all of them.
static void check_close_during_drain(const struct test_peer *peer)
{
	struct test_conn c = accept_verified(peer, BIG_PKT);
	close_on_read_count = 2; // close on delivery of the first buffered packet (SEQ + 2)

	// 1005 is missing too, so the drain stops there and the rest stay held
	for (uint16 seq = SEQ + 2; seq <= SEQ + 16; seq++) {
		if (seq != SEQ + 5) send_seq(&c, seq, BIG_PKT);
	}
	(void)flush_ack(&c);
	long const held = heap_in_use();

	send_seq(&c, SEQ + 1, BIG_PKT);
	long const closed = heap_in_use();
	test_expect(read_total == 2 * BIG_PKT && !read_mismatch,
		"close during drain %s: only 1001 and 1002 read before close (%zu bytes)", peer->name, read_total);
	if (held >= 0) {
		test_expect(held - closed > 800000,
			"close during drain %s: held payloads freed (%ld bytes)", peer->name, held - closed);
	}

	send_seq(&c, SEQ + 5, BIG_PKT);
	int const acked = flush_ack(&c);
	test_expect(read_total == 2 * BIG_PKT && acked && test_ack_of(test_sent) == SEQ + 16 && test_sent[1] == 0,
		"close during drain %s: ack_nr 1016 with no SACK (%u)", peer->name, test_ack_of(test_sent));
	utp_destroy(c.ctx);
}

// Held packets past eof_pkt are pruned as soon as ST_FIN arrives, freeing their
// payloads immediately and leaving room for pre-EOF out-of-order packets.
static void check_fin_prunes_trailing(const struct test_peer *peer)
{
	enum { HELD = REORDER_CAP / BIG_PKT };
	struct test_conn c = accept_verified(peer, 0);
	utp_setsockopt(c.s, UTP_RCVBUF, SMALL_RCVBUF);

	// Fill the cap with packets numbered past the future eof_pkt (SEQ + 3).
	for (uint16 seq = SEQ + 4; seq < (uint16)(SEQ + 4 + HELD); seq++) send_seq(&c, seq, BIG_PKT);
	long const held = heap_in_use();

	// Out-of-order FIN at SEQ + 3 prunes SEQ + 4.. immediately.
	struct test_pkt const fin = test_conn_pkt(&c, TEST_ST_FIN, SEQ + 3);
	test_receive_pkt(c.ctx, c.peer, &fin);
	long const after_fin = heap_in_use();
	int acked = flush_ack(&c);
	// Only SEQ + 3 (bit 1 past ack_nr SEQ) is held now.
	test_expect(acked && test_ack_of(test_sent) == SEQ && sack_of_sent(NULL) == 0x2u,
		"fin prune %s: trailing packets dropped from SACK (0x%x)", peer->name, (unsigned)sack_of_sent(NULL));
	if (held >= 0) {
		test_expect(held - after_fin > 1000000,
			"fin prune %s: trailing held payloads freed on FIN (%ld bytes)", peer->name, held - after_fin);
	}

	// Pre-EOF packet SEQ + 2 now fits despite the earlier trailing packets.
	send_seq(&c, SEQ + 2, BIG_PKT);
	acked = flush_ack(&c);
	test_expect(acked && test_ack_of(test_sent) == SEQ && sack_of_sent(NULL) == 0x3u,
		"fin prune %s: pre-EOF packet held and SACKed (0x%x)", peer->name, (unsigned)sack_of_sent(NULL));

	send_seq(&c, SEQ + 1, 10);
	test_expect(test_on_eof == 1 && read_total == 10 + BIG_PKT && test_ack_of(test_sent) == SEQ + 3
		&& test_sent[1] == 0,
		"fin prune %s: pre-EOF data read and EOF posted (%zu bytes)", peer->name, read_total);
	utp_destroy(c.ctx);
}

// Aborting a connection via ST_RESET frees held reorder payloads immediately.
static void check_reset_frees_payload(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, SEQ);
	for (uint16 seq = SEQ + 2; seq <= SEQ + 16; seq++) send_seq(&c, seq, BIG_PKT);
	long const held = heap_in_use();

	struct test_pkt const rst = test_conn_pkt(&c, TEST_ST_RESET, SEQ + 17);
	test_receive_pkt(c.ctx, c.peer, &rst);
	long const after_rst = heap_in_use();

	test_expect(test_error == UTP_ECONNRESET, "reset %s: UTP_ECONNRESET reported (%d)", peer->name, test_error);
	if (held >= 0) {
		test_expect(held - after_rst > 800000,
			"reset %s: abort frees held payloads (%ld bytes)", peer->name, held - after_rst);
	}
	utp_destroy(c.ctx);
}

static void check_all(const struct test_peer *peer)
{
	check_bounded(peer);
	check_exact_cap(peer);
	check_ethernet_full_window(peer);
	check_large_rcvbuf(peer);
	check_destroy_frees_payload(peer);
	check_close(peer);
	check_close_during_drain(peer);
	check_fin_prunes_trailing(peer);
	check_reset_frees_payload(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
