/*
 * BEP 29's congestion control (LEDBAT) and flow control, from libutp as the
 * sender. The window (max_window) grows while the delay the peer measures
 * stays below the target (100 ms, or UTP_TARGET_DELAY) and shrinks above it;
 * a lost packet halves it. The bytes in flight never exceed the window the
 * peer advertises; a window of 0 stops the sender for 15 s.
 *
 * The peer reports its measured delay as the timestamp difference of its
 * ACKs; libutp takes the lowest it has seen as the base delay, and the delay
 * above that as its own. max_window is read from libutp's log.
 */
#include "utp_test.h"

enum { MTU = 576, PAYLOAD = MTU - TEST_HEADER, SYN_SEQ = 0x1001 };

// Fill the window, and `rtt_ms` later ack all of it with a timestamp
// difference of `delay_us`; returns max_window after the ACK.
static long round_trip(struct test_conn *c, uint64 rtt_ms, uint32 delay_us)
{
	uint16 first;
	(void)test_conn_fill(c, &first);
	test_now_ms += rtt_ms;
	c->peer_ack = test_seq_of(test_sent);
	struct test_pkt p = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	p.reply_micro = delay_us;
	test_receive_pkt(c->ctx, c->peer, &p);
	return test_max_window;
}

static void check_below_target(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	long prev = round_trip(&c, 10, 1000);
	int grew = 1;
	for (int i = 0; i < 6; i++) {
		long const w = round_trip(&c, 10, 1000);
		if (w <= prev) grew = 0;
		prev = w;
	}
	test_expect(grew && prev > 4 * PAYLOAD, "below target %s: the window grows every round trip, to %ld",
		peer->name, prev);
	utp_destroy(c.ctx);
}

// A base delay of 1 ms, then 150 ms above it: 50 ms over the target.
static void check_above_target(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	for (int i = 0; i < 5; i++) (void)round_trip(&c, 10, 1000);
	// libutp's delay is the lowest of its last 3 samples: the window shrinks
	// from the third round trip on
	long w = 0;
	for (int i = 0; i < 3; i++) w = round_trip(&c, 300, 151000);
	long const before = w;
	int shrank = 1;
	for (int i = 0; i < 3; i++) {
		long const prev = w;
		w = round_trip(&c, 300, 151000);
		if (w >= prev) shrank = 0;
	}
	test_expect(shrank, "above target %s: the window shrinks every round trip, %ld to %ld", peer->name, before, w);
	utp_destroy(c.ctx);
}

// A delay of 50 ms grows the window under the default target of 100 ms, and
// shrinks it under a UTP_TARGET_DELAY of 20 ms. libutp's delay is the lowest of
// its last 3 samples, so the window is compared from the third 50 ms round trip
// on: before that, slow start still doubles it.
static void check_target_option(const struct test_peer *peer)
{
	for (int lower = 0; lower < 2; lower++) {
		struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
		if (lower) utp_setsockopt(c.s, UTP_TARGET_DELAY, 20000);
		long w = 0;
		for (int i = 0; i < 5; i++) w = round_trip(&c, 10, 1000);
		for (int i = 0; i < 3; i++) w = round_trip(&c, 100, 51000);
		long const before = w;
		for (int i = 0; i < 6; i++) w = round_trip(&c, 100, 51000);
		test_expect(lower ? w < before : w > before, "target %s: 50 ms delay, %s target: window %ld to %ld",
			peer->name, lower ? "20 ms" : "default", before, w);
		utp_destroy(c.ctx);
	}
}

// However large max_window grows, the peer's window caps the bytes in flight.
static void check_peer_window(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	test_conn_grow(&c, 5);
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.window = 3000;
	test_receive_pkt(c.ctx, c.peer, &p);
	uint16 first;
	size_t const n = test_conn_fill(&c, &first);
	test_expect(n == 3000 / PAYLOAD && test_max_window > 3000,
		"peer window %s: max_window %ld, but %zu packets fit in 3000 bytes", peer->name, test_max_window, n);
	utp_destroy(c.ctx);
}

// A window of 0 stops the sender; after 15 s libutp sends again, as if the
// peer's window were one packet.
static void check_zero_window(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.window = 0;
	test_receive_pkt(c.ctx, c.peer, &p);
	uint64 const closed = test_now_ms;
	size_t const before = test_sent_count;
	test_expect(utp_write(c.s, test_data, 100) == 0 && test_sent_count == before,
		"zero window %s: nothing is sent", peer->name);
	int const writable = test_on_writable;
	while (test_on_writable == writable && test_now_ms < closed + 20000) {
		test_now_ms += 500;
		utp_check_timeouts(c.ctx);
	}
	test_expect(test_now_ms - closed == 15000 && test_sent_count == before,
		"zero window %s: writable again after %u ms (want 15000)", peer->name, (unsigned)(test_now_ms - closed));
	test_expect(utp_write(c.s, test_data, 100) == 100 && test_type_of(test_sent) == TEST_ST_DATA,
		"zero window %s: then sends", peer->name);
	utp_destroy(c.ctx);
}

// A packet lost (three selectively acked past it) halves the window; the
// next ACK grows it by at most 3000 bytes.
static void check_loss(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	test_conn_grow(&c, 8);
	uint16 first;
	(void)test_conn_fill(&c, &first);
	test_now_ms += 10;
	test_conn_sack(&c, (uint16)(first - 1), 0x7);
	long const before = test_max_window;
	test_expect(test_seq_of(test_sent) == first, "loss %s: %u is resent", peer->name, first);
	test_now_ms += 10;
	test_conn_ack(&c, (uint16)(c.peer_ack + 1));
	test_expect(test_max_window <= before / 2 + 3000, "loss %s: window %ld to %ld (at most %ld)", peer->name,
		before, test_max_window, before / 2 + 3000);
	utp_destroy(c.ctx);
}

static void check_all(const struct test_peer *peer)
{
	check_below_target(peer);
	check_above_target(peer);
	check_target_option(peer);
	check_peer_window(peer);
	check_zero_window(peer);
	check_loss(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
