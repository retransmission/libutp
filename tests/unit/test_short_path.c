/*
 * The send window on a short path that keeps losing packets. A slow peer on
 * the same host or LAN drops what does not fit in its UDP receive buffer before
 * its queueing delay shows it. When it loses packets in windows in a row,
 * libutp caps the window at half of what was in flight, and raises the cap by
 * one packet per round trip; LEDBAT alone would grow it back by up to 3000
 * bytes per round trip. A single burst of losses, or a longer path, keeps
 * LEDBAT's growth, and so does a retransmit timeout with no data in flight: an
 * idle connection, or a SYN sent again.
 * max_window is read from libutp's log.
 */
#include <string.h>

#include "utp_test.h"

// BURST: packets lost at once; selective_ack() resends at most 4 per ACK
enum { MTU = 1452, PAYLOAD = MTU - TEST_HEADER, SYN_SEQ = 0x1001, ROUNDS = 20, BURST = 8 };
// SHORT_CAP: the least libutp caps a short path at; GROW_ROUNDS: round trips after an idle gap or a loss
enum { SHORT_CAP = 64 * 1024, GROW_ROUNDS = 40 };

// Fill the window; returns the packets sent and the first one's seq_nr in `first`.
static size_t fill(struct test_conn *c, uint16 *first)
{
	// a fill writes at most 64 KiB
	size_t sent = test_conn_fill(c, first);
	uint16 next;
	for (size_t n; (n = test_conn_fill(c, &next)) > 0;) sent += n;
	return sent;
}

// Fill the window, then `rtt_ms` later ack it one packet at a time, as a peer
// does; returns the packets sent.
static size_t round_trip(struct test_conn *c, uint64 rtt_ms)
{
	uint16 first;
	size_t const sent = fill(c, &first);
	test_now_ms += rtt_ms;
	for (size_t i = 0; i < sent; i++) test_conn_ack(c, (uint16)(first + i));
	return sent;
}

// Fill the window, then `rtt_ms` later lose BURST packets of it: the 32 after them are selectively
// acked, one per ACK, as a peer does, then all of it is acked. Returns the bytes that were in flight.
static long lose_burst(struct test_conn *c, uint64 rtt_ms)
{
	uint16 first;
	size_t const sent = fill(c, &first);
	test_now_ms += rtt_ms;
	for (int k = 1; k <= 32; k++)
		test_conn_sack(c, (uint16)(first - 1), (uint32)((((uint64)1 << k) - 1) << (BURST - 1)));
	for (size_t i = 0; i < sent; i++) test_conn_ack(c, (uint16)(first + i));
	return (long)(sent * PAYLOAD);
}

// Grow the window past 160 KiB on a path of `rtt_ms`, about 3000 bytes per round trip, then lose BURST
// packets in each of `losses` windows in a row (the 32 after them are selectively acked, one per ACK),
// then run ROUNDS round trips without loss. Returns max_window then; `flight` gets the bytes in flight at the first loss.
static long window_after_loss(const struct test_peer *peer, uint64 rtt_ms, int losses, long *flight)
{
	struct test_conn c = test_connected(peer, MTU, rtt_ms, SYN_SEQ);
	for (int i = 0; i < 100 && round_trip(&c, rtt_ms) * PAYLOAD < 160 * 1024; i++) {}

	for (int loss = 0; loss < losses; loss++) {
		long const sent = lose_burst(&c, rtt_ms);
		if (loss == 0) *flight = sent;
	}

	for (int i = 0; i < ROUNDS; i++) (void)round_trip(&c, rtt_ms);
	long const w = test_max_window;
	utp_destroy(c.ctx);
	return w;
}

// Let `ms` pass without sending, checking timeouts every 100 ms as a client does.
static void idle(utp_context *ctx, uint64 ms)
{
	for (uint64 t = 0; t < ms; t += 100) {
		test_now_ms += 100;
		utp_check_timeouts(ctx);
	}
}

// Bytes in flight in the last of `rounds` round trips of 1 ms without loss.
static long flight_after(struct test_conn *c, int rounds)
{
	size_t sent = 0;
	for (int i = 0; i < rounds; i++) sent = round_trip(c, 1);
	return (long)(sent * PAYLOAD);
}

// test_connected() on a 1 ms path, but the SYN-ACK comes `syn_ack_ms` after the SYN, with
// timeouts checked meanwhile.
static struct test_conn connected_after(const struct test_peer *peer, uint64 syn_ack_ms)
{
	struct test_conn c;
	memset(&c, 0, sizeof c);
	c.ctx = test_context(MTU);
	test_track(c.ctx);
	test_set_random(c.ctx, (uint16)(SYN_SEQ - 1));
	c.s = test_connect(c.ctx, peer);
	c.peer = peer;
	memcpy(c.syn, test_sent, sizeof c.syn);
	c.conn_id = test_conn_id_of(c.syn);
	c.peer_seq = 100;
	idle(c.ctx, syn_ack_ms - 1);
	test_now_ms += 1;
	test_conn_ack(&c, test_seq_of(c.syn));
	return c;
}

// Connect, the SYN-ACK `syn_ack_ms` after the SYN; grow for 10 round trips, lose one burst, then
// return the bytes in flight GROW_ROUNDS round trips later.
static long flight_after_early_loss(const struct test_peer *peer, uint64 syn_ack_ms)
{
	struct test_conn c = connected_after(peer, syn_ack_ms);
	(void)flight_after(&c, 10);
	(void)lose_burst(&c, 1);
	long const w = flight_after(&c, GROW_ROUNDS);
	utp_destroy(c.ctx);
	return w;
}

// A retransmit timeout with no data in flight is no loss event.
static void check_timeouts_without_data(const struct test_peer *peer)
{
	// a window capped at SHORT_CAP, grown by a packet per round trip
	long const capped = SHORT_CAP + (GROW_ROUNDS + 1L) * PAYLOAD;

	// grow past 160 KiB, ack all of it, then idle past the timeouts at +1 s, +3 s and +7 s
	struct test_conn c = test_connected(peer, MTU, 1, SYN_SEQ);
	long const before = flight_after(&c, 60);
	// a fill queues more than the window holds, and the ACKs let it out: ack that too
	test_conn_ack(&c, test_seq_of(test_sent));
	idle(c.ctx, 10000);
	long const after = flight_after(&c, GROW_ROUNDS);
	utp_destroy(c.ctx);
	test_expect(before >= 160 * 1024 && after > capped,
		"short path %s, idle 10 s: %ld in flight before, %ld after %d round trips", peer->name, before, after,
		(int)GROW_ROUNDS);

	// the SYN times out at +3 s and the SYN-ACK answers its second copy; that timeout is no loss
	// event, so a single burst of losses soon after must not count as the second one
	long const prompt = flight_after_early_loss(peer, 1);
	long const late = flight_after_early_loss(peer, 4000);
	test_expect(late == prompt,
		"short path %s, one early burst of losses: %ld in flight after a SYN sent twice, %ld after once",
		peer->name, late, prompt);
}

static void check_paths(const struct test_peer *peer)
{
	// the cap: half the first flight, plus a packet per round trip after the loss
	long const step = ROUNDS + 1L;
	long flight;
	long w;
	// a loopback round trip measures 0 ms
	for (uint64 rtt_ms = 0; rtt_ms < 2; rtt_ms++) {
		w = window_after_loss(peer, rtt_ms, 2, &flight);
		test_expect(flight >= 160 * 1024 && w <= flight / 2 + step * PAYLOAD,
			"short path %s, %d ms, losses in two windows: %ld in flight, window %ld after %d round trips",
			peer->name, (int)rtt_ms, flight, w, (int)ROUNDS);
	}

	w = window_after_loss(peer, 1, 1, &flight);
	test_expect(flight >= 160 * 1024 && w > flight / 2 + step * PAYLOAD,
		"short path %s, one burst of losses: %ld in flight, window %ld after %d round trips", peer->name, flight, w,
		(int)ROUNDS);

	w = window_after_loss(peer, 20, 2, &flight);
	test_expect(flight >= 160 * 1024 && w > flight / 2 + step * PAYLOAD,
		"long path %s, losses in two windows: %ld in flight, window %ld after %d round trips", peer->name,
		flight, w, (int)ROUNDS);
}

int main(void)
{
	(void)test_each_family(check_paths);
	return test_each_family(check_timeouts_without_data);
}
