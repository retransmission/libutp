/*
 * A short write while an MTU probe is due never stalls waiting for UTP_STATE_WRITABLE:
 * probe sizing is independent of packet length, so a short piece fits whenever a full
 * packet does, and when a lone probe genuinely waits for the flight to drain,
 * UTP_STATE_WRITABLE fires once the flight empties (without premature wakeups).
 */
#include "utp_test.h"

enum { UDP_MTU = 1452, SHORT_WRITE = 100 };

// The window fits a padded UDP_MTU probe and three full packets after it, with less than
// a full packet to spare: a short piece goes out as the probe right away instead of
// waiting as a lone probe.
static void check_short_probe_window(const struct test_peer *peer)
{
	size_t const full = (size_t)test_family_floor(peer) - TEST_HEADER;
	struct test_conn c = test_connected(peer, UDP_MTU, 10, 1000);
	test_expect(utp_setsockopt(c.s, UTP_NODELAY, 1) == 0, "%s: enable UTP_NODELAY", peer->name);

	// Write three packets while max_window is below the probe window, then ACK two to grow
	// max_window past test_peer_window while one packet stays in flight.
	test_expect(utp_write(c.s, test_data, 3 * full) == (ssize_t)(3 * full),
		"%s: write three packets", peer->name);
	uint16_t const last = test_seq_of(test_sent);
	test_expect(test_dontfrag_count == 0, "%s: no probe sent yet (%zu)", peer->name,
		test_dontfrag_count);
	test_peer_window = (uint32_t)(3 * full + UDP_MTU - TEST_HEADER + (full - SHORT_WRITE) / 2);
	test_now_ms += 10;
	test_conn_ack(&c, (uint16_t)(last - 1));

	ssize_t const written = utp_write(c.s, test_data, SHORT_WRITE);
	test_expect(written == SHORT_WRITE && test_dontfrag_count == 1 && test_dontfrag_len == UDP_MTU,
		"%s: short piece probes right away (%zd written, %zu probes, %zu-byte probe)", peer->name,
		written, test_dontfrag_count, test_dontfrag_len);
	utp_destroy(c.ctx);
}

// When the peer window caps a bisected MTU target below floor + TEST_PROBE_PADDING_MIN,
// a short piece does not trigger a lone probe that a full packet cannot send.
static void check_small_gap_short_piece(const struct test_peer *peer)
{
	// Halving 34 past MTU_SEARCH_DONE_GAP (16) lands at 34 -> 17 -> 8 (< TEST_PROBE_PADDING_MIN)
	enum { BISECT_GAP = 34 };
	size_t const floor = (size_t)test_family_floor(peer);
	size_t const full = floor - TEST_HEADER;
	struct test_conn c = test_connected(peer, floor + BISECT_GAP, 10, 1000);
	test_expect(utp_write(c.s, test_data, 5) == 5, "%s: small gap write 5 bytes", peer->name);
	// Between bisected target (full + 8) and minimum probe (full + TEST_PROBE_PADDING_MIN)
	test_peer_window = (uint32_t)(full + TEST_PROBE_PADDING_MIN - 2);
	test_conn_ack(&c, c.peer_ack);

	ssize_t const written = utp_write(c.s, test_data, SHORT_WRITE);
	test_expect(written == SHORT_WRITE, "%s: small gap short piece is accepted (%zd written)",
		peer->name, written);
	utp_destroy(c.ctx);
}

// When a lone probe genuinely waits for the packet in flight to drain, timeout checks do
// not fire premature UTP_STATE_WRITABLE or bill app_limited_ms, and the draining ACK
// emits UTP_STATE_WRITABLE so the retry sends the probe.
static void check_lone_probe_writable(const struct test_peer *peer)
{
	size_t const full = (size_t)test_family_floor(peer) - TEST_HEADER;
	// 100 ms RTT puts TLP at 210 ms and RTO at 300 ms, past the two 100 ms timeout ticks below.
	struct test_conn c = test_connected(peer, UDP_MTU, 100, 1000);
	test_expect(utp_write(c.s, test_data, full) == (ssize_t)full, "%s: lone probe write one",
		peer->name);
	uint16_t const last = test_seq_of(test_sent);
	test_expect(test_dontfrag_count == 0, "%s: lone probe not sent on first packet (%zu)",
		peer->name, test_dontfrag_count);
	test_peer_window = UDP_MTU;
	test_conn_ack(&c, c.peer_ack);

	ssize_t const written = utp_write(c.s, test_data, SHORT_WRITE);
	test_expect(written == 0, "%s: lone probe short piece waits (%zd written)", peer->name,
		written);

	// Two timeout ticks verify both the initial limit and the limit left by the first tick.
	utp_socket_stats const *st = utp_get_stats(c.s);
	uint32_t const app_before = st->app_limited_ms;
	uint32_t const cwnd_before = st->cwnd_limited_ms;
	for (int i = 0; i < 2; i++) {
		test_now_ms += 100;
		utp_check_timeouts(c.ctx);
	}
	st = utp_get_stats(c.s);
	test_expect(test_on_writable == 0 && st->rexmit == 0,
		"%s: no premature UTP_STATE_WRITABLE or resend (%d, %u)", peer->name, test_on_writable,
		st->rexmit);
	test_expect(st->app_limited_ms == app_before && st->cwnd_limited_ms - cwnd_before == 200,
		"%s: lone probe wait billed to cwnd_limited_ms (cwnd +%u, app +%u)", peer->name,
		st->cwnd_limited_ms - cwnd_before, st->app_limited_ms - app_before);

	test_now_ms += 10;
	test_conn_ack(&c, last);
	test_expect(test_on_writable == 1, "%s: UTP_STATE_WRITABLE on the draining ACK (%d)",
		peer->name, test_on_writable);
	ssize_t const rest = utp_write(c.s, test_data, SHORT_WRITE);
	test_expect(rest == SHORT_WRITE && test_dontfrag_count == 1 && test_dontfrag_len == UDP_MTU,
		"%s: short piece goes out as lone probe (%zd written, %zu probes, %zu-byte probe)",
		peer->name, rest, test_dontfrag_count, test_dontfrag_len);
	utp_destroy(c.ctx);
}

static void check_family(const struct test_peer *peer)
{
	check_short_probe_window(peer);
	check_small_gap_short_piece(peer);
	check_lone_probe_writable(peer);
}

int main(void)
{
	return test_each_family(check_family);
}
