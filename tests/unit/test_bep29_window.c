/*
 * BEP 29's congestion control (LEDBAT) and flow control, from libutp as the
 * sender. The window (max_window) grows while the delay the peer measures
 * stays below the target (100 ms, or UTP_TARGET_DELAY) and shrinks above it;
 * a lost packet halves it. The bytes in flight never exceed the window the
 * peer advertises.
 *
 * The peer reports its measured delay as the timestamp difference of its
 * ACKs; libutp takes the lowest it has seen as the base delay, and the delay
 * above that as its own. max_window is read from libutp's log.
 */
#include <stdio.h>
#include <string.h>

#include "utp_test.h"

enum { MTU = 576, PAYLOAD = MTU - TEST_HEADER, SYN_SEQ = 0x1001 };

static void check_below_target(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	long prev = test_conn_round_trip(&c, 10, 1000);
	int grew = 1;
	for (int i = 0; i < 6; i++) {
		long const w = test_conn_round_trip(&c, 10, 1000);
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
	test_conn_grow(&c, 5);
	// libutp's delay is the lowest of its last 3 samples: the window shrinks
	// from the third round trip on
	long w = 0;
	for (int i = 0; i < 3; i++) w = test_conn_round_trip(&c, 300, 151000);
	long const before = w;
	int shrank = 1;
	for (int i = 0; i < 3; i++) {
		long const prev = w;
		w = test_conn_round_trip(&c, 300, 151000);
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
		for (int i = 0; i < 5; i++) w = test_conn_round_trip(&c, 10, 1000);
		for (int i = 0; i < 3; i++) w = test_conn_round_trip(&c, 100, 51000);
		long const before = w;
		for (int i = 0; i < 6; i++) w = test_conn_round_trip(&c, 100, 51000);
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
	uint16_t first;
	size_t const n = test_conn_fill(&c, &first);
	test_expect(n == 3000 / PAYLOAD && test_max_window > 3000,
		"peer window %s: max_window %ld, but %zu packets fit in 3000 bytes", peer->name, test_max_window, n);
	utp_destroy(c.ctx);
}

// The peer acks everything sent, with a window of `window` bytes.
static void ack_with_window(struct test_conn *c, uint32_t window)
{
	test_peer_window = window;
	test_conn_ack(c, test_seq_of(test_sent));
}

// Whether `ms` is `want`, or up to one interval of utp_check_timeouts() (100 ms) later
static int on_time(uint64_t ms, uint64_t want) { return ms >= want && ms <= want + 100; }

// The RTO of these connections, and the longest wait between two window probes, in ms
enum { RTO = 250, MAX_DELAY = 15000 };
// The RTO before the first round trip sample, in ms
enum { INITIAL_RTO = 1000 };

// Behind a peer window too small for a full packet, nothing goes out for `delay` ms.
// Then the socket is writable, and exactly one packet goes out, of `probe` bytes.
static void expect_window_probe(struct test_conn *c, const char *what, uint64_t delay, size_t probe)
{
	uint64_t const start = test_now_ms;
	size_t const before = test_sent_count;
	test_expect(utp_write(c->s, test_data, sizeof test_data) == 0 && test_sent_count == before,
		"%s: nothing is sent", what);
	int const writable = test_on_writable;
	while (test_on_writable == writable && test_now_ms < start + 20000) {
		test_now_ms += 50;
		utp_check_timeouts(c->ctx);
	}
	test_expect(on_time(test_now_ms - start, delay) && test_sent_count == before,
		"%s: writable again after %u ms (want %u)", what, (unsigned)(test_now_ms - start), (unsigned)delay);
	long const written = (long)utp_write(c->s, test_data, sizeof test_data);
	test_expect(written == (long)probe && test_sent_count == before + 1
		&& test_type_of(test_sent) == TEST_ST_DATA && test_sent_len == TEST_HEADER + probe,
		"%s: then %ld bytes are written (want %zu), in %zu packets", what, written, probe,
		test_sent_count - before);
}

// A connection whose full packets have the size of the UDP MTU `mtu`. The peer
// has acked data, so it is not half open.
static struct test_conn connected_at_mtu(const struct test_peer *peer, uint64_t mtu)
{
	struct test_conn c = test_connected(peer, mtu, 10, SYN_SEQ);
	if (mtu != MTU) (void)test_write_until_probe(&c, sizeof test_data, 1);
	else (void)utp_write(c.s, test_data, 1);
	test_conn_ack(&c, test_seq_of(test_sent));
	return c;
}

static void expect_full_packets(struct test_conn *c, const char *what, size_t mtu)
{
	(void)utp_write(c->s, test_data, sizeof test_data);
	test_expect(test_sent_len == mtu, "%s: full packets once it opens (%zu)", what, test_sent_len);
}

static uint64_t const mtus[] = { MTU, 1472 };

// One RTO after each ACK, a window too small for a full packet lets out what fits
// it. Then an open window lets full packets out again.
static void check_window_probe(const struct test_peer *peer)
{
	static uint32_t const windows[] = { 1, 100, MTU - TEST_HEADER - 1 };
	for (size_t m = 0; m < 2; m++) {
		for (size_t w = 0; w < sizeof windows / sizeof windows[0]; w++) {
			struct test_conn c = connected_at_mtu(peer, mtus[m]);
			char what[80];
			snprintf(what, sizeof what, "window %u at MTU %u, %s", (unsigned)windows[w],
				(unsigned)mtus[m], peer->name);
			for (int i = 0; i < 2; i++) {
				ack_with_window(&c, windows[w]);
				expect_window_probe(&c, what, RTO, windows[w]);
			}
			ack_with_window(&c, 1 << 20);
			expect_full_packets(&c, what, (size_t)mtus[m]);
			utp_destroy(c.ctx);
		}
	}
}

// Run the timers until libutp sends a packet or reports an error, for at most
// 60 s. Returns the time that took, in ms.
static uint64_t wait_for_packet(struct test_conn *c)
{
	uint64_t const start = test_now_ms;
	size_t const before = test_sent_count;
	while (test_sent_count == before && test_error == -1 && test_now_ms < start + 60000) {
		test_now_ms += 50;
		utp_check_timeouts(c->ctx);
	}
	return test_now_ms - start;
}

// Whether the last two packets sent are a probe of a window of 0: an ACK, and a
// copy of `acked`, the last packet the peer acked, with one byte of payload and
// the connection id, the window and the ack_nr of the ACK.
static int is_zero_window_probe(uint16_t acked)
{
	const uint8_t *const ack = test_sent_nth(test_sent_count - 2)->head;
	return test_type_of(ack) == TEST_ST_STATE
		&& test_type_of(test_sent) == TEST_ST_DATA && test_seq_of(test_sent) == acked
		&& test_sent_len == TEST_HEADER + 1
		&& test_conn_id_of(test_sent) == test_conn_id_of(ack)
		&& test_wnd_size_of(test_sent) == test_wnd_size_of(ack)
		&& test_ack_of(test_sent) == test_ack_of(ack);
}

// How long the first probes of a window of 0 wait, in ms, while the peer answers each
static uint64_t const delays[] = { RTO, 500, 1000, 2000, 4000, 8000, MAX_DELAY, MAX_DELAY };
enum { DELAYS = sizeof delays / sizeof delays[0] };

// A peer that does not read keeps its window at 0. Probes ask for the window,
// less and less often down to every 15 s, no new data goes out, and the
// connection stays open as long as the peer answers.
static void check_zero_window(const struct test_peer *peer)
{
	for (size_t m = 0; m < 2; m++) {
		struct test_conn c = connected_at_mtu(peer, mtus[m]);
		char what[80];
		snprintf(what, sizeof what, "zero window at MTU %u, %s", (unsigned)mtus[m], peer->name);
		uint16_t const acked = test_seq_of(test_sent);
		ack_with_window(&c, 0);
		for (int i = 0; i < DELAYS; i++) {
			size_t const before = test_sent_count;
			test_expect(utp_write(c.s, test_data, sizeof test_data) == 0 && test_sent_count == before,
				"%s: nothing is sent", what);
			uint64_t const waited = wait_for_packet(&c);
			test_expect(on_time(waited, delays[i]) && test_sent_count == before + 2
				&& is_zero_window_probe(acked), "%s: a probe of %zu bytes after %u ms (want %u)",
				what, test_sent_len, (unsigned)waited, (unsigned)delays[i]);
			test_conn_ack(&c, acked);
		}
		ack_with_window(&c, 1 << 20);
		expect_full_packets(&c, what, (size_t)mtus[m]);
		test_expect(test_error == -1, "%s: no error (%d)", what, test_error);
		utp_destroy(c.ctx);
	}
}

// An ACK of a packet, or a window with room for a full one, starts the backoff of
// the probes over. The peer's window is 0 again right after.
static void check_zero_window_backoff_reset(const struct test_peer *peer)
{
	for (int data = 0; data < 2; data++) {
		struct test_conn c = connected_at_mtu(peer, MTU);
		uint16_t acked = test_seq_of(test_sent);
		for (int round = 0; round < 3; round++) {
			ack_with_window(&c, 0);
			(void)utp_write(c.s, test_data, sizeof test_data);
			for (int i = 0; i < 4; i++) {
				uint64_t const waited = wait_for_packet(&c);
				test_expect(on_time(waited, delays[i]) && is_zero_window_probe(acked),
					"backoff %s: round %d, probe %d after %u ms (want %u)", peer->name, round, i,
					(unsigned)waited, (unsigned)delays[i]);
				test_conn_ack(&c, acked);
			}
			// room for a full packet, but nothing is written before it closes; or a small packet
			test_peer_window = data ? 100 : 1 << 20;
			test_conn_ack(&c, acked);
			if (!data) continue;
			while (utp_write(c.s, test_data, sizeof test_data) == 0) {
				test_now_ms += 50;
				utp_check_timeouts(c.ctx);
			}
			acked = test_seq_of(test_sent);
		}
		utp_destroy(c.ctx);
	}
}

// Ten minutes behind a window of 0: few probes, and the connection stays open.
static void check_zero_window_long(const struct test_peer *peer)
{
	struct test_conn c = connected_at_mtu(peer, MTU);
	uint16_t const acked = test_seq_of(test_sent);
	ack_with_window(&c, 0);
	(void)utp_write(c.s, test_data, sizeof test_data);
	unsigned probes = 0;
	for (uint64_t const start = test_now_ms; test_now_ms < start + 600000 && test_error == -1; probes++) {
		(void)wait_for_packet(&c);
		test_conn_ack(&c, acked);
	}
	test_expect(probes >= 40 && probes <= 46 && test_error == -1,
		"long zero window %s: %u probes in 10 minutes, error %d", peer->name, probes, test_error);
	utp_destroy(c.ctx);
}

// A probe that gets no answer goes out again with the backoff of the RTO. None
// for 31 s ends the connection.
static void check_zero_window_no_answer(const struct test_peer *peer)
{
	struct test_conn c = connected_at_mtu(peer, MTU);
	uint16_t const acked = test_seq_of(test_sent);
	ack_with_window(&c, 0);
	(void)utp_write(c.s, test_data, sizeof test_data);
	static uint64_t const lost[] = { RTO, RTO, 500, 1000 };
	for (size_t i = 0; i < sizeof lost / sizeof lost[0]; i++) {
		uint64_t const waited = wait_for_packet(&c);
		test_expect(on_time(waited, lost[i]) && is_zero_window_probe(acked),
			"no answer %s: probe %zu after %u ms (want %u)", peer->name, i, (unsigned)waited,
			(unsigned)lost[i]);
	}
	test_conn_ack(&c, acked);
	uint64_t const waited = wait_for_packet(&c);
	test_expect(on_time(waited, 500), "no answer %s: %u ms after an answer (want 500)",
		peer->name, (unsigned)waited);

	uint64_t const first = test_now_ms;
	size_t const before = test_sent_count;
	while (test_error == -1 && test_now_ms < first + 60000) (void)wait_for_packet(&c);
	test_expect(test_error == UTP_ETIMEDOUT
		&& test_now_ms - first >= 31000 && test_now_ms - first <= 33000,
		"no answer %s: error %d after %u ms and %zu more probes", peer->name, test_error,
		(unsigned)(test_now_ms - first), test_sent_count - before);
	utp_destroy(c.ctx);
}

// With no write waiting, nothing asks for the window. A write after a long
// silence does, and the silence does not count against the peer.
static void check_zero_window_idle(const struct test_peer *peer)
{
	struct test_conn c = connected_at_mtu(peer, MTU);
	uint16_t const acked = test_seq_of(test_sent);
	ack_with_window(&c, 0);
	size_t probes = 0;
	for (uint64_t const start = test_now_ms; test_now_ms < start + 100000;) {
		(void)wait_for_packet(&c);
		probes += is_zero_window_probe(acked);
	}
	test_expect(probes == 0, "idle %s: no probe without a write (%zu)", peer->name, probes);
	(void)utp_write(c.s, test_data, sizeof test_data);
	uint64_t const waited = wait_for_packet(&c);
	test_expect(waited <= 100 && is_zero_window_probe(acked) && test_error == -1,
		"idle %s: a write asks for the window after %u ms, error %d", peer->name,
		(unsigned)waited, test_error);
	utp_destroy(c.ctx);
}

// The peer accepts a connection with a window of 0. It is half open until data
// arrives, so the first probe is one new byte, after 15 s, and later ones are not.
static void check_zero_window_half_open(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 10, SYN_SEQ);
	ack_with_window(&c, 0);
	expect_window_probe(&c, peer->name, MAX_DELAY, 1);
	uint16_t const first = test_seq_of(test_sent);
	ack_with_window(&c, 0);
	(void)utp_write(c.s, test_data, sizeof test_data);
	uint64_t const waited = wait_for_packet(&c);
	test_expect(first == SYN_SEQ + 1 && on_time(waited, RTO) && is_zero_window_probe(first),
		"half open %s: after packet %u, a probe after %u ms", peer->name, first, (unsigned)waited);
	utp_destroy(c.ctx);
}

// The peer connected, so it is not half open: no new byte goes past its window,
// although we have sent it no data.
static void check_zero_window_accepted(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, 77, 500);
	uint16_t const first = test_seq_of(c.syn);
	test_peer_window = 0;
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq++);
	p.data = test_data;
	p.len = 1;
	test_receive_pkt(c.ctx, c.peer, &p);
	utp_issue_deferred_acks(c.ctx);
	(void)utp_write(c.s, test_data, sizeof test_data);
	uint64_t const waited = wait_for_packet(&c);
	test_expect(on_time(waited, INITIAL_RTO) && is_zero_window_probe((uint16_t)(first - 1)),
		"accepted %s: a probe after %u ms", peer->name, (unsigned)waited);
	utp_destroy(c.ctx);
}

// We connected, and the peer sends data before we do: it is not half open.
static void check_zero_window_peer_sends_first(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 10, SYN_SEQ);
	test_peer_window = 0;
	test_send_seq(&c, c.peer_seq++, 1);
	utp_issue_deferred_acks(c.ctx);
	(void)utp_write(c.s, test_data, sizeof test_data);
	uint64_t const waited = wait_for_packet(&c);
	test_expect(on_time(waited, RTO) && is_zero_window_probe(SYN_SEQ),
		"peer sends first %s: a probe after %u ms", peer->name, (unsigned)waited);
	utp_destroy(c.ctx);
}

// The application's clock is a 32-bit counter that wraps while the window is 0.
static void check_window_probe_clock_wrap(const struct test_peer *peer)
{
	struct test_conn c = connected_at_mtu(peer, MTU);
	uint16_t const acked = test_seq_of(test_sent);
	test_now_ms = 0xffffff00;
	ack_with_window(&c, 0);
	(void)utp_write(c.s, test_data, sizeof test_data);
	test_now_ms = (uint32_t)(test_now_ms + RTO);
	size_t const before = test_sent_count;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before + 2 && is_zero_window_probe(acked),
		"clock wrap %s: a window probe goes out one RTO later", peer->name);
	utp_destroy(c.ctx);
}

// The peer's window stays small while it sends data, more often than once per RTO.
static void check_window_probe_peer_sends(const struct test_peer *peer)
{
	enum { WINDOW = 100 };
	struct test_conn c = connected_at_mtu(peer, MTU);
	ack_with_window(&c, WINDOW);
	for (int i = 0; i < 3; i++) {
		uint64_t const start = test_now_ms;
		while (utp_write(c.s, test_data, sizeof test_data) == 0 && test_now_ms < start + 60000) {
			test_now_ms += 100;
			struct test_pkt p = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq++);
			p.data = test_data;
			p.len = 1;
			test_receive_pkt(c.ctx, c.peer, &p);
			utp_check_timeouts(c.ctx);
		}
		test_expect(on_time(test_now_ms - start, RTO) && test_sent_len == TEST_HEADER + WINDOW,
			"peer sends %s: a packet of %zu bytes after %u ms (want %u)", peer->name,
			test_sent_len, (unsigned)(test_now_ms - start), (unsigned)RTO);
		ack_with_window(&c, WINDOW);
	}
	utp_destroy(c.ctx);
}

// The window fits a full packet when its ACK arrives, but that ACK also acks an
// MTU probe, which raises the packet size above it.
static void check_window_below_new_packet_size(const struct test_peer *peer)
{
	enum { WINDOW = 1300 };
	struct test_conn c = test_connected(peer, 1472, 10, SYN_SEQ);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	ack_with_window(&c, WINDOW);
	expect_window_probe(&c, peer->name, RTO, WINDOW);
	utp_destroy(c.ctx);
}

// Small writes behind a window smaller than a packet: it takes what fits, and
// counts the bytes that wait to go out, as they join one packet.
static void check_small_window_small_writes(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 10, SYN_SEQ);
	ack_with_window(&c, 100);
	size_t const before = test_sent_count;
	test_expect(utp_write(c.s, test_data, 60) == 60 && utp_write(c.s, test_data, 40) == 40
		&& test_sent_count == before && utp_write(c.s, test_data, 1) == 0,
		"small writes %s: a packet that waits grows to the window", peer->name);
	(void)wait_for_packet(&c);
	test_expect(test_type_of(test_sent) == TEST_ST_DATA && test_sent_len == TEST_HEADER + 100,
		"small writes %s: it goes out (%zu)", peer->name, test_sent_len);

	ack_with_window(&c, 100);
	test_now_ms += RTO;
	utp_check_timeouts(c.ctx);
	test_expect(utp_write(c.s, test_data, 60) == 60 && test_sent_len == TEST_HEADER + 60
		&& utp_write(c.s, test_data, 40) == 40 && utp_write(c.s, test_data, 1) == 0,
		"small writes %s: the window counts a packet in flight and one that waits", peer->name);
	utp_destroy(c.ctx);
}

// A window that is small from the peer's first data on. That data acks nothing:
// a peer does not ack a SYN-ACK. Past 2^31 ms on the clock, a timer that never
// started, at 0, looks far from due.
static void check_small_window_accepted(const struct test_peer *peer)
{
	static uint64_t const clocks[] = { 2000, 0x90000000 };
	for (size_t i = 0; i < sizeof clocks / sizeof clocks[0]; i++) {
		struct test_conn c = test_accept(peer, 77, 500);
		test_now_ms = clocks[i];
		test_peer_window = 100;
		struct test_pkt p = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq++);
		p.data = test_data;
		p.len = 1;
		test_receive_pkt(c.ctx, c.peer, &p);
		// else the timers send this ACK while the probe is awaited
		(void)test_flush_ack(&c);
		char what[80];
		snprintf(what, sizeof what, "accepted at %llu ms, %s", (unsigned long long)clocks[i], peer->name);
		expect_window_probe(&c, what, INITIAL_RTO, 100);
		utp_destroy(c.ctx);
	}
}

static utp_socket *close_on_ack;

static void on_sendto_close(utp_callback_arguments *a)
{
	if (close_on_ack == NULL || test_type_of(a->buf) != TEST_ST_STATE) return;
	utp_socket *const s = close_on_ack;
	close_on_ack = NULL;
	utp_close(s);
}

// The application closes the socket as the ACK of a window probe goes out. The
// FIN takes the next number, and no byte of the probe goes out with it.
static void check_window_probe_close(const struct test_peer *peer)
{
	struct test_conn c = connected_at_mtu(peer, MTU);
	ack_with_window(&c, 0);
	(void)utp_write(c.s, test_data, sizeof test_data);
	size_t const before = test_sent_count;
	close_on_ack = c.s;
	test_sendto_hook = on_sendto_close;
	(void)wait_for_packet(&c);
	test_sendto_hook = NULL;
	test_expect(test_sent_count == before + 2 && test_type_of(test_sent) == TEST_ST_FIN,
		"close in a window probe %s: the FIN goes out last (%zu packets, type %d)", peer->name,
		test_sent_count - before, test_type_of(test_sent));
	utp_destroy(c.ctx);
}

// Answers each packet with an ACK of `acked`, for `ms` or until an error. Returns the
// length of the largest packet that was the last one sent before an answer.
static size_t answer_probes(struct test_conn *c, uint16_t acked, uint64_t ms)
{
	uint64_t const end = test_now_ms + ms;
	size_t largest = 0;
	while (test_error == -1 && test_now_ms < end) {
		(void)wait_for_packet(c);
		if (test_sent_len > largest) largest = test_sent_len;
		if (test_error == -1) test_conn_ack(c, acked);
	}
	return largest;
}

// utp_close(), then answer_probes() until the error. Returns the time that took, in ms.
static uint64_t close_and_answer_probes(struct test_conn *c, uint16_t acked)
{
	utp_close(c->s);
	uint64_t const start = test_now_ms;
	(void)answer_probes(c, acked, 120000);
	return test_now_ms - start;
}

// How the peer takes the window probes of check_window_probe_queued()
enum probe_peer { SILENT, OPENS, STAYS_SHUT };

// Nagle holds a packet as the peer's window closes, to 0 or below the packet. It
// stays queued and probes ask for the window, as long as the peer answers. So
// does a FIN behind it. Without an answer, the connection ends. A closed socket
// also ends once the probes are MAX_DELAY apart, although the peer answers them.
static void check_window_probe_queued(const struct test_peer *peer)
{
	enum { FLIGHT = 100, QUEUED = 60 };
	static const struct { uint32_t window; int close; enum probe_peer answers; } cases[] = {
		{ 0, 0, OPENS }, { QUEUED / 2, 0, OPENS }, { 0, 1, OPENS }, { 0, 0, SILENT },
		{ QUEUED / 2, 0, SILENT }, { 0, 1, STAYS_SHUT }, { QUEUED / 2, 1, STAYS_SHUT },
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		struct test_conn c = connected_at_mtu(peer, MTU);
		char what[80];
		(void)snprintf(what, sizeof what, "queued, window %u, close %d, answers %d, %s",
			(unsigned)cases[i].window, cases[i].close, cases[i].answers, peer->name);
		(void)utp_write(c.s, test_data, FLIGHT);
		uint16_t const acked = test_seq_of(test_sent);
		size_t const before = test_sent_count;
		(void)utp_write(c.s, test_data, QUEUED);
		test_expect(test_sent_count == before, "%s: Nagle holds the packet", what);
		test_peer_window = cases[i].window;
		test_conn_ack(&c, acked);
		// after the ACK: a close before it releases the packet, and then it is in flight
		if (cases[i].close) utp_close(c.s);
		test_expect(test_sent_count == before, "%s: the window holds the packet (%zu sent)", what,
			test_sent_count - before);

		if (cases[i].answers == SILENT) {
			uint64_t const start = test_now_ms;
			while (test_error == -1 && test_now_ms < start + 60000) (void)wait_for_packet(&c);
			test_expect(test_error == UTP_ETIMEDOUT && test_seq_of(test_sent) == acked,
				"%s: error %d, last packet %u", what, test_error, test_seq_of(test_sent));
			utp_destroy(c.ctx);
			continue;
		}
		if (cases[i].answers == STAYS_SHUT) {
			uint64_t const start = test_now_ms;
			(void)answer_probes(&c, acked, 120000);
			// 250 ms doubled up to 8 s, then MAX_DELAY, each probe up to 100 ms late
			test_expect(test_error == UTP_ETIMEDOUT && test_now_ms - start <= 32000
				&& test_now_ms - start >= 30000, "%s: error %d after %u ms", what, test_error,
				(unsigned)(test_now_ms - start));
			utp_destroy(c.ctx);
			continue;
		}
		for (int probe = 0; probe < 3; probe++) {
			uint64_t const waited = wait_for_packet(&c);
			uint64_t const want = (uint64_t)RTO << probe;
			test_expect(on_time(waited, want) && is_zero_window_probe(acked) && test_error == -1,
				"%s: a probe after %u ms (want %u), packet %u of %zu bytes, error %d", what,
				(unsigned)waited, (unsigned)want, test_seq_of(test_sent), test_sent_len,
				test_error);
			test_conn_ack(&c, acked);
		}

		// The window opens, to just the packet, long after the last timeout check: the packet goes
		// out, also with a FIN behind it, with a whole RTO for its ACK.
		test_now_ms += 1000;
		size_t const held = test_sent_count;
		ack_with_window(&c, QUEUED);
		test_expect(test_sent_count == held + 1 && test_sent_len == TEST_HEADER + QUEUED,
			"%s: %zu packets once it opens (want 1)", what, test_sent_count - held);
		test_now_ms += 100;
		utp_check_timeouts(c.ctx);
		test_expect(test_timeouts == 0, "%s: %zu timeouts (want 0)", what, test_timeouts);
		if (cases[i].close) {
			test_conn_ack(&c, test_seq_of(test_sent));
			test_expect(test_type_of(test_sent) == TEST_ST_FIN, "%s: then the FIN", what);
		}
		utp_destroy(c.ctx);
	}
}

// A connection that holds a packet behind a window of 0. `acked` is the last packet acked.
static struct test_conn held_behind_zero_window(const struct test_peer *peer, uint16_t *acked)
{
	struct test_conn c = connected_at_mtu(peer, MTU);
	(void)utp_write(c.s, test_data, 100);
	*acked = test_seq_of(test_sent);
	(void)utp_write(c.s, test_data, 60);
	test_peer_window = 0;
	test_conn_ack(&c, *acked);
	return c;
}

// The socket is closed with a packet held behind a window of 0, and the peer sends data, or ACKs
// of the held packet, which never went out, more often than the probes: they still back off, and
// the connection ends.
static void check_window_probe_closed_peer_sends(const struct test_peer *peer)
{
	for (int acks_held = 0; acks_held <= 1; acks_held++) {
		uint16_t acked;
		struct test_conn c = held_behind_zero_window(peer, &acked);
		utp_close(c.s);
		uint64_t const start = test_now_ms;
		while (test_error == -1 && test_now_ms < start + 120000) {
			test_now_ms += 100;
			if (acks_held) test_conn_ack(&c, (uint16_t)(acked + 1));
			else test_send_seq(&c, c.peer_seq++, 1);
			utp_check_timeouts(c.ctx);
		}
		test_expect(test_error == UTP_ETIMEDOUT && test_now_ms - start <= 33000
			&& test_now_ms - start >= 30000, "closed, peer sends %s, %s: error %d after %u ms",
			acks_held ? "ACKs" : "data", peer->name, test_error, (unsigned)(test_now_ms - start));
		utp_destroy(c.ctx);
	}
}

// The path MTU shrinks under a held packet. A window between the new packet size and the
// packet still holds it, with the socket open or closed.
static void check_window_probe_mtu_shrinks(const struct test_peer *peer)
{
	enum { BIG_MTU = 1472, FLIGHT = 100, QUEUED = 1400, WINDOW = 1300, NEXT_HOP = 1280 };
	struct test_conn c = connected_at_mtu(peer, BIG_MTU);
	(void)utp_write(c.s, test_data, FLIGHT);
	uint16_t const acked = test_seq_of(test_sent);
	uint8_t quoted[TEST_HEADER];
	memcpy(quoted, test_sent, sizeof quoted);
	size_t const before = test_sent_count;
	(void)utp_write(c.s, test_data, QUEUED);
	test_expect(utp_process_icmp_fragmentation(c.ctx, quoted, sizeof quoted,
		(const struct sockaddr *)&peer->ss, peer->len, NEXT_HOP) == 1, "MTU shrinks %s: ICMP",
		peer->name);
	test_peer_window = WINDOW;
	test_conn_ack(&c, acked);
	test_expect(test_sent_count == before, "MTU shrinks %s: %zu packets past the window",
		peer->name, test_sent_count - before);
	test_expect(utp_write(c.s, test_data, 1) == 0, "MTU shrinks %s: a write is taken", peer->name);
	// The wait counts as for the peer's window, also with a send buffer below it, of one packet
	test_expect(utp_setsockopt(c.s, UTP_SNDBUF, 1) == 0, "MTU shrinks %s: send buffer", peer->name);
	(void)utp_write(c.s, test_data, 1);
	utp_check_timeouts(c.ctx);
	uint32_t const rwnd_ms = utp_get_stats(c.s)->rwnd_limited_ms;
	test_now_ms += 100;
	utp_check_timeouts(c.ctx);
	test_expect(utp_get_stats(c.s)->rwnd_limited_ms == rwnd_ms + 100, "MTU shrinks %s: %u ms by peer window",
		peer->name, (unsigned)(utp_get_stats(c.s)->rwnd_limited_ms - rwnd_ms));
	size_t const largest = answer_probes(&c, acked, 60000);
	test_expect(test_error == -1 && largest == TEST_HEADER + 1,
		"MTU shrinks, open %s: error %d, a packet of %zu bytes", peer->name, test_error, largest);
	uint64_t const took = close_and_answer_probes(&c, acked);
	test_expect(test_error == UTP_ETIMEDOUT && took <= 48000,
		"MTU shrinks, closed %s: error %d after %u ms", peer->name, test_error, (unsigned)took);
	utp_destroy(c.ctx);
}

// The socket is closed long after the window closed. It still probes as a socket closed at once
// does, so a window that opened, with its update lost, is found.
static void check_window_probe_close_after_stall(const struct test_peer *peer)
{
	uint16_t acked;
	struct test_conn c = held_behind_zero_window(peer, &acked);
	(void)answer_probes(&c, acked, 100000);
	// the probe already due, at most 15 s away, then as long as after a close at once
	uint64_t const took = close_and_answer_probes(&c, acked);
	test_expect(test_error == UTP_ETIMEDOUT && took >= 30000 && took <= 48000,
		"close after a stall %s: error %d after %u ms", peer->name, test_error, (unsigned)took);
	utp_destroy(c.ctx);
}

// With an RTO of MAX_DELAY or more, here from a 6 s round trip, a closed socket still sends one
// probe before it gives up.
static void check_window_probe_close_long_rto(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 6000, SYN_SEQ);
	(void)utp_write(c.s, test_data, 100);
	uint16_t const acked = test_seq_of(test_sent);
	(void)utp_write(c.s, test_data, 60);
	test_peer_window = 0;
	test_now_ms += 6000;
	test_conn_ack(&c, acked);
	utp_close(c.s);
	(void)answer_probes(&c, acked, 120000);
	test_expect(test_error == UTP_ETIMEDOUT && is_zero_window_probe(acked),
		"closed, long RTO %s: error %d, a probe first", peer->name, test_error);
	utp_destroy(c.ctx);
}

// An ACK that raises the RTO (fallback RTO after timeouts, or the first RTT sample) while
// closing or shrinking the peer window must schedule the window probe using the updated RTO.
static void check_window_probe_after_rto_update(const struct test_peer *peer)
{
	// Fallback RTO: 2 timeouts back retransmit_timeout to 4 s before the ACK arrives with window 0.
	struct test_conn c = test_accept(peer, 77, 500);
	test_send_str(&c, TEST_ST_DATA, c.peer_seq++, "hello");
	utp_issue_deferred_acks(c.ctx);
	test_expect(utp_write(c.s, test_data, 100) == 100, "rto update fallback %s: write", peer->name);
	uint16_t const seq = test_seq_of(test_sent);
	for (int t = 0; t < 3500; t += 100) {
		test_now_ms += 100;
		utp_check_timeouts(c.ctx);
	}
	ack_with_window(&c, 0);
	(void)utp_write(c.s, test_data, sizeof test_data);
	uint64_t const waited = wait_for_packet(&c);
	test_expect(on_time(waited, 4000) && is_zero_window_probe(seq),
		"rto update fallback %s: probe after %u ms (want 4000)", peer->name, (unsigned)waited);
	utp_destroy(c.ctx);

	// First RTT sample of 800 ms sets rto = 800 + 4 * 400 = 2400 ms on an ACK with a small window.
	c = test_accept(peer, 78, 500);
	test_send_str(&c, TEST_ST_DATA, c.peer_seq++, "hello");
	utp_issue_deferred_acks(c.ctx);
	test_expect(utp_write(c.s, test_data, 100) == 100, "rto update sample %s: write", peer->name);
	test_now_ms += 800;
	ack_with_window(&c, 100);
	expect_window_probe(&c, peer->name, 2400, 100);
	utp_destroy(c.ctx);
}

// An accepted connection behind a zero peer window with a blocked write and no RTT sample.
static struct test_conn accepted_zero_window(const struct test_peer *peer, uint16_t id,
	uint16_t *acked)
{
	struct test_conn c = test_accept(peer, id, 500);
	*acked = (uint16_t)(test_seq_of(c.syn) - 1);
	test_peer_window = 0;
	test_send_str(&c, TEST_ST_DATA, c.peer_seq++, "hello");
	utp_issue_deferred_acks(c.ctx);
	(void)utp_write(c.s, test_data, sizeof test_data);
	return c;
}

// Resent window probes answered before the first RTT sample raise the fallback RTO, so later
// probes wait according to the backed-off timeout rather than restarting from 1 s.
static void check_zero_window_probe_fallback_rto(const struct test_peer *peer)
{
	uint16_t acked;
	struct test_conn c = accepted_zero_window(peer, 79, &acked);
	// Probes 0, 1, 2 at +1 s, +2 s, +4 s (window_probes reaches 3 -> fallback RTO 4 s).
	static uint64_t const gaps[] = { INITIAL_RTO, INITIAL_RTO, 2000 };
	for (size_t i = 0; i < sizeof gaps / sizeof gaps[0]; i++) {
		uint64_t const waited = wait_for_packet(&c);
		test_expect(on_time(waited, gaps[i]) && is_zero_window_probe(acked),
			"probe fallback %s: probe %zu after %u ms (want %u)", peer->name, i,
			(unsigned)waited, (unsigned)gaps[i]);
	}
	test_now_ms += 500;
	test_conn_ack(&c, acked);
	// Fallback RTO 4 s doubled by window_probe_backoff 1 -> next probe at 8 s.
	uint64_t const waited = wait_for_packet(&c);
	test_expect(on_time(waited, 8000) && is_zero_window_probe(acked),
		"probe fallback %s: next probe after %u ms (want 8000)", peer->name, (unsigned)waited);
	utp_destroy(c.ctx);

	// Same resent probes answered with a small nonzero window (< packet size): fallback RTO
	// (4 s) and backoff 1 still hold the socket unwritable for 8 s before a small write goes.
	c = accepted_zero_window(peer, 80, &acked);
	for (size_t i = 0; i < sizeof gaps / sizeof gaps[0]; i++)
		(void)wait_for_packet(&c);
	test_now_ms += 500;
	test_peer_window = 100;
	test_conn_ack(&c, acked);
	expect_window_probe(&c, peer->name, 8000, 100);
	utp_destroy(c.ctx);

	// Closing after resent window probes: a delayed probe answer raises rto to 3 s, but must
	// not lower ST_FIN's backed-off retransmit_timeout (16 s) and defeat gives_up().
	c = accepted_zero_window(peer, 81, &acked);
	for (int i = 0; i < 2; i++) (void)wait_for_packet(&c); // window_probes == 2
	utp_close(c.s);
	// 4 ST_FIN timeouts (1 + 2 + 4 + 8 = 15 s) leave retransmit_count == 4, timeout == 16 s.
	for (int i = 0; i < 4; i++) (void)wait_for_packet(&c);
	test_now_ms += 1000;
	test_conn_ack(&c, acked);
	test_now_ms += 16000;
	utp_check_timeouts(c.ctx);
	test_expect(test_error == UTP_ETIMEDOUT,
		"probe close backoff %s: ST_FIN still gives up (error %d)", peer->name, test_error);
	utp_destroy(c.ctx);
}

static utp_context *tick_in_sendto_ctx;

static void on_sendto_tick_clock(utp_callback_arguments *a)
{
	(void)a;
	if (!tick_in_sendto_ctx) return;
	utp_context *const ctx = tick_in_sendto_ctx;
	tick_in_sendto_ctx = NULL;
	test_now_ms += 200;
	utp_context_hold_time(ctx);
	utp_context_clear_time(ctx);
}

// A SACK that updates rto while shrinking the peer window and fast-resending oldest must arm the
// probe deadline with the new RTO before UTP_SENDTO runs, even if UTP_SENDTO advances the clock.
static void check_window_probe_sack_rto_update(const struct test_peer *peer)
{
	if (test_initial_packets(peer) < 4) return;
	struct test_conn c = test_accept(peer, 82, 500);
	test_udp_mtu = MTU;
	test_send_str(&c, TEST_ST_DATA, c.peer_seq++, "hello");
	utp_issue_deferred_acks(c.ctx);
	// Send a small oldest packet (40 B), 3 full packets, and queue a 40 B tail held by Nagle.
	test_expect(utp_write(c.s, test_data, 40) == 40, "sack rto update %s: small first", peer->name);
	uint16_t const first = test_seq_of(test_sent);
	for (int i = 0; i < 3; i++)
		test_expect(utp_write(c.s, test_data, PAYLOAD) == PAYLOAD, "sack rto update %s: full %d",
			peer->name, i);
	size_t const before_tail = test_sent_count;
	test_expect(utp_write(c.s, test_data, 40) == 40 && test_sent_count == before_tail,
		"sack rto update %s: 40 B tail waits behind Nagle", peer->name);
	uint16_t const tail = (uint16_t)(first + 4);

	// Three 800 ms RTT samples (first+1..3) shrink rtt_var 400 -> 300 -> 225 ms, setting
	// rto = 800 + 4 * 225 = 1700 ms while triggering fast resend and shrinking window to 100 B.
	// Carry peer_seq + 1 so a reordered DATA at peer_seq below can ACK `first` (emptying
	// cur_window so window_probe_due() can fire) without overriding this packet's window timer.
	test_now_ms += 800;
	uint64_t const sack_ms = test_now_ms;
	test_peer_window = 100;
	tick_in_sendto_ctx = c.ctx;
	test_sendto_hook = on_sendto_tick_clock;
	c.peer_seq++;
	test_conn_sack(&c, (uint16_t)(first - 1), 0x7);
	test_sendto_hook = NULL;
	tick_in_sendto_ctx = NULL;
	test_expect(test_seq_of(test_sent) == first, "sack rto update %s: SACK fast-resends oldest",
		peer->name);

	// utp_close() queues ST_FIN after tail so Nagle no longer holds tail; acking the resent
	// `first` via reordered DATA empties cur_window without changing rto (1700 ms) or the
	// SACK's probe deadline.
	size_t const before_close = test_sent_count;
	utp_close(c.s);
	test_expect(test_sent_count == before_close, "sack rto update %s: tail stays held on close",
		peer->name);
	c.peer_ack = first;
	test_send_str(&c, TEST_ST_DATA, (uint16_t)(c.peer_seq - 1), "x");
	utp_issue_deferred_acks(c.ctx);
	size_t const before_wait = test_sent_count;
	(void)wait_for_packet(&c);
	uint64_t const waited = test_now_ms - sack_ms;
	test_expect(on_time(waited, 1700) && test_seq_of(test_sent_nth(before_wait)->head) == tail,
		"sack rto update %s: tail %u sent after %u ms (want 1700)", peer->name,
		test_seq_of(test_sent_nth(before_wait)->head), (unsigned)waited);
	utp_destroy(c.ctx);
}

// Raising fallback RTO on a probe's answer after resent probes:
// - a held 60 B packet (alone or with ST_FIN queued behind it) released by a 60 B window;
// - an ST_FIN sent immediately on a closed zero-window socket extends its timeout to 3 s.
static void check_window_probe_release_fallback_rto(const struct test_peer *peer)
{
	for (int close = 0; close <= 1; close++) {
		enum { QUEUED = 60 };
		struct test_conn c = test_accept(peer, (uint16_t)(83 + close), 500);
		test_udp_mtu = MTU;
		test_send_str(&c, TEST_ST_DATA, c.peer_seq++, "hello");
		utp_issue_deferred_acks(c.ctx);
		(void)utp_write(c.s, test_data, 100);
		uint16_t const first_acked = test_seq_of(test_sent);
		(void)utp_write(c.s, test_data, QUEUED);
		test_peer_window = 0;
		test_received_us = (test_now_ms - 1) * 1000; // keep got_rtt false so rto stays 1 s
		test_conn_ack(&c, first_acked);
		test_received_us = 0;
		if (close) utp_close(c.s);
		// Send 2 probes (window_probes == 2 -> fallback RTO 3 s when answered).
		for (int i = 0; i < 2; i++) (void)wait_for_packet(&c);
		test_now_ms += 900;
		size_t const before_open = test_sent_count;
		test_peer_window = QUEUED;
		test_conn_ack(&c, first_acked);
		test_expect(test_sent_count >= before_open + 1
			&& test_seq_of(test_sent_nth(before_open)->head) == (uint16_t)(first_acked + 1),
			"probe release %s close %d: held packet goes out immediately (%zu sent)",
			peer->name, close, test_sent_count - before_open);
		// Must get a full 3 s fallback RTO rather than timing out on the 1 s initial timer.
		test_now_ms += 2000;
		utp_check_timeouts(c.ctx);
		test_expect(test_timeouts == 0, "probe release %s close %d: %zu premature timeouts",
			peer->name, close, test_timeouts);
		test_now_ms += 1000;
		utp_check_timeouts(c.ctx);
		test_expect(test_timeouts == 1, "probe release %s close %d: timeout at 3 s (%zu)",
			peer->name, close, test_timeouts);
		utp_destroy(c.ctx);
	}

	// ST_FIN sent immediately after 2 window probes on a zero-window CS_CONNECTED_FULL socket:
	// the probe's answer raises fallback RTO to 3 s and extends ST_FIN's timeout to 3 s.
	uint16_t acked;
	struct test_conn c = accepted_zero_window(peer, 85, &acked);
	for (int i = 0; i < 2; i++) (void)wait_for_packet(&c); // window_probes == 2
	size_t const before_close = test_sent_count;
	utp_close(c.s);
	test_expect(test_sent_count == before_close + 1 && test_type_of(test_sent) == TEST_ST_FIN,
		"probe fin release %s: ST_FIN goes out on close", peer->name);
	test_now_ms += 900;
	test_conn_ack(&c, acked);
	// 900 ms already elapsed since ST_FIN went out; fallback RTO 3 s leaves 2100 ms.
	test_now_ms += 2000;
	utp_check_timeouts(c.ctx);
	test_expect(test_timeouts == 0, "probe fin release %s: %zu premature timeouts", peer->name,
		test_timeouts);
	test_now_ms += 100;
	utp_check_timeouts(c.ctx);
	test_expect(test_timeouts == 1, "probe fin release %s: timeout at 3 s (%zu)", peer->name,
		test_timeouts);
	utp_destroy(c.ctx);
}

// A packet lost (three selectively acked past it) halves the window. The
// ACK that shows the loss grows it after the cut, by at most 3000 bytes: slow
// start ends at the loss and does not double it first.
static void check_loss(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	test_conn_grow(&c, 8);
	uint16_t first;
	(void)test_conn_fill(&c, &first);
	long const before = test_max_window;
	test_now_ms += 10;
	test_conn_sack(&c, (uint16_t)(first - 1), 0x7);
	test_expect(test_seq_of(test_sent) == first, "loss %s: %u is resent", peer->name, first);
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
	check_window_probe(peer);
	check_zero_window(peer);
	check_zero_window_backoff_reset(peer);
	check_zero_window_long(peer);
	check_zero_window_no_answer(peer);
	check_zero_window_idle(peer);
	check_zero_window_half_open(peer);
	check_zero_window_accepted(peer);
	check_zero_window_peer_sends_first(peer);
	check_window_probe_clock_wrap(peer);
	check_window_probe_peer_sends(peer);
	check_window_below_new_packet_size(peer);
	check_small_window_small_writes(peer);
	check_small_window_accepted(peer);
	check_window_probe_close(peer);
	check_window_probe_queued(peer);
	check_window_probe_closed_peer_sends(peer);
	check_window_probe_mtu_shrinks(peer);
	check_window_probe_close_after_stall(peer);
	check_window_probe_close_long_rto(peer);
	check_window_probe_after_rto_update(peer);
	check_zero_window_probe_fallback_rto(peer);
	check_window_probe_sack_rto_update(peer);
	check_window_probe_release_fallback_rto(peer);
	check_loss(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
