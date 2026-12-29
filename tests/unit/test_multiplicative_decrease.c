#include "utp_test.h"

#include <stdlib.h>
#include <string.h>

enum { HEADER = 20, UDP_MTU = 1452, DATA_SIZE = UDP_MTU - HEADER, DELAY_TARGET_US = 20000 };

static uint32_t test_reply_us;

static void test_receive_sack(utp_context *ctx, const struct test_peer *peer, const uint8_t *syn,
	uint16_t ack_nr, uint32_t sack)
{
	struct test_pkt p = test_pkt(TEST_ST_STATE, test_conn_id_of(syn), 100, ack_nr);
	p.reply_micro = test_reply_us;
	p.sack = sack;
	p.sack_len = sack ? 4 : 0;
	test_receive_pkt(ctx, peer, &p);
}

static void test_receive_ack(utp_context *ctx, const struct test_peer *peer, const uint8_t *syn, uint16_t ack_nr)
{
	test_receive_sack(ctx, peer, syn, ack_nr, 0);
}

static size_t send_flight(utp_socket *s)
{
	size_t const before = test_sent_count;
	ssize_t const written = utp_write(s, test_data, sizeof test_data);
	size_t const flight = test_sent_count - before;
	test_expect(written > 0 && flight > 0, "send a flight before acknowledging it");
	return flight;
}

static size_t send_and_ack(utp_context *ctx, utp_socket *s, const uint8_t *syn)
{
	size_t const flight = send_flight(s);
	test_now_ms += 60;
	test_receive_ack(ctx, &test_ipv4, syn, test_seq_of(test_sent));
	return flight;
}

static uint64_t initial_sequence(utp_callback_arguments *a)
{
	(void)a;
	return 1;
}

static utp_socket *warm_connection(utp_context *ctx, uint8_t *syn)
{
	test_reply_us = 1000;
	test_expect(utp_context_set_option(ctx, UTP_TARGET_DELAY, DELAY_TARGET_US) == 0,
		"configure the delay target");
	utp_set_callback(ctx, UTP_GET_RANDOM, initial_sequence);
	utp_socket *s = test_connect(ctx, &test_ipv4);
	memcpy(syn, test_sent, HEADER);
	// A 1 ms handshake: a delay above a flight's round trip is then held at what that round
	// trip adds to 1 ms, not dropped as a step of the peer's clock.
	++test_now_ms;
	test_receive_ack(ctx, &test_ipv4, syn, test_seq_of(syn));
	for (unsigned i = 0; i < 20; ++i)
		send_and_ack(ctx, s, syn);
	return s;
}

static void raise_delay(utp_context *ctx, const uint8_t *syn, uint16_t ack, uint32_t extra_us)
{
	test_reply_us += DELAY_TARGET_US + extra_us;
	// Advance the delay history without removing packets from the flight.
	for (unsigned i = 0; i < 4; ++i)
		test_receive_ack(ctx, &test_ipv4, syn, ack);
}

static size_t window_after_loss(int split)
{
	enum { FLIGHT_PACKETS = 30 };
	utp_context *ctx = test_context(UDP_MTU);
	// Keep the loss scenario within the range of a single selective ACK.
	test_expect(utp_context_set_option(ctx, UTP_SNDBUF, FLIGHT_PACKETS * DATA_SIZE) == 0,
		"limit the flight for the selective-ACK test");
	uint8_t syn[HEADER];
	utp_socket *s = warm_connection(ctx, syn);

	uint16_t const previous_ack = test_seq_of(test_sent);
	size_t const before = test_sent_count;
	size_t const flight = send_flight(s);
	uint16_t const last = test_seq_of(test_sent);
	test_expect(flight >= 16, "leave a large flight outstanding");
	test_now_ms += 20;
	test_receive_sack(ctx, &test_ipv4, syn, previous_ack, 7);
	test_expect(test_sent_count > before + flight, "a SACK gap triggers fast loss recovery");

	raise_delay(ctx, syn, previous_ack, DELAY_TARGET_US);
	test_now_ms += 60;
	if (split) {
		// The rest of the flight arrives before the resend: the peer SACKs it. Without the
		// SACK, an ACK of the resend would say the packets sent before it are lost (RACK).
		uint32_t sack = 0;
		uint16_t seq = (uint16_t)(previous_ack + 2);
		for (size_t i = 1; i < 4; ++i) {
			for (; seq != (uint16_t)(previous_ack + i * flight / 4 + 1); ++seq)
				sack |= test_sack_bit(previous_ack, seq);
			test_receive_sack(ctx, &test_ipv4, syn, previous_ack, sack);
		}
	}
	test_receive_ack(ctx, &test_ipv4, syn, last);

	size_t const window = send_and_ack(ctx, s, syn);
	utp_destroy(ctx);
	return window;
}

static size_t window_after_refill(int split)
{
	utp_context *ctx = test_context(UDP_MTU);
	uint8_t syn[HEADER];
	utp_socket *s = warm_connection(ctx, syn);
	uint16_t const previous_ack = test_seq_of(test_sent);
	size_t const flight = send_flight(s);
	uint16_t const last_original = test_seq_of(test_sent);
	raise_delay(ctx, syn, previous_ack, DELAY_TARGET_US);
	test_now_ms += 60;
	test_receive_ack(ctx, &test_ipv4, syn, (uint16_t)(previous_ack + flight / 2));
	send_flight(s);
	uint16_t const last_refill = test_seq_of(test_sent);

	test_now_ms += 60;
	if (split)
		test_receive_ack(ctx, &test_ipv4, syn, last_original);
	test_receive_ack(ctx, &test_ipv4, syn, last_refill);
	size_t const window = send_and_ack(ctx, s, syn);
	utp_destroy(ctx);
	return window;
}

static size_t logged_window;

static uint64_t on_window_log(utp_callback_arguments *a)
{
	const char *line = (const char *)a->buf;
	const char *window = strstr(line, "max_window:");
	if (window && strstr(line, "actual_delay:"))
		logged_window = (size_t)strtoul(window + strlen("max_window:"), NULL, 10);
	return 0;
}

// A warmed-up connection whose congestion log updates logged_window. A nonzero
// `sndbuf_packets` limits the flight, to keep a loss within one selective ACK.
static utp_socket *logged_connection(utp_context **ctx, uint8_t *syn, size_t sndbuf_packets)
{
	*ctx = test_context(UDP_MTU);
	if (sndbuf_packets != 0)
		test_expect(utp_context_set_option(*ctx, UTP_SNDBUF, (int)(sndbuf_packets * DATA_SIZE)) == 0,
			"limit the flight for the selective-ACK test");
	test_expect(utp_context_set_option(*ctx, UTP_LOG_NORMAL, 1) == 0, "enable congestion logging");
	utp_set_callback(*ctx, UTP_LOG, on_window_log);
	logged_window = 0;
	return warm_connection(*ctx, syn);
}

// Raise the delay `extra_us` above the target and leave slow start. The first
// above-target ACK exits slow start without applying the decrease.
static void exit_slow_start(utp_context *ctx, utp_socket *s, const uint8_t *syn, uint32_t extra_us)
{
	raise_delay(ctx, syn, test_seq_of(test_sent), extra_us);
	test_expect(utp_write(s, test_data, DATA_SIZE) == DATA_SIZE, "send one packet to exit slow start");
	test_now_ms += 60;
	test_receive_ack(ctx, &test_ipv4, syn, test_seq_of(test_sent));
}

// ACK the `flight` packets after `previous_ack` at once, or one by one.
static void ack_flight(utp_context *ctx, const uint8_t *syn, uint16_t previous_ack, size_t flight, int split)
{
	test_now_ms += 60;
	if (split) {
		for (size_t i = 1; i < flight; ++i)
			test_receive_ack(ctx, &test_ipv4, syn, (uint16_t)(previous_ack + i));
	}
	test_receive_ack(ctx, &test_ipv4, syn, (uint16_t)(previous_ack + flight));
}

static size_t fractional_decrease(int split)
{
	enum { FLIGHT = 8, OVERSHOOT_US = 7 };
	utp_context *ctx;
	uint8_t syn[HEADER];
	utp_socket *s = logged_connection(&ctx, syn, 0);
	// Leave slow start before measuring the small decrease.
	exit_slow_start(ctx, s, syn, OVERSHOOT_US);

	size_t const initial_window = logged_window;
	uint16_t const previous_ack = test_seq_of(test_sent);
	size_t const before = test_sent_count;
	test_expect(utp_write(s, test_data, FLIGHT * DATA_SIZE) == FLIGHT * DATA_SIZE &&
		test_sent_count == before + FLIGHT && initial_window > FLIGHT * DATA_SIZE,
		"send eight packets in an application-limited flight");
	ack_flight(ctx, syn, previous_ack, FLIGHT, split);
	test_expect(logged_window <= initial_window, "above-target delay cannot open the window");
	size_t const decrease = initial_window - logged_window;
	utp_destroy(ctx);
	return decrease;
}

// One flight of a large overshoot, ACKed at once or packet by packet.
// Returns the window before the flight; *decrease is what the flight took off.
static size_t large_overshoot_round_trip(int split, size_t *decrease)
{
	utp_context *ctx;
	uint8_t syn[HEADER];
	utp_socket *s = logged_connection(&ctx, syn, 0);
	// Four times the target above it: far past the cap of half the window per round trip.
	exit_slow_start(ctx, s, syn, 4 * DELAY_TARGET_US);

	size_t const initial_window = logged_window;
	uint16_t const previous_ack = test_seq_of(test_sent);
	ack_flight(ctx, syn, previous_ack, send_flight(s), split);
	*decrease = initial_window - logged_window;
	utp_destroy(ctx);
	return initial_window;
}

enum { LOSS_FLIGHT_PACKETS = 30 };

// A loss halves the window under a full flight of LOSS_FLIGHT_PACKETS, the delay rises
// far above the target, and the first quarter of the flight is ACKed. Returns the flight's
// size; *first is the seq_nr before it, *last its last seq_nr.
static size_t overshoot_after_loss(utp_context *ctx, utp_socket *s, const uint8_t *syn,
	uint16_t *first, uint16_t *last)
{
	uint16_t const previous_ack = test_seq_of(test_sent);
	size_t const flight = send_flight(s);
	*first = previous_ack;
	*last = test_seq_of(test_sent);
	test_now_ms += 20;
	test_receive_sack(ctx, &test_ipv4, syn, previous_ack, 7);
	raise_delay(ctx, syn, previous_ack, 4 * DELAY_TARGET_US);
	test_now_ms += 60;
	test_receive_ack(ctx, &test_ipv4, syn, (uint16_t)(previous_ack + flight / 4));
	return flight;
}

enum acks { ACKS_ABOVE, ACKS_UNSAMPLED, ACKS_BELOW };

// After overshoot_after_loss(), most of the flight is ACKed above the target, without a
// delay sample or just below the target, and the delay is above it again; a refill is sent.
// Returns what the refill's ACK takes off the window.
static size_t refill_decrease_after_acks(enum acks acks)
{
	enum { REFILL = 2 };
	utp_context *ctx;
	uint8_t syn[HEADER];
	utp_socket *s = logged_connection(&ctx, syn, LOSS_FLIGHT_PACKETS);
	uint16_t first, last;
	size_t const flight = overshoot_after_loss(ctx, s, syn, &first, &last);

	uint32_t const reply_us = test_reply_us;
	if (acks == ACKS_UNSAMPLED)
		test_reply_us = 0;
	else if (acks == ACKS_BELOW)
		test_reply_us = 1000;
	uint16_t const ack = (uint16_t)(first + flight * 7 / 8);
	test_receive_ack(ctx, &test_ipv4, syn, ack);
	// The delay history keeps the lowest of its last samples: refill it above the target.
	test_reply_us = reply_us;
	for (unsigned i = 0; i < 4; ++i)
		test_receive_ack(ctx, &test_ipv4, syn, ack);
	test_expect(utp_write(s, test_data, REFILL * DATA_SIZE) == REFILL * DATA_SIZE,
		"refill the flight before its last ACK");
	test_receive_ack(ctx, &test_ipv4, syn, last);
	size_t const window = logged_window;
	test_now_ms += 60;
	test_receive_ack(ctx, &test_ipv4, syn, test_seq_of(test_sent));
	size_t const decrease = window - logged_window;
	utp_destroy(ctx);
	return decrease;
}

// After overshoot_after_loss(), the retransmission timeout fires. The resends are ACKed
// one by one: below the target until the window has room for a decrease, then above it.
// Returns what the last ACKs take off the window; *acked is how many bytes they ACK.
static size_t decrease_after_timeout(size_t *acked)
{
	enum { GROWN = 6 * DATA_SIZE, MEASURED = 4 };
	utp_context *ctx;
	uint8_t syn[HEADER];
	uint32_t const low_us = 1000;
	utp_socket *s = logged_connection(&ctx, syn, LOSS_FLIGHT_PACKETS);
	test_expect(test_reply_us == low_us, "start from the harness's 1 ms delay");
	uint16_t ack, last;
	size_t const flight = overshoot_after_loss(ctx, s, syn, &ack, &last);
	uint32_t const high_us = test_reply_us;
	ack = (uint16_t)(ack + flight / 4);

	size_t const before = test_sent_count;
	uint32_t const cuts = utp_get_stats(s)->loss_cuts;
	// The first check sends a tail loss probe in the timeout's place, which restarts the
	// timeout. No ACK comes for the probe: the second check is the timeout.
	for (unsigned i = 0; i < 2; ++i) {
		test_now_ms += 10000;
		utp_check_timeouts(ctx);
	}
	test_expect(test_sent_count > before && utp_get_stats(s)->loss_cuts == cuts + 1,
		"the retransmission timeout resends and cuts the window");
	// The timeout shrinks the window without logging it.
	logged_window = 0;

	test_reply_us = low_us;
	while (logged_window < GROWN && ack != last) {
		test_now_ms += 60;
		test_receive_ack(ctx, &test_ipv4, syn, ++ack);
	}
	test_expect(logged_window >= GROWN, "grow the window past the two-packet floor again");
	// The delay history needs three samples above the target before the decrease shows.
	test_reply_us = high_us;
	for (unsigned i = 0; i < 3; ++i) {
		test_now_ms += 60;
		test_receive_ack(ctx, &test_ipv4, syn, ++ack);
	}
	size_t const window = logged_window;
	for (unsigned i = 0; i < MEASURED; ++i) {
		test_now_ms += 60;
		test_receive_ack(ctx, &test_ipv4, syn, ++ack);
	}
	test_expect((uint16_t)(last - ack) < flight, "measure within the timed-out flight");
	*acked = MEASURED * DATA_SIZE;
	size_t const decrease = window - logged_window;
	utp_destroy(ctx);
	return decrease;
}

// A flight of LOSS_FLIGHT_PACKETS, far above the target, whose first REORDERED packets
// arrive after the rest: the selective ACK of the rest marks them lost and cuts the window.
// The late originals are ACKed in the same round trip. Returns the window after the loss
// cut; *after is the window after the round trip.
static size_t window_after_reorder(size_t *after)
{
	enum { REORDERED = 10 };
	utp_context *ctx;
	uint8_t syn[HEADER];
	utp_socket *s = logged_connection(&ctx, syn, LOSS_FLIGHT_PACKETS);
	exit_slow_start(ctx, s, syn, 4 * DELAY_TARGET_US);
	size_t const window = logged_window;
	uint64_t const cut_bytes = utp_get_stats(s)->loss_cut_bytes;

	uint16_t const previous_ack = test_seq_of(test_sent);
	test_expect(utp_write(s, test_data, REORDERED * DATA_SIZE) == REORDERED * DATA_SIZE,
		"send the packets that arrive late");
	// Past RACK's reordering window, a quarter of the round trip.
	test_now_ms += 30;
	size_t const flight = REORDERED + send_flight(s);
	uint16_t const last = test_seq_of(test_sent);
	test_expect(flight >= 2 * REORDERED, "fill the window (%zu packets)", flight);

	test_now_ms += 60;
	uint32_t sack = 0;
	for (uint16_t seq = (uint16_t)(previous_ack + REORDERED + 1); seq != (uint16_t)(last + 1); ++seq)
		if (seq != (uint16_t)(previous_ack + 1))
			sack |= test_sack_bit(previous_ack, seq);
	test_receive_sack(ctx, &test_ipv4, syn, previous_ack, sack);
	size_t const cut = (size_t)(utp_get_stats(s)->loss_cut_bytes - cut_bytes);
	test_expect(cut > 0, "the selective ACK marks the late packets lost and cuts the window");
	test_receive_ack(ctx, &test_ipv4, syn, last);
	*after = logged_window;
	utp_destroy(ctx);
	return window - cut;
}

// test_probe_out() leaves a padded MTU probe the oldest packet in flight. An ACK far above
// the target shrinks the window while the probe is in flight; then all of it is ACKed, still
// above the target. The delay takes a share of the payload, not of the probe's padding.
static void flight_with_probe(void)
{
	struct test_conn c = test_probe_out(&test_ipv4, UDP_MTU, 1000);
	utp_socket_stats const *stats = utp_get_stats(c.s);
	uint32_t const probes_lost = stats->mtu_probes_lost;
	uint64_t const delay_cut_bytes = stats->delay_cut_bytes;
	uint16_t const before = (uint16_t)(c.probe - 1), last = test_seq_of(test_sent);
	test_expect(test_dontfrag_len > test_sent_len && (uint16_t)(last - c.probe) >= 1,
		"a padded probe goes out with a packet after it");
	// Fill the delay history (CUR_DELAY_SIZE samples) far above the target, then ACK one
	// packet past the probe: three would resend it without its padding. Each ACK changes
	// the advertised window, a window update and not a duplicate ACK, which would resend
	// it too. The delay counts at most the round trip, tens of milliseconds here.
	test_expect(utp_setsockopt(c.s, UTP_TARGET_DELAY, 5000) == 0, "configure a 5 ms delay target");
	long const window = test_max_window;
	for (unsigned i = 0; i < 4; ++i) {
		test_now_ms += 10;
		--test_peer_window;
		struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
		p.reply_micro = 400000;
		if (i == 3) {
			p.sack = test_sack_bit(before, (uint16_t)(c.probe + 1));
			p.sack_len = 4;
		}
		test_receive_pkt(c.ctx, c.peer, &p);
	}
	test_expect(test_max_window < window && stats->mtu_probes_lost == probes_lost,
		"the window shrinks with the padded probe still in flight (%ld to %ld bytes)",
		window, test_max_window);
	test_now_ms += 10;
	c.peer_ack = last;
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.reply_micro = 400000;
	test_receive_pkt(c.ctx, c.peer, &p);
	size_t const payload = (uint16_t)(last - before) * (test_sent_len - HEADER);
	test_expect(stats->delay_cut_bytes - delay_cut_bytes == payload / 2,
		"the delay takes half of the payload (%zu of %zu bytes)",
		(size_t)(stats->delay_cut_bytes - delay_cut_bytes), payload);
	size_t const sent = test_sent_count;
	(void)utp_write(c.s, test_data, DATA_SIZE);
	test_expect(test_sent_count > sent, "write again once the flight is ACKed");
	utp_destroy(c.ctx);
}

int main(void)
{

	utp_context *ctx = test_context(UDP_MTU);
	test_reply_us = 1000;
	test_expect(utp_context_set_option(ctx, UTP_TARGET_DELAY, DELAY_TARGET_US) == 0,
		"configure a 20 ms delay target");
	// The window itself, not the flight: each flight is at most what one
	// utp_write() of test_data holds, and a slow start may open the window past it.
	test_expect(utp_context_set_option(ctx, UTP_LOG_NORMAL, 1) == 0, "enable congestion logging");
	utp_set_callback(ctx, UTP_LOG, on_window_log);
	logged_window = 0;
	utp_socket *s = test_connect(ctx, &test_ipv4);
	uint8_t syn[HEADER];
	memcpy(syn, test_sent, sizeof syn);
	test_receive_ack(ctx, &test_ipv4, syn, test_seq_of(syn));

	// Establish a large flight and then sustain a 40 ms queue above
	// the 1 ms base delay. The last three samples determine queue delay.
	for (unsigned i = 0; i < 20; ++i)
		(void)send_and_ack(ctx, s, syn);
	size_t const open = logged_window;
	test_expect(open >= 12 * DATA_SIZE, "establish a large window (got %zu bytes)", open);

	test_reply_us += 2 * DELAY_TARGET_US;
	for (unsigned i = 0; i < 8; ++i)
		(void)send_and_ack(ctx, s, syn);
	size_t const reduced = logged_window;
	test_expect(reduced <= open / 4,
		"sustained delay shrinks the window from %zu to %zu bytes", open, reduced);
	size_t at_floor = 0;
	for (unsigned i = 0; i < 6; ++i)
		at_floor = send_and_ack(ctx, s, syn);
	test_expect(at_floor == 2, "delay keeps a two-packet floor (got %zu packets)", at_floor);

	utp_destroy(ctx);

	size_t const cumulative = window_after_loss(0);
	size_t const split = window_after_loss(1);
	test_expect(cumulative > 2 && split + 1 >= cumulative && split <= cumulative + 1,
		"split and cumulative ACKs leave the same window (%zu and %zu packets)", split, cumulative);

	size_t const cumulative_refill = window_after_refill(0);
	size_t const split_refill = window_after_refill(1);
	test_expect(cumulative_refill > 2 && cumulative_refill == split_refill,
		"ACKing refilled packets together or separately leaves %zu and %zu packets",
		cumulative_refill, split_refill);

	size_t const cumulative_fraction = fractional_decrease(0);
	size_t const split_fraction = fractional_decrease(1);
	test_expect(cumulative_fraction > 0 && cumulative_fraction == split_fraction,
		"fractional decreases add up to %zu and %zu bytes", cumulative_fraction, split_fraction);

	size_t cumulative_overshoot = 0, split_overshoot = 0;
	size_t const overshoot_window = large_overshoot_round_trip(0, &cumulative_overshoot);
	(void)large_overshoot_round_trip(1, &split_overshoot);
	test_expect(cumulative_overshoot > 0 && cumulative_overshoot <= overshoot_window / 2 &&
		split_overshoot == cumulative_overshoot,
		"one round trip of large overshoot takes at most half of %zu bytes (%zu and %zu)",
		overshoot_window, cumulative_overshoot, split_overshoot);

	size_t const sampled_refill = refill_decrease_after_acks(ACKS_ABOVE);
	size_t const unsampled_refill = refill_decrease_after_acks(ACKS_UNSAMPLED);
	test_expect(sampled_refill > 0 && sampled_refill == unsampled_refill,
		"ACKs without a delay sample leave the refill the decrease that sampled ones do (%zu and %zu bytes)",
		sampled_refill, unsampled_refill);
	size_t const below_refill = refill_decrease_after_acks(ACKS_BELOW);
	test_expect(below_refill == sampled_refill,
		"ACKs below the target leave the refill the decrease that ACKs above it do (%zu and %zu bytes)",
		sampled_refill, below_refill);

	size_t timeout_acked = 0;
	size_t const timeout_decrease = decrease_after_timeout(&timeout_acked);
	test_expect(timeout_decrease == timeout_acked / 2,
		"after a timeout, ACKs above the target take half their bytes (%zu of %zu)",
		timeout_decrease, timeout_acked);

	size_t reorder_after = 0;
	size_t const reorder_cut = window_after_reorder(&reorder_after);
	// One byte of rounding: the decrease is whole bytes, the cap half of the window.
	test_expect(2 * reorder_after + 1 >= reorder_cut,
		"late originals of lost packets take at most half of the %zu-byte window (left %zu)",
		reorder_cut, reorder_after);

	flight_with_probe();
	return test_result();
}
