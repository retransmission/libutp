#include "utp_test.h"

#include <stdlib.h>
#include <string.h>

enum {
	UDP_MTU = 1452,
	IP_OVERHEAD = 28,
	JUMBO_MTU = 9000,
	DATA_SIZE = UDP_MTU - TEST_HEADER,
	DELAY_TARGET_US = 20000
};

static uint32_t test_reply_us;
static size_t logged_window;
static double logged_scaled_gain;
static int logged_count;

static void on_cc_log(utp_callback_arguments *a)
{
	const char *line = (const char *)a->buf;
	const char *window = strstr(line, "max_window:");
	const char *gain = strstr(line, "scaled_gain:");
	if (window && gain && strstr(line, "actual_delay:")) {
		logged_window = (size_t)strtoul(window + strlen("max_window:"), NULL, 10);
		logged_scaled_gain = strtod(gain + strlen("scaled_gain:"), NULL);
		++logged_count;
	}
}

static void receive_ack(utp_context *ctx, const uint8_t *syn, uint16_t ack_nr)
{
	struct test_pkt p = test_pkt(TEST_ST_STATE, test_conn_id_of(syn), 100, ack_nr);
	p.reply_micro = test_reply_us;
	test_receive_pkt(ctx, &test_ipv4, &p);
}

// Fill the congestion window, or the 2017 packets libutp keeps in flight if that is less, and
// return how many packets were sent.
// Loops because a single utp_write() is bounded by sizeof test_data (64 KiB).
static size_t send_full_flight(utp_socket *s)
{
	size_t const before = test_sent_count;
	for (;;) {
		ssize_t const written = utp_write(s, test_data, sizeof test_data);
		if (written == 0)
			break;
		if (written < 0) {
			test_expect(0, "utp_write failed while filling the window");
			break;
		}
	}
	size_t const flight = test_sent_count - before;
	test_expect(flight > 0, "send a full flight");
	return flight;
}

static void send_and_ack_full(utp_context *ctx, utp_socket *s, const uint8_t *syn)
{
	(void)send_full_flight(s);
	test_now_ms += 60;
	receive_ack(ctx, syn, test_seq_of(test_sent));
}

static void set_delay_us(utp_context *ctx, const uint8_t *syn, uint16_t ack, uint32_t delay_us)
{
	test_reply_us = 1000 + delay_us;
	// Refill CUR_DELAY_SIZE (3) samples without removing packets from flight.
	// Toggle the advertised window by 1 byte so libutp treats these as window
	// updates rather than duplicate ACKs without shrinking test_peer_window.
	for (unsigned i = 0; i < 3; ++i) {
		test_peer_window ^= 1u;
		receive_ack(ctx, syn, ack);
	}
}

static void ack_flight(utp_context *ctx, const uint8_t *syn, uint16_t previous_ack, size_t flight, int split)
{
	test_now_ms += 60;
	if (split) {
		for (size_t i = 1; i < flight; ++i)
			receive_ack(ctx, syn, (uint16_t)(previous_ack + i));
	}
	receive_ack(ctx, syn, (uint16_t)(previous_ack + flight));
}

static utp_socket *open_logged_connection(utp_context **ctx, uint8_t *syn, uint64_t udp_mtu, int sndbuf_bytes)
{
	*ctx = test_context(udp_mtu);
	test_reply_us = 1000;
	test_expect(utp_context_set_option(*ctx, UTP_TARGET_DELAY, DELAY_TARGET_US) == 0,
		"configure the delay target");
	if (sndbuf_bytes > 0) {
		test_expect(utp_context_set_option(*ctx, UTP_SNDBUF, sndbuf_bytes) == 0,
			"configure UTP_SNDBUF");
		if ((uint32_t)sndbuf_bytes + 2u > test_peer_window)
			test_peer_window = (uint32_t)sndbuf_bytes + 2u;
	}
	test_log_hook = on_cc_log;
	test_set_random(*ctx, 1);
	logged_window = 0;
	logged_scaled_gain = 0.0;
	logged_count = 0;

	utp_socket *s = test_connect(*ctx, &test_ipv4);
	memcpy(syn, test_sent, TEST_HEADER);
	receive_ack(*ctx, syn, test_seq_of(syn));
	return s;
}

static void send_and_ack_pkt(utp_context *ctx, utp_socket *s, const uint8_t *syn)
{
	ssize_t const written = utp_write(s, test_data, DATA_SIZE);
	test_expect(written == DATA_SIZE, "send one packet");
	test_now_ms += 60;
	logged_count = 0;
	receive_ack(ctx, syn, test_seq_of(test_sent));
	test_expect(logged_count == 1, "one congestion log line emitted");
}

// Grow in slow start until logged_window >= min_window, step down to UDP_MTU if
// a jumbo MTU was used to reach a multi-MiB window quickly, and exit slow start
// below target.
static utp_socket *warm_in_congestion_avoidance(utp_context **ctx, uint8_t *syn,
	int sndbuf_bytes, size_t min_window)
{
	uint64_t const warm_mtu = min_window > 2 * 1024 * 1024 ? JUMBO_MTU : UDP_MTU;
	utp_socket *s = open_logged_connection(ctx, syn, warm_mtu, sndbuf_bytes);
	for (unsigned i = 0; i < 30 && logged_window < min_window; ++i)
		send_and_ack_full(*ctx, s, syn);
	test_expect(logged_window >= min_window, "grow window to %zu (got %zu)", min_window, logged_window);

	if (warm_mtu != UDP_MTU) {
		test_udp_mtu = UDP_MTU;
		test_expect(utp_process_icmp_fragmentation(*ctx, test_sent, TEST_HEADER,
			(const struct sockaddr *)&test_ipv4.ss, test_ipv4.len, UDP_MTU + IP_OVERHEAD) == 1,
			"lower path MTU to UDP_MTU after jumbo warmup");
		test_expect_mtu("lower path MTU", &test_ipv4, "ICMP", UDP_MTU, UDP_MTU, UDP_MTU);
	}

	// more than three quarters of the target
	set_delay_us(*ctx, syn, test_seq_of(test_sent), DELAY_TARGET_US * 9 / 10);
	send_and_ack_pkt(*ctx, s, syn);
	return s;
}

static size_t flight_growth(int sndbuf_bytes, size_t min_window, uint32_t delay_us, int split, size_t *start_win)
{
	utp_context *ctx;
	uint8_t syn[TEST_HEADER];
	utp_socket *s = warm_in_congestion_avoidance(&ctx, syn, sndbuf_bytes, min_window);
	set_delay_us(ctx, syn, test_seq_of(test_sent), delay_us);

	size_t const initial_window = logged_window;
	uint16_t const previous_ack = test_seq_of(test_sent);
	size_t const flight = send_full_flight(s);

	logged_count = 0;
	ack_flight(ctx, syn, previous_ack, flight, split);
	test_expect(logged_count == (split ? (int)flight : 1),
		"expected %d congestion logs, got %d", split ? (int)flight : 1, logged_count);
	if (split) {
		test_expect(logged_scaled_gain > 0.0 && logged_scaled_gain < 1.0,
			"split per-packet ACK has sub-byte scaled_gain (%f)", logged_scaled_gain);
	}
	test_expect(logged_window > initial_window,
		"window grows across flight (split=%d, %zu -> %zu)", split, initial_window, logged_window);

	*start_win = initial_window;
	size_t const growth = logged_window > initial_window ? logged_window - initial_window : 0;
	utp_destroy(ctx);
	return growth;
}

static void test_small_positive_off_target(void)
{
	// With a ~360 KiB window and 200 us off_target (delay_factor = 0.01),
	// single-packet scaled_gain is ~0.12 (< 1.0).
	uint32_t const delay_us = DELAY_TARGET_US - 200;
	size_t win_cum = 0, win_split = 0;
	size_t const cum = flight_growth(0, 200 * 1024, delay_us, 0, &win_cum);
	size_t const split = flight_growth(0, 200 * 1024, delay_us, 1, &win_split);
	test_expect(win_cum == win_split, "cumulative and split start at same window (%zu vs %zu)",
		win_cum, win_split);
	size_t const diff = split > cum ? split - cum : cum - split;
	// 0.01 of the 3000 bytes that a round trip can add
	test_expect(cum >= 20 && cum <= 30 && diff <= 1,
		"small off_target: split growth %zu matches cumulative %zu within 1 byte", split, cum);
}

static void test_large_window_low_delay(void)
{
	// Above 3000 * DATA_SIZE (~4.10 MiB), single-packet scaled_gain is < 1.0
	// even at zero queueing delay.
	enum { SNDBUF = 16 * 1024 * 1024, LARGE_MIN = 4550 * 1024 };
	size_t win_cum = 0, win_split = 0;
	size_t const cum = flight_growth(SNDBUF, LARGE_MIN, 0, 0, &win_cum);
	size_t const split = flight_growth(SNDBUF, LARGE_MIN, 0, 1, &win_split);
	test_expect(win_cum > 4500 * 1024 && win_cum == win_split,
		"large window > 4500 KiB (%zu vs %zu)", win_cum, win_split);
	size_t const diff = split > cum ? split - cum : cum - split;
	test_expect(cum >= 400 && diff <= 1,
		"large window: split growth %zu matches cumulative %zu within 1 byte", split, cum);
}

static void test_idle_suppression(void)
{
	utp_context *ctx;
	uint8_t syn[TEST_HEADER];
	utp_socket *s = warm_in_congestion_avoidance(&ctx, syn, 0, 200 * 1024);

	// 1 ms under the target, each ACK of one packet would earn ~0.58 bytes. More than a second
	// after the window was last full, they earn nothing.
	set_delay_us(ctx, syn, test_seq_of(test_sent), DELAY_TARGET_US - 1000);
	size_t const initial_window = logged_window;
	test_now_ms += 1001;
	for (unsigned i = 0; i < 10; ++i) {
		send_and_ack_pkt(ctx, s, syn);
		test_expect(logged_scaled_gain == 0.0 && logged_window == initial_window,
			"idle ACK does not grow the window (%zu -> %zu, gain %f)",
			initial_window, logged_window, logged_scaled_gain);
	}

	// Nor do they save it up: the first ACK after the window is full again adds its own gain only.
	uint16_t const previous_ack = test_seq_of(test_sent);
	(void)send_full_flight(s);
	test_now_ms += 60;
	receive_ack(ctx, syn, (uint16_t)(previous_ack + 1));
	test_expect(logged_scaled_gain > 0.0 && logged_window <= initial_window + 1,
		"idle ACKs save up no growth (%zu -> %zu, gain %f)",
		initial_window, logged_window, logged_scaled_gain);
	utp_destroy(ctx);
}

int main(void)
{
	test_small_positive_off_target();
	test_large_window_low_delay();
	test_idle_suppression();
	return test_result();
}
