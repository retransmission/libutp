// clock_gettime() in a strict C11 build; macOS hides CLOCK_MONOTONIC_RAW without the second
#define _POSIX_C_SOURCE 200809L
#define _DARWIN_C_SOURCE

#include "utp_test.h"

#include <time.h>

enum { UDP_MTU = 1472 };

static uint64_t on_mtu(utp_callback_arguments *a)
{
	(void)a;
	return UDP_MTU;
}

static utp_context *default_clock_context(void)
{
	// Initialize the peer fixtures, then make a context with the default clocks.
	utp_destroy(test_context(UDP_MTU));
	utp_context *ctx = utp_init(2);
	utp_set_callback(ctx, UTP_SENDTO, test_on_sendto);
	utp_set_callback(ctx, UTP_GET_UDP_MTU, on_mtu);
	return ctx;
}

// A held millisecond time times the SYN, also when the held microsecond time does not match it.
static void check_held_ms(void)
{
	utp_context *ctx = default_clock_context();
	test_expect(utp_context_set_time(ctx, 1000, 9000000) == 1, "set a time");
	test_connect(ctx, &test_ipv4);
	utp_context_clear_time(ctx);
	test_expect(utp_context_set_time(ctx, 5000, 9000000) == 1, "set a time 4 s later");
	size_t const syns = test_sent_count;
	utp_check_timeouts(ctx);
	test_expect(test_sent_count == syns + 1, "a SYN resend 4 s after the connect");
	utp_destroy(ctx);
}

#ifndef _WIN32
#ifdef __APPLE__
#define DEFAULT_CLOCK CLOCK_MONOTONIC_RAW
#else
#define DEFAULT_CLOCK CLOCK_MONOTONIC
#endif

static uint64_t os_clock_us(void)
{
	struct timespec ts = { 0, 0 };
	test_expect(clock_gettime(DEFAULT_CLOCK, &ts) == 0, "read the OS clock");
	return (uint64_t)ts.tv_sec * 1000000 + (uint64_t)ts.tv_nsec / 1000;
}

// A caller converts kernel receive timestamps to the default clock, so it is the clock utp.h names.
static void check_default_clock_is_the_os_clock(void)
{
	utp_context *ctx = default_clock_context();
	uint32_t const before = (uint32_t)os_clock_us();
	test_connect(ctx, &test_ipv4);
	uint32_t const after = (uint32_t)os_clock_us();

	uint32_t const stamp = test_tv_usec_of(test_sent);
	test_expect(test_type_of(test_sent) == TEST_ST_SYN && stamp - before <= after - before,
		"the SYN's timestamp %u is between %u and %u",
		(unsigned)stamp, (unsigned)before, (unsigned)after);
	utp_destroy(ctx);
}

// The millisecond clock does not step back after a set time ahead of it: a SYN sent then is timed
// from the set time.
static void check_cleared_time_stays_ahead(void)
{
	utp_context *ctx = default_clock_context();
	uint64_t const us = os_clock_us();
	uint64_t const ms = us / 1000 + 10000;
	test_expect(utp_context_set_time(ctx, ms, us) == 1, "set a time 10 s ahead");
	utp_context_clear_time(ctx);
	test_connect(ctx, &test_ipv4);
	test_expect(utp_context_set_time(ctx, ms + 500, (ms + 500) * 1000) == 1,
		"set a time 500 ms later");
	size_t const syns = test_sent_count;
	utp_check_timeouts(ctx);
	test_expect(test_sent_count == syns, "no SYN resend 500 ms after the connect");
	utp_destroy(ctx);
}

// A set time earlier than one already handed out is raised to it: a SYN sent then carries the
// default read's timestamp and is not timed from the earlier time.
static void check_earlier_set_time_is_raised(void)
{
	utp_context *ctx = default_clock_context();
	struct test_peer const other = test_other_port(&test_ipv4);
	uint64_t const us = os_clock_us();
	uint64_t const ms = us / 1000;
	uint64_t const earlier_ms = ms > 10000 ? ms - 10000 : 0;
	uint64_t const earlier_us = us > 10000000 ? us - 10000000 : 0;
	test_connect(ctx, &test_ipv4); // reads the default clocks
	uint32_t const first_stamp = test_tv_usec_of(test_sent);
	test_expect(utp_context_set_time(ctx, earlier_ms, earlier_us) == 1, "set an earlier time");
	test_connect(ctx, &other);
	uint32_t const second_stamp = test_tv_usec_of(test_sent);
	test_expect(second_stamp == first_stamp,
		"earlier microsecond time is raised to the default read (%u vs %u)",
		(unsigned)second_stamp, (unsigned)first_stamp);
	utp_context_clear_time(ctx);
	// Advance past TIMEOUT_CHECK_INTERVAL even at low uptime, still before the 1 s SYN timeout.
	test_expect(utp_context_set_time(ctx, ms + 500, us + 500000) == 1, "set a time 500 ms later");
	size_t const syns = test_sent_count;
	utp_check_timeouts(ctx);
	test_expect(test_sent_count == syns, "no SYN resend 500 ms after the connects");
	utp_destroy(ctx);
}
#endif

int main(void)
{
	check_held_ms();
#ifndef _WIN32
	check_default_clock_is_the_os_clock();
	check_cleared_time_stays_ahead();
	check_earlier_set_time_is_raised();
#endif
	return test_result();
}
