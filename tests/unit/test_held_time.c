#include "utp_test.h"

#include <stdlib.h>
#include <string.h>

// The microsecond clock runs us_offset from the harness clock.
static int64_t us_offset;
static int ms_reads;
static long rtt = -1; // the last "rtt:" logged at UTP_LOG_NORMAL
static int set_in_read; // UTP_ON_READ calls utp_context_set_time(), 500 ms ahead
static int set_in_read_result;
static uint32_t age_in_read;

static uint64_t on_us(utp_callback_arguments *a) { (void)a; return (uint64_t)((int64_t)test_now_ms * 1000 + us_offset); }
static uint64_t on_ms(utp_callback_arguments *a) { (void)a; ms_reads++; return test_now_ms; }

static uint64_t on_log(utp_callback_arguments *a)
{
	const char *field = strstr((const char *)a->buf, " rtt:");
	if (field != NULL) rtt = strtol(field + strlen(" rtt:"), NULL, 10);
	return 0;
}

static uint64_t on_read(utp_callback_arguments *a)
{
	if (set_in_read) {
		set_in_read_result = utp_context_set_time(a->context, test_now_ms + 500, test_now_ms * 1000 + 500000);
		(void)utp_get_delays(a->socket, NULL, NULL, &age_in_read);
		utp_context_clear_time(a->context);
	}
	return 0;
}

static struct test_conn connected(void)
{
	us_offset = 0;
	struct test_conn c = test_connected(&test_ipv4, 1452, 20, 1000);
	utp_set_callback(c.ctx, UTP_GET_MICROSECONDS, on_us);
	utp_set_callback(c.ctx, UTP_GET_MILLISECONDS, on_ms);
	utp_set_callback(c.ctx, UTP_ON_READ, on_read);
	utp_set_callback(c.ctx, UTP_LOG, on_log);
	return c;
}

// One byte of DATA the peer timestamped sent_us; returns libutp's ACK.
static const uint8_t *data_acked(struct test_conn *c, uint32_t sent_us)
{
	struct test_pkt p = test_conn_pkt(c, TEST_ST_DATA, c->peer_seq++);
	p.tv_usec = sent_us;
	p.data = test_data;
	p.len = 1;
	size_t const before = test_sent_count;
	test_receive_pkt(c->ctx, c->peer, &p);
	utp_issue_deferred_acks(c->ctx);
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_STATE, "DATA is acked");
	return test_sent;
}

static void check_ack(const uint8_t *ack, uint32_t sent_us, uint32_t delay_us, const char *what)
{
	test_expect(test_tv_usec_of(ack) == sent_us && test_reply_micro_of(ack) == delay_us,
		"%s: ACK sent at %u us (%u), delay %u us (%u)", what, sent_us, test_tv_usec_of(ack),
		delay_us, test_reply_micro_of(ack));
}

// The delay sample uses the arrival time; the ACK uses the held time.
static void check_arrival_and_hold(void)
{
	struct test_conn c = connected();
	test_now_ms = 1020;
	int const held = utp_context_hold_time(c.ctx);
	int const held_again = utp_context_hold_time(c.ctx);
	test_expect(held == 1 && held_again == 0, "holding twice keeps the first sample");
	test_now_ms = 1030;
	test_received_us = 1010000;
	check_ack(data_acked(&c, 1000000), 1020000, 10000, "arrival time given");
	test_received_us = 0;
	check_ack(data_acked(&c, 1015000), 1020000, 5000, "arrival time unknown");
	utp_context_clear_time(c.ctx);
	check_ack(data_acked(&c, 1020000), 1030000, 10000, "time no longer held");
	utp_destroy(c.ctx);
}

// A packet arrives after the time was held: its ACK is stamped no earlier than the arrival, so
// the peer does not read the echo as an earlier copy's. Later reads stay at it.
static void check_arrival_after_hold(void)
{
	struct test_conn c = connected();
	test_now_ms = 1020;
	(void)utp_context_hold_time(c.ctx);
	test_now_ms = 1040;
	test_received_us = 1030000;
	check_ack(data_acked(&c, 1025000), 1030000, 5000, "arrival after the held time");
	test_received_us = 0;
	check_ack(data_acked(&c, 1028000), 1030000, 2000, "held time raised to the arrival");
	utp_context_clear_time(c.ctx);
	utp_destroy(c.ctx);
}

// utp_context_set_time() takes both clocks from the caller, and a nested
// call leaves the outer hold intact.
static void check_set_time(void)
{
	struct test_conn c = connected();
	ms_reads = 0;
	int const set = utp_context_set_time(c.ctx, 7000, 1040000);
	int const nested = utp_context_set_time(c.ctx, 8000, 1050000);
	check_ack(data_acked(&c, 1030000), 1040000, 10000, "held by utp_context_set_time()");
	test_expect(set == 1 && nested == 0 && ms_reads == 0,
		"set_time %d, nested %d, millisecond clock reads %d", set, nested, ms_reads);
	utp_context_clear_time(c.ctx);
	utp_destroy(c.ctx);
}

// A time set in a callback reaches the rest of the call.
static void check_set_in_callback(void)
{
	struct test_conn c = connected();
	set_in_read = 1;
	(void)data_acked(&c, (uint32_t)(test_now_ms * 1000));
	set_in_read = 0;
	test_expect(set_in_read_result == 1 && age_in_read == 500,
		"time set in UTP_ON_READ: delay age %u ms", age_in_read);
	utp_destroy(c.ctx);
}

// Without a set time or an arrival time ahead of the clock, a clock that
// steps back passes through. After a set time or a received_us ahead of the
// clock, reads stay at it until the clock catches up.
static void check_floor(void)
{
	struct test_conn c = connected();
	uint32_t const now_us = (uint32_t)(test_now_ms * 1000);
	(void)data_acked(&c, now_us);
	us_offset = -500000;
	check_ack(data_acked(&c, now_us - 600000), now_us - 500000, 100000, "clock 500 ms back, no set time");
	us_offset = 0;
	(void)data_acked(&c, now_us);

	(void)utp_context_set_time(c.ctx, test_now_ms + 1500, now_us + 1500000);
	utp_context_clear_time(c.ctx);
	check_ack(data_acked(&c, now_us), now_us + 1500000, 1500000, "clock 1.5 s behind a set time");
	test_now_ms += 1600;
	check_ack(data_acked(&c, now_us + 1500000), now_us + 1600000, 100000, "clock caught up");
	utp_destroy(c.ctx);
}

// The round-trip time sample uses the arrival time of the ACK.
static void check_rtt(void)
{
	struct test_conn c = connected();
	test_expect(utp_write(c.s, test_data, 100) == 100, "write 100 bytes");
	uint16_t const seq = test_seq_of(test_sent);
	uint64_t const sent_ms = test_now_ms;
	test_now_ms += 100;
	test_received_us = (sent_ms + 20) * 1000;
	test_conn_ack(&c, seq);
	test_received_us = 0;
	// The log comes before the sample is taken: the next ACK shows it.
	test_expect(utp_write(c.s, test_data, 100) == 100, "write 100 more bytes");
	test_now_ms += 20;
	test_conn_ack(&c, test_seq_of(test_sent));
	test_expect(rtt == 20, "ACK arrived 20 ms after the DATA, processed at 100 ms: rtt %ld ms", rtt);
	utp_destroy(c.ctx);
}

// A replaced clock is read as it is: neither a held time nor the floor of
// a set time carries over from the old one.
static void check_clock_replaced(void)
{
	struct test_conn c = connected();
	uint32_t const now_us = (uint32_t)(test_now_ms * 1000);
	(void)utp_context_set_time(c.ctx, test_now_ms + 1500, now_us + 1500000);
	utp_context_clear_time(c.ctx);
	utp_set_callback(c.ctx, UTP_GET_MICROSECONDS, on_us);
	check_ack(data_acked(&c, now_us), now_us, 0, "replaced clock behind a set time");

	(void)utp_context_hold_time(c.ctx);
	us_offset = 300000;
	utp_set_callback(c.ctx, UTP_GET_MICROSECONDS, on_us);
	check_ack(data_acked(&c, now_us), now_us + 300000, 300000, "replaced clock while the time is held");
	utp_destroy(c.ctx);
}

int main(void)
{
	check_arrival_and_hold();
	check_arrival_after_hold();
	check_set_time();
	check_set_in_callback();
	check_floor();
	check_clock_replaced();
	check_rtt();
	return test_result();
}
