/*
 * utp_get_rtt(): the socket's smoothed round trip time, in microseconds.
 */
#include "utp_test.h"

#include <stdlib.h>

// The RTT utp_get_rtt() gives, or -1 if it gives none.
static long rtt_of(utp_socket *s)
{
	uint32 rtt = 0;
	return utp_get_rtt(s, &rtt) == 0 ? (long)rtt : -1;
}

// One packet, ACKed `us` microseconds after it was sent.
static void round_trip(struct test_conn *c, uint64 us)
{
	(void)utp_write(c->s, test_data, 1000);
	test_now_extra_us += us;
	test_now_ms += test_now_extra_us / 1000;
	test_now_extra_us %= 1000;
	test_conn_ack(c, test_seq_of(test_sent));
}

static void check_rtt(void)
{
	utp_context *ctx = test_context(1452);
	utp_socket *s = test_connect(ctx, &test_ipv4);
	test_expect(rtt_of(s) == -1, "rtt: none before any ACK, got %ld", rtt_of(s));
	utp_destroy(ctx);

	// The first sample is taken as it is.
	struct test_conn c = test_connected(&test_ipv4, 1452, 20, 0x1001);
	test_expect(rtt_of(c.s) == 20000, "rtt: first sample 20000 us, got %ld", rtt_of(c.s));

	// Later ones move it by an eighth of the difference.
	round_trip(&c, 40000);
	test_expect(rtt_of(c.s) == 22500, "rtt: smoothed to 22500 us, got %ld", rtt_of(c.s));
	utp_destroy(c.ctx);
}

// The average follows the samples, also back down, to within the 7 us its
// truncated eighths can leave.
static void check_short_rtt(void)
{
	struct test_conn c = test_connected(&test_ipv4, 1452, 7, 0x1001);
	for (int i = 0; i < 60; i++) round_trip(&c, 3900);
	long const up = rtt_of(c.s);
	test_expect(labs(up - 3900) <= 7, "rtt after 3.9 ms round trips: %ld us", up);
	for (int i = 0; i < 60; i++) round_trip(&c, 3000);
	long const down = rtt_of(c.s);
	test_expect(labs(down - 3000) <= 7, "rtt after 3 ms round trips: %ld us", down);
	utp_destroy(c.ctx);
}

// A first sample of 0 is a sample, and a LAN's sub-ms round trips read as such.
static void check_sub_ms_rtt(void)
{
	struct test_conn c = test_connected(&test_ipv4, 1452, 0, 0x1001);
	test_expect(rtt_of(c.s) == 0, "rtt after a 0 us round trip: 0, got %ld", rtt_of(c.s));
	for (int i = 0; i < 60; i++) round_trip(&c, 900);
	long const rtt = rtt_of(c.s);
	test_expect(labs(rtt - 900) <= 7, "rtt after 0.9 ms round trips: %ld us", rtt);
	utp_destroy(c.ctx);
}

static long rtt_at_connect;
static void read_rtt_at_connect(utp_socket *s, int state)
{
	if (state == UTP_STATE_CONNECT) rtt_at_connect = rtt_of(s);
}

// UTP_STATE_CONNECT comes after the SYN-ACK's sample is taken.
static void check_rtt_at_connect(void)
{
	rtt_at_connect = -2;
	test_on_state = read_rtt_at_connect;
	struct test_conn c = test_connected(&test_ipv4, 1452, 30, 0x1001);
	test_on_state = NULL;
	test_expect(rtt_at_connect == 30000, "rtt at connect: 30000 us, got %ld", rtt_at_connect);
	utp_destroy(c.ctx);
}

// A clock that steps back gives no sample.
static void check_clock_back(void)
{
	struct test_conn c = test_connected(&test_ipv4, 1452, 20, 0x1001);
	(void)utp_write(c.s, test_data, 1000);
	test_now_ms -= 5;
	test_conn_ack(&c, test_seq_of(test_sent));
	test_expect(rtt_of(c.s) == 20000, "rtt after a clock step back: 20000 us, got %ld", rtt_of(c.s));
	utp_destroy(c.ctx);
}

// A timeout marks the whole flight lost but resends only the oldest packet.
// The ACK that answers that resend also acks the next one, sent once 3 s
// before: its time includes the outage, so it gives no sample.
static void check_timed_out_flight(void)
{
	// test_conn_grow() acks 10 ms after sending
	struct test_conn c = test_connected(&test_ipv4, 1452, 10, 0x1001);
	test_conn_grow(&c, 2);
	uint16 first;
	size_t const n = test_conn_fill(&c, &first);
	test_expect(n >= 2, "2 packets in flight, got %zu", n);
	test_now_ms += 3000;
	utp_check_timeouts(c.ctx);
	test_now_ms += 10;
	test_conn_ack(&c, (uint16)(first + 1));
	test_expect(rtt_of(c.s) == 10000, "rtt after a timed-out flight: 10000 us, got %ld", rtt_of(c.s));
	utp_destroy(c.ctx);
}

static int max_delay_sample;
static uint64 on_delay_sample(utp_callback_arguments *a)
{
	if (a->sample_ms > max_delay_sample) max_delay_sample = a->sample_ms;
	return 0;
}

// UTP_ON_DELAY_SAMPLE reports our delay before the clock drift penalty. The
// peer's reported delay falls 10 ms per 100 ms round trip, a drift of -500 ms
// per 5 s, well past the -200 ms where the penalty starts. Our own delay
// stays 0 once the delay bases settle; the drift average passes -200 ms
// within 30 s, so 100 s on the penalty applies.
static void check_delay_sample_drift(void)
{
	struct test_conn c = test_connected(&test_ipv4, 1452, 0, 0x1001);
	utp_set_callback(c.ctx, UTP_ON_DELAY_SAMPLE, on_delay_sample);
	uint32 reply_micro = 100000000;
	for (int i = 0; i < 3000; i++) {
		if (i == 1000) max_delay_sample = 0;
		(void)utp_write(c.s, test_data, 1000);
		test_now_ms += 100;
		c.peer_ack = test_seq_of(test_sent);
		struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
		ack.reply_micro = reply_micro;
		reply_micro -= 10000;
		test_receive_pkt(c.ctx, c.peer, &ack);
	}
	test_expect(max_delay_sample == 0, "delay sample under clock drift: 0 ms, got %d", max_delay_sample);
	utp_destroy(c.ctx);
}

int main(void)
{
	check_rtt();
	check_short_rtt();
	check_sub_ms_rtt();
	check_rtt_at_connect();
	check_delay_sample_drift();
	check_clock_back();
	check_timed_out_flight();
	return test_result();
}
