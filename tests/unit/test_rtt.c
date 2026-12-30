/*
 * utp_get_rtt(): the socket's smoothed round trip time, in microseconds.
 */
#include "utp_test.h"

#include <stdlib.h>
#include <string.h>

// The RTT utp_get_rtt() gives, or -1 if it gives none.
static long rtt_of(utp_socket *s)
{
	uint32_t rtt = 0;
	return utp_get_rtt(s, &rtt) == 0 ? (long)rtt : -1;
}

// One packet, ACKed `us` microseconds after it was sent.
static void round_trip(struct test_conn *c, uint64_t us)
{
	(void)utp_write(c->s, test_data, 1000);
	test_advance_us(us);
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

// Without ACK timestamps, the shortest round trip decides which copy it answers.
static void check_resend_rtt(struct test_conn *c, uint64_t ack_us, size_t repairs)
{
	size_t const before = test_tlp_repairs;
	(void)utp_write(c->s, test_data, 1000);
	uint16_t const seq = test_seq_of(test_sent);
	// the tail loss probe resends it
	size_t const sent = test_sent_count;
	for (int ms = 0; ms < 1000 && test_sent_count == sent; ms++) {
		test_now_ms++;
		utp_check_timeouts(c->ctx);
	}
	test_expect(test_sent_count == sent + 1 && test_seq_of(test_sent) == seq,
		"rtt: %u is resent by the tail loss probe", seq);
	test_advance_us(ack_us);
	struct test_pkt p = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	p.ack_nr = seq;
	p.tv_usec = p.reply_micro = 0;
	test_receive_pkt(c->ctx, c->peer, &p);
	test_expect(test_tlp_repairs - before == repairs, "rtt: an ACK %llu us after the resend %s it",
		(unsigned long long)ack_us, repairs ? "answers" : "does not answer");
}

static void check_shortest_rtt(void)
{
	struct {
		uint64_t sample_us;
		uint64_t ack_us;
		size_t repairs;
	} const cases[] = {
		// An ACK before a 1.9 ms round trip ends answers the earlier copy.
		{1900, 1500, 0},
		{1900, 2500, 1},
		// A sub-millisecond round trip also sets the resend threshold.
		{700, 600, 0},
		{700, 800, 1},
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		struct test_conn c = test_connected(&test_ipv4, 1452, 2, 0x1001);
		for (int j = 0; j < 20; j++) round_trip(&c, cases[i].sample_us);
		check_resend_rtt(&c, cases[i].ack_us, cases[i].repairs);
		utp_destroy(c.ctx);
	}
	// A round trip past 2^32 us neither wraps to a short one in the history nor pins it high.
	struct test_conn c = test_connected(&test_ipv4, 1452, 2, 0x1001);
	for (int i = 0; i < 20; i++) round_trip(&c, 1900);
	round_trip(&c, 4294967296ULL + 500);
	for (int i = 0; i < 200; i++) round_trip(&c, 1900);
	check_resend_rtt(&c, 1000, 0);
	check_resend_rtt(&c, 2500, 1);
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

// The peer gets each packet one round trip after its first copy went out:
// 10 ms, then 1.5 s for packets sent after 1 s. Once a ms it acks all that
// arrived, echoing the timestamp of the last, as deferred ACKs do. rto must
// learn the new round trip, or every round trip times out.
static void check_round_trip_rises(void)
{
	struct test_conn c = test_connected(&test_ipv4, 1452, 10, 0x1001);
	static uint64_t first_sent_us[65536];
	memset(first_sent_us, 0, sizeof first_sent_us);
	size_t seen = test_sent_count;
	uint16_t arrived = c.peer_ack;
	uint64_t const step_us = (test_now_ms + 1000) * 1000;
	for (int ms = 0; ms < 60000; ms++) {
		(void)utp_write(c.s, test_data, sizeof test_data);
		for (; seen < test_sent_count; seen++) {
			const uint8_t *h = test_sent_nth(seen)->head;
			uint16_t const seq = test_seq_of(h);
			if (test_type_of(h) == TEST_ST_DATA && first_sent_us[seq] == 0)
				first_sent_us[seq] = test_now_ms * 1000 + 1;
		}
		uint64_t const now_us = test_now_ms * 1000;
		uint16_t last = arrived;
		for (;;) {
			uint64_t const sent = first_sent_us[(uint16_t)(last + 1)];
			uint64_t const rtt_us = sent - 1 < step_us ? 10000 : 1500000;
			if (sent == 0 || sent - 1 + rtt_us > now_us) break;
			last++;
		}
		if (last != arrived) {
			arrived = last;
			c.peer_ack = arrived;
			struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
			uint32_t const stamp = (uint32_t)(first_sent_us[arrived] - 1);
			ack.tv_usec = (uint32_t)now_us;
			ack.reply_micro = (uint32_t)now_us - stamp;
			test_receive_pkt(c.ctx, c.peer, &ack);
		}
		test_now_ms++;
		utp_check_timeouts(c.ctx);
	}
	test_expect(rtt_of(c.s) >= 1000000 && test_timeouts <= 3,
		"rtt rises to 1.5 s: learned (got %ld us), at most 3 timeouts (got %zu)", rtt_of(c.s), test_timeouts);
	utp_destroy(c.ctx);
}

static int max_delay_sample;
static uint64_t on_delay_sample(utp_callback_arguments *a)
{
	if (a->sample_ms > max_delay_sample) max_delay_sample = a->sample_ms;
	return 0;
}

// UTP_ON_DELAY_SAMPLE reports our delay before the clock drift penalty. The
// peer's reported delay falls 10 ms per 100 ms round trip, a drift of -500 ms
// per 5 s, well past the -200 ms where the penalty starts. Our own delay
// stays 0 once the delay bases settle; the drift average passes -200 ms
// within 30 s, so 100 s on the penalty applies. It rises to 42.9 ms, a seventh
// of what is past -200 ms: that shrinks the window over a target of 41 ms, but
// not under one of 45 ms.
static void check_delay_sample_drift(void)
{
	struct test_conn c = test_connected(&test_ipv4, 1452, 0, 0x1001);
	utp_set_callback(c.ctx, UTP_ON_DELAY_SAMPLE, on_delay_sample);
	utp_socket_stats const *st = utp_get_stats(c.s);
	uint64_t cut_bytes[2] = { 0 }; // when each target is set
	uint32_t reply_micro = 100000000;
	for (int i = 0; i < 3000; i++) {
		if (i == 1000) max_delay_sample = 0;
		if (i == 2000 || i == 2500) {
			cut_bytes[i == 2500] = st->delay_cut_bytes;
			(void)utp_setsockopt(c.s, UTP_TARGET_DELAY, i == 2000 ? 45000 : 41000);
		}
		(void)utp_write(c.s, test_data, 1000);
		test_now_ms += 100;
		test_conn_state(&c, test_seq_of(test_sent), 0, reply_micro);
		reply_micro -= 10000;
	}
	test_expect(max_delay_sample == 0, "delay sample under clock drift: 0 ms, got %d", max_delay_sample);
	unsigned long long const under = cut_bytes[1] - cut_bytes[0];
	unsigned long long const over = st->delay_cut_bytes - cut_bytes[1];
	test_expect(under == 0 && over > 0,
		"the penalty for clock drift takes %llu bytes under the target, and %llu over it", under,
		over);
	utp_destroy(c.ctx);
}

int main(void)
{
	check_rtt();
	check_short_rtt();
	check_sub_ms_rtt();
	check_shortest_rtt();
	check_rtt_at_connect();
	check_delay_sample_drift();
	check_clock_back();
	check_round_trip_rises();
	return test_result();
}
