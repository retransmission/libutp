/*
 * utp_get_rtt(): the socket's smoothed round trip time, in microseconds.
 */
#include "utp_test.h"

#include <stdlib.h>
#include <string.h>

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

// The peer gets each packet one round trip after its first copy went out:
// 10 ms, then 1.5 s for packets sent after 1 s. Once a ms it acks all that
// arrived, echoing the timestamp of the last, as deferred ACKs do. rto must
// learn the new round trip, or every round trip times out.
static void check_round_trip_rises(void)
{
	struct test_conn c = test_connected(&test_ipv4, 1452, 10, 0x1001);
	static uint64 first_sent_us[65536];
	memset(first_sent_us, 0, sizeof first_sent_us);
	size_t seen = test_sent_count;
	uint16 arrived = c.peer_ack;
	uint64 const step_us = (test_now_ms + 1000) * 1000;
	for (int ms = 0; ms < 60000; ms++) {
		(void)utp_write(c.s, test_data, sizeof test_data);
		for (; seen < test_sent_count; seen++) {
			const byte *h = test_sent_nth(seen)->head;
			uint16 const seq = test_seq_of(h);
			if (test_type_of(h) == TEST_ST_DATA && first_sent_us[seq] == 0)
				first_sent_us[seq] = test_now_ms * 1000 + 1;
		}
		uint64 const now_us = test_now_ms * 1000;
		uint16 last = arrived;
		for (;;) {
			uint64 const sent = first_sent_us[(uint16)(last + 1)];
			uint64 const rtt_us = sent - 1 < step_us ? 10000 : 1500000;
			if (sent == 0 || sent - 1 + rtt_us > now_us) break;
			last++;
		}
		if (last != arrived) {
			arrived = last;
			c.peer_ack = arrived;
			struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
			uint32 const stamp = (uint32)(first_sent_us[arrived] - 1);
			ack.tv_usec = (uint32)now_us;
			ack.reply_micro = (uint32)now_us - stamp;
			test_receive_pkt(c.ctx, c.peer, &ack);
		}
		test_now_ms++;
		utp_check_timeouts(c.ctx);
	}
	test_expect(rtt_of(c.s) >= 1000000 && test_timeouts <= 3,
		"rtt rises to 1.5 s: learned (got %ld us), at most 3 timeouts (got %zu)", rtt_of(c.s), test_timeouts);
	utp_destroy(c.ctx);
}

// The peer misses two packets of a flight, and acks at most the 30 packets past the first: it sends
// a 4-byte selective ACK, as an older libutp does. The rest wait at the peer for the resends, which
// take 5 s each. Their late ACK gives no RTT sample, whether by ack_nr or by the selective ACK. The
// next packets give samples again.
static void check_held_packets(void)
{
	enum { FLIGHT = 80, REPORTED = 30, AFTER_SECOND = 20, RTT_MS = 20, HELD_MS = 5000 };
	struct test_conn c = test_connected(&test_ipv4, 576, RTT_MS, 0x1001);
	uint16 first = 0;
	size_t sent = 0;
	for (int round = 0; round < 50; round++) {
		sent = test_conn_fill(&c, &first);
		if (sent >= FLIGHT) break;
		test_now_ms += RTT_MS;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	test_expect(sent >= FLIGHT, "held packets: a flight of %d, got %zu", (int)FLIGHT, sent);
	uint16 const last = test_seq_of(test_sent);
	uint16 const second = (uint16)(last - AFTER_SECOND);

	test_now_ms += RTT_MS;
	test_conn_sack(&c, (uint16)(first - 1), (1u << REPORTED) - 1);
	long const rtt = rtt_of(c.s);
	test_expect(rtt == RTT_MS * 1000, "held packets: %d ms before the loss, got %ld us",
		(int)RTT_MS, rtt);

	// The resend of `first` arrives
	test_now_ms += HELD_MS;
	test_conn_sack(&c, (uint16)(second - 1), (1u << AFTER_SECOND) - 1);
	test_expect(rtt_of(c.s) == rtt, "held packets: the late ACK leaves the RTT at %ld us, got %ld",
		rtt, rtt_of(c.s));

	// The resend of `second` arrives
	test_now_ms += HELD_MS;
	test_conn_ack(&c, last);
	test_expect(rtt_of(c.s) == rtt, "held packets: the last ACK leaves the RTT at %ld us, got %ld",
		rtt, rtt_of(c.s));

	round_trip(&c, 2 * RTT_MS * 1000);
	test_expect(rtt_of(c.s) > rtt, "held packets: the next packets give samples, got %ld us",
		rtt_of(c.s));
	utp_destroy(c.ctx);
}

// A round trip longer than the timeout: the oldest packet goes out again, and then the ACK of the
// first copies comes. The peer held nothing, so the packets sent once give RTT samples.
static void check_late_ack_of_first_copies(void)
{
	enum { LATE_MS = 1000 };
	struct test_conn c = test_connected(&test_ipv4, 576, 20, 0x1001);
	uint16 first = 0;
	size_t const sent = test_conn_fill(&c, &first);
	uint16 const last = test_seq_of(test_sent);
	uint32 const stamp = test_be32(test_sent + 4);
	size_t const before = test_sent_count;
	test_now_ms += LATE_MS;
	utp_check_timeouts(c.ctx);
	test_expect(sent > 1 && test_sent_count > before && test_seq_of(test_sent_nth(before)->head) == first,
		"late ACK: %zu packets, then the oldest again (%zu sends)", sent, test_sent_count - before);

	test_now_ms += 1;
	c.peer_ack = last;
	struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	ack.reply_micro = ack.tv_usec - stamp;
	test_receive_pkt(c.ctx, c.peer, &ack);
	test_expect(rtt_of(c.s) > 100000, "late ACK: the RTT rises from 20 ms, got %ld us", rtt_of(c.s));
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
	check_round_trip_rises();
	check_held_packets();
	check_late_ack_of_first_copies();
	return test_result();
}
