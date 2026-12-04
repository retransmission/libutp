/*
 * UTP_RTT: the socket's smoothed round trip time, read with utp_getsockopt().
 */
#include "utp_test.h"

#include <string.h>

static void check_rtt(void)
{
	utp_context *ctx = test_context(1452);
	utp_socket *s = test_connect(ctx, &test_ipv4);
	byte syn[20];
	memcpy(syn, test_sent, sizeof syn);

	test_expect(utp_getsockopt(s, UTP_RTT) == 0, "rtt: 0 before any ACK, got %d",
		utp_getsockopt(s, UTP_RTT));

	// The first sample is taken as it is.
	test_now_ms += 20;
	test_receive_ack(ctx, &test_ipv4, syn, test_seq_of(syn));
	test_expect(utp_getsockopt(s, UTP_RTT) == 20, "rtt: first sample 20, got %d",
		utp_getsockopt(s, UTP_RTT));

	// Later ones move it by an eighth of the difference, to 22.5 ms, read in whole ms.
	(void)utp_write(s, test_data, 1000);
	test_now_ms += 40;
	test_receive_ack(ctx, &test_ipv4, syn, test_seq_of(test_sent));
	test_expect(utp_getsockopt(s, UTP_RTT) == 22, "rtt: smoothed to 22, got %d",
		utp_getsockopt(s, UTP_RTT));

	// It is read-only, and a socket option only.
	test_expect(utp_setsockopt(s, UTP_RTT, 5) == -1, "rtt: setsockopt refuses it");
	test_expect(utp_getsockopt(s, UTP_RTT) == 22, "rtt: unchanged by setsockopt");
	test_expect(utp_context_get_option(ctx, UTP_RTT) == -1, "rtt: not a context option");

	utp_destroy(ctx);
}

// One packet, ACKed `ms` milliseconds after it was sent.
static void round_trip(utp_context *ctx, utp_socket *s, const byte *syn, uint64 ms)
{
	(void)utp_write(s, test_data, 1000);
	test_now_ms += ms;
	test_receive_ack(ctx, &test_ipv4, syn, test_seq_of(test_sent));
}

// The average keeps the fractions of a millisecond its eighths add up to.
static void check_short_rtt(void)
{
	utp_context *ctx = test_context(1452);
	utp_socket *s = test_connect(ctx, &test_ipv4);
	byte syn[20];
	memcpy(syn, test_sent, sizeof syn);
	test_now_ms += 7;
	test_receive_ack(ctx, &test_ipv4, syn, test_seq_of(syn));
	for (int i = 0; i < 40; i++) round_trip(ctx, s, syn, 3);
	test_expect(utp_getsockopt(s, UTP_RTT) == 3, "rtt after 3 ms round trips: 3, got %d",
		utp_getsockopt(s, UTP_RTT));
	for (int i = 0; i < 40; i++) round_trip(ctx, s, syn, 6);
	test_expect(utp_getsockopt(s, UTP_RTT) == 6, "rtt after 6 ms round trips: 6, got %d",
		utp_getsockopt(s, UTP_RTT));
	utp_destroy(ctx);
}

// A first sample under 1 ms is still the first: the next one is averaged in.
static void check_sub_ms_rtt(void)
{
	utp_context *ctx = test_context(1452);
	utp_socket *s = test_connect(ctx, &test_ipv4);
	byte syn[20];
	memcpy(syn, test_sent, sizeof syn);
	test_receive_ack(ctx, &test_ipv4, syn, test_seq_of(syn));
	test_expect(utp_getsockopt(s, UTP_RTT) == 0, "rtt after a 0 ms round trip: 0, got %d",
		utp_getsockopt(s, UTP_RTT));
	round_trip(ctx, s, syn, 8);
	test_expect(utp_getsockopt(s, UTP_RTT) == 1, "rtt after 0 and 8 ms: 1, got %d",
		utp_getsockopt(s, UTP_RTT));
	utp_destroy(ctx);
}

int main(void)
{
	check_rtt();
	check_short_rtt();
	check_sub_ms_rtt();
	return test_result();
}
