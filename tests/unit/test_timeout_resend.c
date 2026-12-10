/*
 * After a DATA timeout, each packet of the timed-out flight is resent once.
 * Two paths resend it: the fast timeout-retry on each ACK, and
 * flush_packets() as the window opens again.
 */
#include "utp_test.h"

#include <string.h>

enum { HEADER_SIZE = 20, UDP_MTU = 1452, DATA_SIZE = UDP_MTU - HEADER_SIZE, RTT_MS = 20, FLIGHT = 6 };

// DATA sends per seq_nr, low byte
static unsigned data_sends[256];

static uint64 on_sendto(utp_callback_arguments *a)
{
	if ((a->buf[0] >> 4) == 0) data_sends[test_seq_of(a->buf) & 0xff]++;
	return test_on_sendto(a);
}

// `seq`: the SYN's seq_nr
static void check_flight_resent_once(uint16 seq)
{
	utp_context *ctx = test_context(UDP_MTU);
	utp_set_callback(ctx, UTP_SENDTO, on_sendto);
	test_set_random(ctx, (uint32)seq - 1); // conn_seed, then the SYN's seq_nr
	utp_socket *s = test_connect(ctx, &test_ipv4);
	byte syn[HEADER_SIZE];
	memcpy(syn, test_sent, sizeof syn);
	test_now_ms += RTT_MS;
	test_receive_ack(ctx, &test_ipv4, syn, test_seq_of(syn));

	// grow the window to FLIGHT packets, one round trip at a time
	uint16 first = 0;
	size_t n = 0;
	for (int round = 0; round < 64 && n < FLIGHT; round++) {
		size_t const before = test_sent_count;
		for (size_t i = 0; i < FLIGHT && utp_write(s, test_data, DATA_SIZE) == DATA_SIZE; i++) {}
		n = test_sent_count - before;
		first = (uint16)(test_seq_of(test_sent) - n + 1);
		if (n >= FLIGHT) break;
		test_now_ms += RTT_MS;
		test_receive_ack(ctx, &test_ipv4, syn, test_seq_of(test_sent));
	}
	test_expect(n >= FLIGHT, "%zu packets in flight", n);

	// the whole flight times out
	memset(data_sends, 0, sizeof data_sends);
	test_now_ms += 3000;
	utp_check_timeouts(ctx);
	test_expect(data_sends[first & 0xff] == 1, "timeout resends the oldest packet");

	// a duplicate ACK of the packet before the flight acknowledges nothing
	size_t const before = test_sent_count;
	test_now_ms += RTT_MS;
	test_receive_ack(ctx, &test_ipv4, syn, (uint16)(first - 1));
	test_expect(test_sent_count == before, "SYN %u: duplicate ACK resends nothing, got %zu sends", (unsigned)seq,
		test_sent_count - before);

	// ack the flight one packet at a time; write as an application does when the socket
	// turns writable, so flush_packets() resends part of the flight ahead of the ACKs
	for (size_t i = 0; i < n; i++) {
		test_now_ms += RTT_MS;
		test_receive_ack(ctx, &test_ipv4, syn, (uint16)(first + i));
		utp_check_timeouts(ctx);
		(void)utp_write(s, test_data, DATA_SIZE);
	}
	int once = 1;
	for (size_t i = 0; i < n; i++)
		if (data_sends[(first + i) & 0xff] != 1) {
			once = 0;
			test_expect(0, "packet %zu of the flight resent %u times", i, data_sends[(first + i) & 0xff]);
		}
	test_expect(once, "each packet of the timed-out flight is resent exactly once");
	utp_destroy(ctx);
}

int main(void)
{
	check_flight_resent_once(1000);
	check_flight_resent_once(40000);
	return test_result();
}
