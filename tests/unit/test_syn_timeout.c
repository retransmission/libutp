#include "utp_test.h"

#include <string.h>

enum { HEADER_SIZE = 20, UDP_MTU = 576, DATA_SIZE = UDP_MTU - HEADER_SIZE };
static uint64 on_connect(utp_callback_arguments *a)
{
	test_expect(utp_write(a->socket, test_data, DATA_SIZE) == DATA_SIZE,
		"connect callback writes a full data packet");
	return 0;
}

static void check_syn_timeout(uint16 seq)
{
	utp_context *ctx = test_context(UDP_MTU);
	test_random = seq;
	utp_set_callback(ctx, UTP_ON_CONNECT, on_connect);
	test_connect(ctx, &test_ipv4);

	byte syn[HEADER_SIZE];
	memcpy(syn, test_sent, sizeof syn);
	test_expect(test_sent_count == 1 && test_sent_len == sizeof syn &&
		test_seq_of(syn) == seq, "sent SYN with sequence %u", (unsigned)seq);

	// Leave the first SYN unacknowledged until its three-second timer expires.
	test_now_ms += 3000;
	utp_check_timeouts(ctx);
	test_expect(test_sent_count == 2 && test_sent_len == sizeof syn &&
		test_seq_of(test_sent) == seq, "retried SYN with sequence %u", (unsigned)seq);

	// ACK the retried SYN. The connect callback sends DATA before ACK
	// processing finishes. That DATA is outside the SYN's timed-out flight.
	test_now_ms += 10;
	struct test_pkt const ack = test_pkt(TEST_ST_STATE, test_conn_id_of(syn), 100, seq);
	test_receive_pkt(ctx, &test_ipv4, &ack);
	test_expect(test_sent_count == 3 && test_sent_len == UDP_MTU &&
		(test_sent[0] >> 4) == 0 && test_seq_of(test_sent) == (uint16)(seq + 1),
		"SYN %u: first DATA is sent once, got %zu sends total",
		(unsigned)seq, test_sent_count);

	utp_destroy(ctx);
}

int main(void)
{
	check_syn_timeout(1000);
	return test_result();
}
