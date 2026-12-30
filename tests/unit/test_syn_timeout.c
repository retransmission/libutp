#include "utp_test.h"

#include <string.h>

enum { HEADER_SIZE = 20, UDP_MTU = 576, DATA_SIZE = UDP_MTU - HEADER_SIZE };
static uint64_t on_connect(utp_callback_arguments *a)
{
	test_expect(utp_write(a->socket, test_data, DATA_SIZE) == DATA_SIZE,
		"connect callback writes a full data packet");
	return 0;
}

static void check_syn_timeout(uint16_t seq)
{
	utp_context *ctx = test_context(UDP_MTU);
	test_set_random(ctx, (uint32_t)seq - 1); // conn_seed, then the SYN's seq_nr
	utp_set_callback(ctx, UTP_ON_CONNECT, on_connect);
	test_connect(ctx, &test_ipv4);

	uint8_t syn[HEADER_SIZE];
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
	struct test_pkt const syn_ack = test_pkt(TEST_ST_STATE, test_conn_id_of(syn), 100, seq);
	test_receive_pkt(ctx, &test_ipv4, &syn_ack);
	test_expect(test_sent_count == 3 && test_sent_len == UDP_MTU &&
		(test_sent[0] >> 4) == 0 && test_seq_of(test_sent) == (uint16_t)(seq + 1),
		"SYN %u: first DATA is sent once, got %zu sends total",
		(unsigned)seq, test_sent_count);

	utp_destroy(ctx);
}

// A DATA flight times out and an ACK then acks all of it. New DATA sent
// after that is outside the timed-out flight: an ACK that acks nothing new
// must not resend it.
static void check_data_timeout_acked_in_full(uint16_t seq)
{
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, 20, seq);
	test_conn_grow(&c, 3);
	uint16_t first;
	const size_t n = test_conn_fill(&c, &first);
	test_expect(n >= 2, "SYN %u: a flight of %zu packets", (unsigned)seq, n);
	const uint16_t last = (uint16_t)(first + n - 1);

	test_now_ms += 3000;
	utp_check_timeouts(c.ctx);
	test_expect(test_seq_of(test_sent) == first, "SYN %u: timeout resends packet %u",
		(unsigned)seq, (unsigned)first);
	test_now_ms += 20;
	test_conn_ack(&c, last);

	size_t before = test_sent_count;
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE && test_sent_count == before + 1 &&
		test_seq_of(test_sent) == (uint16_t)(last + 1), "SYN %u: new DATA %u goes out",
		(unsigned)seq, (unsigned)(uint16_t)(last + 1));
	before = test_sent_count;
	test_now_ms += 20;
	test_conn_ack(&c, last);
	test_expect(test_sent_count == before,
		"SYN %u: duplicate ACK does not resend new DATA, got %zu sends, last %u",
		(unsigned)seq, test_sent_count - before, (unsigned)test_seq_of(test_sent));
	utp_destroy(c.ctx);
}

int main(void)
{
	check_syn_timeout(1000);
	check_data_timeout_acked_in_full(1000);
	check_syn_timeout(50000); // more than half the seq_nr space from 1
	check_syn_timeout(65535); // the first DATA wraps to 0
	check_data_timeout_acked_in_full(50000);
	check_data_timeout_acked_in_full(65535);
	return test_result();
}
