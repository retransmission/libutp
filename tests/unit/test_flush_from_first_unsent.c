#include "utp_test.h"

#include <string.h>

int main(void)
{
	enum { HEADER = 20, UDP_MTU = 1452, DATA_SIZE = UDP_MTU - HEADER };
	utp_context *ctx = test_context(UDP_MTU);
	test_set_random(ctx, 65529); // conn_seed, then the SYN's seq_nr 65530
	utp_socket *s = test_connect(ctx, &test_ipv4);
	byte syn[HEADER];
	memcpy(syn, test_sent, sizeof syn);
	test_receive_ack(ctx, &test_ipv4, syn, test_seq_of(syn));

	test_expect(utp_write(s, test_data, DATA_SIZE) == DATA_SIZE &&
		test_sent_count == 2 && test_seq_of(test_sent) == 65531, "send first DATA");
	test_now_ms += 20;
	test_receive_ack(ctx, &test_ipv4, syn, 65531);
	for (int i = 0; i < 2; i++)
		(void)utp_write(s, test_data, DATA_SIZE);
	test_expect(test_sent_count == 4 && test_seq_of(test_sent) == 65533, "send two more DATA");
	test_now_ms += 20;
	test_receive_ack(ctx, &test_ipv4, syn, 65533);
	for (int i = 0; i < 3; i++)
		(void)utp_write(s, test_data, DATA_SIZE);
	test_expect(test_sent_count == 7 && test_seq_of(test_sent) == 0,
		"leave three packets in flight across the wrap, got %zu sends, last %u",
		test_sent_count, (unsigned)test_seq_of(test_sent));
	utp_check_timeouts(ctx);
	test_expect(test_sent_count == 7, "flushing skips the outstanding packets");

	test_now_ms += 1000;
	utp_check_timeouts(ctx);
	test_expect(test_sent_count == 8 && test_seq_of(test_sent) == 65534,
		"timeout retransmits the oldest packet");
	test_now_ms += 20;
	test_receive_ack(ctx, &test_ipv4, syn, 65534);
	test_expect(test_sent_count == 9 && test_seq_of(test_sent) == 65535,
		"the fast timeout ACK path resends the next packet");
	// The fast timeout path resends one packet per ACK. The window has room for
	// one more: the next flush has to find sequence zero across the wrap.
	test_now_ms += 500; // utp_check_timeouts() runs at most every 500 ms
	utp_check_timeouts(ctx);
	test_expect(test_sent_count == 10 && test_seq_of(test_sent) == 0,
		"flushing resends the marked packet after the wrap, got %zu sends, last %u",
		test_sent_count, (unsigned)test_seq_of(test_sent));

	utp_destroy(ctx);
	return test_result();
}
