#include "utp_test.h"

int main(void)
{
	enum { HEADER = 20, UDP_MTU = 576, DATA_SIZE = UDP_MTU - HEADER };
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, 0, 65533);

	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE &&
		test_sent_count == 2 && test_seq_of(test_sent) == 65534, "send first DATA");
	test_now_ms += 20;
	test_conn_ack(&c, 65534);
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE &&
		test_sent_count == 3 && test_seq_of(test_sent) == 65535, "send the last DATA before sequence wrap");
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE &&
		test_sent_count == 4 && test_seq_of(test_sent) == 0, "leave two packets in flight across the wrap");
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == 4, "flushing skips both outstanding packets");

	test_now_ms += 1000;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == 5 && test_seq_of(test_sent) == 65535,
		"timeout retransmits the oldest packet across the wrap");
	test_now_ms += 20;
	test_conn_ack(&c, 65535);
	// The timeout marked sequence zero for resending too. By the next check,
	// one RTO (250 ms) after the ACK, it has gone out again across the wrap.
	test_now_ms += 250;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count >= 6 && test_seq_of(test_sent) == 0,
		"advancing the ACK releases the second marked packet");

	utp_destroy(c.ctx);
	return test_result();
}
