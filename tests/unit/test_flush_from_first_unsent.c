#include "utp_test.h"

int main(void)
{
	enum { HEADER = 20, UDP_MTU = 576, DATA_SIZE = UDP_MTU - HEADER };
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, 0, 65531);

	// Two round trips grow the window to fit three packets.
	for (size_t flight = 1; flight <= 2; flight *= 2) {
		test_expect(utp_write(c.s, test_data, flight * DATA_SIZE) == (ssize_t)(flight * DATA_SIZE),
			"grow the send window to %zu packets", 2 * flight);
		test_now_ms += 20;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	test_expect(test_seq_of(test_sent) == 65534, "ACK everything before the last seq_nr ahead of the wrap");
	size_t const before = test_sent_count;
	test_expect(utp_write(c.s, test_data, 3 * DATA_SIZE) == 3 * DATA_SIZE &&
		test_sent_count == before + 3 && test_seq_of(test_sent) == 1,
		"leave three packets in flight across the wrap");
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before + 3, "flushing skips the outstanding packets");

	test_now_ms += 1000;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before + 4 && test_seq_of(test_sent) == 65535,
		"timeout retransmits the oldest packet across the wrap");

	// The timeout marked 0 and 1 for resending too. The ACK doubles the window to two packets,
	// and both go out. The fast timeout-retry resends at most one packet per ACK, so at least 1
	// comes from flush_packets(), which starts at the cursor the timeout set: 65535, across the wrap.
	size_t const ack_sent = test_sent_count;
	test_now_ms += 20;
	test_conn_ack(&c, 65535);
	test_expect(test_sent_count == ack_sent + 2 && test_seq_of(test_sent_nth(ack_sent)->head) == 0 &&
		test_seq_of(test_sent) == 1, "the ACK resends 0 and 1 across the wrap (sent %zu)",
		test_sent_count - ack_sent);

	utp_destroy(c.ctx);
	return test_result();
}
