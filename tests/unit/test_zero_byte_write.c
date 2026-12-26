/*
 * A write of 0 bytes sends and queues no packet: every ST_DATA packet has a payload (BEP 29).
 */
#include "utp_test.h"

int main(void)
{
	enum { SYN_SEQ = 1000 };
	struct test_conn c = test_connected(&test_ipv4, 1452, 10, SYN_SEQ);
	size_t const before = test_sent_count;

	for (int i = 0; i < 5; i++) {
		test_expect(utp_write(c.s, test_data, 0) == 0, "zero-byte write %d returns 0", i);
	}
	test_expect(test_sent_count == before, "zero-byte writes send nothing (%zu packets)",
		test_sent_count - before);

	// no empty packet is queued either: Nagle would hold this byte behind one
	test_expect(utp_write(c.s, test_data, 1) == 1, "one-byte write");
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == SYN_SEQ + 1,
		"the next byte goes out at once, numbered after the SYN (%zu packets, seq_nr %u)",
		test_sent_count - before, test_seq_of(test_sent));
	utp_destroy(c.ctx);
	return test_result();
}
