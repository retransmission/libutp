#include "utp_test.h"

#include <stdlib.h>

// The conn_id and seq_nr of a SYN that libutp's own UTP_GET_RANDOM drew
static uint32_t draw_syn(void)
{
	utp_context *ctx = test_context(1452);
	(void)test_connect(ctx, &test_ipv4);
	uint32_t const drawn = (uint32_t)test_conn_id_of(test_sent) << 16 | test_seq_of(test_sent);
	utp_destroy(ctx);
	return drawn;
}

int main(void)
{
	// the application's rand() sequence, the same in every run without srand()
	srand(1);
	int const expected_rand = rand();
	srand(1);
	uint32_t const first = draw_syn();
	int const after_first = rand();
	srand(1);
	uint32_t const second = draw_syn();
	test_expect(first != second, "the same rand() seed gives other default random numbers");
	test_expect(after_first == expected_rand,
		"default random leaves the application's rand() alone");
	return test_result();
}
