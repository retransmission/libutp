// utp_close() frees a socket that was never connected, and reports it. No other
// call can: such a socket is not among those utp_check_timeouts() and
// utp_destroy() walk.

#include "utp_test.h"

int main(void)
{
	utp_context *ctx = test_context(0);
	test_track(ctx);
	utp_close(utp_create_socket(ctx));
	test_expect(test_on_destroying == 1, "close before connect: UTP_STATE_DESTROYING %d times, want 1",
		test_on_destroying);
	utp_destroy(ctx);
	return test_result();
}
