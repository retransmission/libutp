// utp_close() frees a socket that was never connected, and reports it. No other
// call can: such a socket is not among those utp_check_timeouts() and
// utp_destroy() walk.
// In that callback, utp_connect() on the socket fails: the dying socket must not
// enter the list that they walk. It still reports that it never had a peer.

#include "utp_test.h"

static void on_destroying(utp_socket *s, int state)
{
	if (state != UTP_STATE_DESTROYING) return;
	struct sockaddr_storage ss;
	socklen_t len = sizeof ss;
	uint32_t ours, theirs, age;
	test_expect(utp_getpeername(s, (struct sockaddr *)&ss, &len) == -1,
		"utp_getpeername() in UTP_STATE_DESTROYING fails");
	test_expect(utp_get_delays(s, &ours, &theirs, &age) == -1,
		"utp_get_delays() in UTP_STATE_DESTROYING fails");
	test_expect(utp_connect(s, (struct sockaddr *)&test_ipv4.ss, test_ipv4.len) == -1,
		"utp_connect() in UTP_STATE_DESTROYING fails");
}

int main(void)
{
	utp_context *ctx = test_context(0);
	test_track(ctx);
	test_on_state = on_destroying;
	utp_close(utp_create_socket(ctx));
	test_on_state = NULL;
	test_expect(test_on_destroying == 1, "close before connect: UTP_STATE_DESTROYING %d times, want 1",
		test_on_destroying);
	utp_destroy(ctx);
	test_expect(test_on_destroying == 1, "utp_destroy() does not report the closed socket again");
	return test_result();
}
