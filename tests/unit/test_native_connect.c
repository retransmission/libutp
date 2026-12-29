#include "utp_test.h"

#include <string.h>

static unsigned syns;

static uint64_t on_send(utp_callback_arguments *a)
{
	enum { ST_SYN = 4, HEADER = 20 };
	const struct test_peer *peer = utp_context_get_userdata(a->context);
	test_expect(a->len == HEADER && (a->buf[0] >> 4) == ST_SYN, "%s sends a SYN", peer->name);
	test_expect(a->address_len == peer->len && memcmp(a->address, &peer->ss, peer->len) == 0,
		"%s preserves the address at its native sockaddr length", peer->name);
	++syns;
	return 0;
}

static void check_native_connect(const struct test_peer *peer)
{
	// Keep libutp's native clocks. On Windows, connection setup uses the
	// tick count and performance counter initialized from kernel32.
	utp_context *ctx = utp_init(2);
	utp_context_set_userdata(ctx, (void *)peer);
	utp_set_callback(ctx, UTP_SENDTO, on_send);
	size_t const before = syns;
	utp_socket *s = utp_create_socket(ctx);
	test_expect(utp_connect(s, (const struct sockaddr *)&peer->ss, peer->len) == 0 &&
		syns == before + 1, "%s connects with default clocks", peer->name);
	utp_destroy(ctx);
}

int main(void)
{
	// Initialize the harness peer addresses, and unbuffered stdout, before any
	// output and before making native contexts.
	utp_destroy(test_context(0));

#ifdef _WIN32
	WSADATA winsock;
	int const startup = WSAStartup(MAKEWORD(2, 2), &winsock);
	test_expect(startup == 0, "initialize Winsock (%d)", startup);
	if (startup != 0)
		return test_result();
#endif

	check_native_connect(&test_ipv4);
	check_native_connect(&test_ipv6);

#ifdef _WIN32
	test_expect(WSACleanup() == 0, "release Winsock");
#endif
	return test_result();
}
