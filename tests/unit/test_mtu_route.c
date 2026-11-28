/*
 * libutp's default UTP_GET_UDP_MTU: where the system tells the local
 * route's MTU (Linux), the search may climb to it, capped at an Ethernet
 * MTU; elsewhere it stays at the fixed sizes, 1402 for IPv4 and 1232 for
 * IPv6. Loopback's MTU is 65536, so the cap applies.
 */
#include "utp_test.h"

#include <string.h>

// The harness's peer `like`, at a loopback address of `len` bytes, the size of
// like's family's address: the harness's own addresses are documentation ones,
// with no local route
static struct test_peer loopback(const struct test_peer *like, const char *name, const byte *addr,
	size_t len)
{
	struct test_peer p = *like;
	p.name = name;
	if (p.ss.ss_family == AF_INET)
		memcpy(&((struct sockaddr_in *)&p.ss)->sin_addr, addr, len);
	else
		memcpy(&((struct sockaddr_in6 *)&p.ss)->sin6_addr, addr, len);
	return p;
}

static void check(const struct test_peer *peer, int route, int fixed)
{
	utp_context *ctx = test_context(0);
	test_connect(ctx, peer);
	struct test_mtu const m = test_last_mtu("RESET");
#ifdef __linux__
	// without IPv6 on the host, ::1 has no route and the fixed size applies
	int const ok = m.ceiling == route || (peer->ss.ss_family == AF_INET6 && m.ceiling == fixed);
#else
	int const ok = m.ceiling == fixed;
	(void)route;
#endif
	test_expect(ok, "default udp mtu %s: ceiling %d (route %d, fixed %d)", peer->name, m.ceiling, route, fixed);
	utp_destroy(ctx);
}

int main(void)
{
	utp_destroy(test_context(0)); // the first context sets up the harness's peers
	static const byte v4_loopback[4] = { 127, 0, 0, 1 };
	static const byte v6_loopback[16] = { [15] = 1 };
	static const byte mapped_loopback[16] = { [10] = 0xff, 0xff, 127, 0, 0, 1 };
	struct test_peer const v4 = loopback(&test_ipv4, "IPv4 loopback", v4_loopback, sizeof v4_loopback);
	struct test_peer const v6 = loopback(&test_ipv6, "IPv6 loopback", v6_loopback, sizeof v6_loopback);
	struct test_peer const mapped = loopback(&test_v4_mapped, "v4-mapped loopback", mapped_loopback,
		sizeof mapped_loopback);

	check(&v4, 1500 - 28, 1402);
	check(&v6, 1500 - 48, 1232);
	check(&mapped, 1500 - 28, 1402);
	return test_result();
}
