/*
 * libutp's default UTP_GET_UDP_MTU stays at the fixed sizes, 1402 for IPv4
 * and 1232 for IPv6. With utp_route_udp_mtu(), where the system tells the
 * local route's MTU (Linux, Windows, macOS, the BSDs), the search may climb to
 * it, capped at an Ethernet MTU. Loopback's MTU is above that, so the cap
 * applies.
 */
#include "utp_test.h"

#include <string.h>
#ifdef __APPLE__
#include <TargetConditionals.h> // not iOS or tvOS: no routing socket
#endif
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#endif
// Windows: the library asks IP_MTU and IPV6_MTU, which older headers lack
#if defined(__linux__) || (defined(__APPLE__) && !TARGET_OS_IPHONE) || defined(__FreeBSD__) \
	|| defined(__NetBSD__) || defined(__OpenBSD__) || (defined(_WIN32) && defined(IP_MTU) && defined(IPV6_MTU))
#define ROUTE_LOOKUP 1
#endif
#if ROUTE_LOOKUP && !defined(_WIN32)
#include <errno.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

// The harness's peer `like`, at a loopback address of `len` bytes, the size of
// like's family's address: the harness's own addresses are documentation ones,
// with no local route
static struct test_peer loopback(const struct test_peer *like, const char *name,
	const uint8_t *addr, size_t len)
{
	struct test_peer p = *like;
	p.name = name;
	if (p.ss.ss_family == AF_INET)
		memcpy(&((struct sockaddr_in *)&p.ss)->sin_addr, addr, len);
	else
		memcpy(&((struct sockaddr_in6 *)&p.ss)->sin6_addr, addr, len);
	return p;
}

#if ROUTE_LOOKUP && defined(_WIN32)
// Whether the host has a route to `peer`: a UDP socket connects to it.
static int has_route(const struct test_peer *peer)
{
	SOCKET const fd = socket(peer->ss.ss_family, SOCK_DGRAM, 0);
	if (fd == INVALID_SOCKET) {
		// a host without IPv6 has no such socket, and no route
		int const err = WSAGetLastError();
		test_expect(err == WSAEAFNOSUPPORT, "socket(%s): error %d", peer->name, err);
		return 0;
	}
	int const routed = connect(fd, (const struct sockaddr *)&peer->ss, (int)peer->len) == 0;
	test_expect(closesocket(fd) == 0, "closesocket(%s): error %d", peer->name, WSAGetLastError());
	return routed;
}
#elif ROUTE_LOOKUP
// Whether the host has a route to `peer`: a UDP socket connects to it. Without
// IPv6, or in a network namespace with loopback down, it has none, and the
// fixed size applies.
static int has_route(const struct test_peer *peer)
{
	int const fd = socket(peer->ss.ss_family, SOCK_DGRAM, 0);
	if (fd < 0) {
		// a kernel without IPv6 (ipv6.disable=1) has no such socket, and no route
		test_expect(errno == EAFNOSUPPORT, "socket(%s): %s", peer->name, strerror(errno));
		return 0;
	}
	int const routed = connect(fd, (const struct sockaddr *)&peer->ss, peer->len) == 0;
	test_expect(close(fd) == 0, "close(%s): %s", peer->name, strerror(errno));
	return routed;
}
#endif

// `routed`: the route to look up, for a v4-mapped peer its IPv4 address
static int ceiling(const struct test_peer *peer, utp_callback_t *get_udp_mtu)
{
	utp_context *ctx = test_context(0);
	if (get_udp_mtu != NULL) utp_set_callback(ctx, UTP_GET_UDP_MTU, get_udp_mtu);
	test_connect(ctx, peer);
	int const c = test_last_mtu("RESET").ceiling;
	utp_destroy(ctx);
	return c;
}

static void check(const struct test_peer *peer, const struct test_peer *routed, int route, int fixed)
{
	int const def = ceiling(peer, NULL);
	test_expect(def == fixed, "default udp mtu %s: ceiling %d (fixed %d)", peer->name, def, fixed);

	int const c = ceiling(peer, &utp_route_udp_mtu);
#if ROUTE_LOOKUP
	int const ok = c == (has_route(routed) ? route : fixed);
#else
	int const ok = c == fixed;
	(void)routed;
#endif
	test_expect(ok, "route udp mtu %s: ceiling %d (route %d, fixed %d)", peer->name, c, route, fixed);
}

// UTP_GET_UDP_MTU, which utp_route_udp_mtu() answers with a socket, is asked when the search
// starts: at our SYN, and for an accepted connection only once it sends data.
// A connection that never sends, a spoofed SYN among them, costs no lookup.
static void check_lookup_when_sending(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, 3000, 500);
	// the peer's first data connects it, and libutp acks it
	struct test_pkt data = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq);
	data.data = test_data;
	data.len = 10;
	test_receive_pkt(c.ctx, peer, &data);
	test_expect(test_udp_mtu_calls == 0, "lookup %s: none for an accepted connection that receives (%zu)", peer->name,
		test_udp_mtu_calls);
	// a report before our first data, stale or forged, leaves the search to it
	test_expect(utp_process_icmp_fragmentation(c.ctx, test_sent, test_sent_len, (const struct sockaddr *)&peer->ss,
			    peer->len, 1400) == 1,
		"lookup %s: an ICMP report quoting our ACK is ours", peer->name);
	test_expect(utp_write(c.s, test_data, 1000) > 0, "lookup %s: data goes out", peer->name);
	test_expect(test_udp_mtu_calls == 1, "lookup %s: one at its first data (%zu)", peer->name, test_udp_mtu_calls);
	utp_destroy(c.ctx);

	utp_context *ctx = test_context(1452);
	test_connect(ctx, peer);
	test_expect(test_udp_mtu_calls == 1, "lookup %s: one at our SYN (%zu)", peer->name, test_udp_mtu_calls);
	utp_destroy(ctx);
}

int main(void)
{
#ifdef _WIN32
	WSADATA wsa;
	int const started = WSAStartup(MAKEWORD(2, 2), &wsa);
	test_expect(started == 0, "WSAStartup: error %d", started);
#endif
	utp_destroy(test_context(0)); // the first context sets up the harness's peers
	static const uint8_t v4_loopback[4] = { 127, 0, 0, 1 };
	static const uint8_t v6_loopback[16] = { [15] = 1 };
	static const uint8_t mapped_loopback[16] = { [10] = 0xff, 0xff, 127, 0, 0, 1 };
	struct test_peer const v4 = loopback(&test_ipv4, "IPv4 loopback", v4_loopback, sizeof v4_loopback);
	struct test_peer const v6 = loopback(&test_ipv6, "IPv6 loopback", v6_loopback, sizeof v6_loopback);
	struct test_peer const mapped = loopback(&test_v4_mapped, "v4-mapped loopback", mapped_loopback,
		sizeof mapped_loopback);

	check(&v4, &v4, 1500 - 28, 1402);
	check(&v6, &v6, 1500 - 48, 1232);
	// libutp passes a v4-mapped peer to UTP_GET_UDP_MTU as AF_INET
	check(&mapped, &v4, 1500 - 28, 1402);
	for (size_t i = 0; i < TEST_FAMILIES; i++)
		check_lookup_when_sending(test_families[i].peer);
	return test_result();
}
