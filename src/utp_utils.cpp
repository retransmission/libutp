/*
 * Copyright (c) 2010-2013 BitTorrent, Inc.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

// for rand_s(), before <stdlib.h>
#if defined(WIN32) && !defined(_CRT_RAND_S)
	#define _CRT_RAND_S
#endif
#include <stdlib.h>
#include <assert.h>
#include <algorithm>
#include "utp.h"
#include "internal_types.h"

#ifdef WIN32
	#define WIN32_LEAN_AND_MEAN
	#include <windows.h>
	#include <winsock2.h>
	#include <ws2tcpip.h>
#else //!WIN32
	#include <sys/socket.h>
	#include <netinet/in.h>
	#include <unistd.h>
#endif

#if defined(__APPLE__)
	#include <TargetConditionals.h>
#endif

// macOS and the BSDs: route_mtu() asks the routing table. iOS and tvOS have no <net/route.h>.
#if (defined(__APPLE__) && !TARGET_OS_IPHONE) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
	#define UTP_ROUTE_SOCKET 1
	#include <string.h>
	#include <net/if.h>		// if_indextoname(), ifreq
	#include <net/if_dl.h>		// sockaddr_dl
	#include <net/route.h>		// rt_msghdr, RTM_GET
	#include <sys/ioctl.h>		// SIOCGIFMTU
	#include <sys/time.h>		// timeval
	#include <atomic>
	#include <chrono>
#endif

// Guard arc4random() by each platform's <stdlib.h> visibility macro so strict POSIX flags
// (e.g. -D_POSIX_C_SOURCE) fall back cleanly. Linux uses getrandom() across glibc 2.25+,
// musl, and uClibc-ng.
#if defined(WIN32)
	#define UTP_RANDOM_WIN32 1
#elif (defined(__APPLE__) && defined(__DARWIN_C_LEVEL) && defined(__DARWIN_C_FULL) \
		&& __DARWIN_C_LEVEL >= __DARWIN_C_FULL) \
	|| ((defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__DragonFly__)) \
		&& defined(__BSD_VISIBLE) && __BSD_VISIBLE) \
	|| (defined(__NetBSD__) && defined(_NETBSD_SOURCE)) \
	|| defined(__ANDROID__)
	#define UTP_RANDOM_ARC4RANDOM 1
#elif defined(__linux__) && __has_include(<sys/random.h>)
	#define UTP_RANDOM_GETRANDOM 1
	#include <errno.h>
	#include <sys/random.h>
#endif

#if !defined(UTP_RANDOM_ARC4RANDOM)
	#include <stdint.h>
	#include <atomic>
	#include <chrono>
#endif

#include "utp_utils.h"

#define GRE_HEADER_SIZE 24
#define PPPOE_HEADER_SIZE 8
#define MPPE_HEADER_SIZE 2
// packets have been observed in the wild that were fragmented
// with a payload of 1416 for the first fragment
// There are reports of routers that have MTU sizes as small as 1392
#define FUDGE_HEADER_SIZE 36
#define TEREDO_MTU 1280

#define UDP_TEREDO_OVERHEAD (UDP_IPV4_OVERHEAD + UDP_IPV6_OVERHEAD)

#define UDP_IPV4_MTU (ETHERNET_MTU - IPV4_HEADER_SIZE - UDP_HEADER_SIZE - GRE_HEADER_SIZE - PPPOE_HEADER_SIZE - MPPE_HEADER_SIZE - FUDGE_HEADER_SIZE)
#define UDP_IPV6_MTU (ETHERNET_MTU - IPV6_HEADER_SIZE - UDP_HEADER_SIZE - GRE_HEADER_SIZE - PPPOE_HEADER_SIZE - MPPE_HEADER_SIZE - FUDGE_HEADER_SIZE)
#define UDP_TEREDO_MTU (TEREDO_MTU - IPV6_HEADER_SIZE - UDP_HEADER_SIZE)

#if defined(IP_MTU) && defined(IPV6_MTU)
// Linux, and Windows 10 version 1703 or later: on an older Windows getsockopt() fails.
#define UTP_ROUTE_MTU 1
// The MTU of the local route to `address`, from a UDP socket connected to it: connect() picks the
// route and sends nothing. 0 if unknown.
static uint32 route_mtu(const struct sockaddr *address, socklen_t address_len)
{
	int const family = address->sa_family;
#ifdef WIN32
	SOCKET const fd = socket(family, SOCK_DGRAM, 0);
	if (fd == INVALID_SOCKET) return 0;
#else
#ifdef SOCK_CLOEXEC
	int const fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
#else
	int const fd = socket(family, SOCK_DGRAM, 0);
#endif
	if (fd < 0) return 0;
#endif
	// a DWORD on Windows, an int on Linux: 4 bytes either way
	uint32 mtu = 0;
	socklen_t len = sizeof(mtu);
	if (connect(fd, address, address_len) != 0
		|| getsockopt(fd, family == AF_INET6 ? IPPROTO_IPV6 : IPPROTO_IP,
			family == AF_INET6 ? IPV6_MTU : IP_MTU, (char*)&mtu, &len) != 0) {
		mtu = 0;
	}
#ifdef WIN32
	closesocket(fd);
#else
	close(fd);
#endif
	return mtu;
}
#elif defined(UTP_ROUTE_SOCKET)
// No IP_MTU: ask the routing table, which holds an MTU per route (the interface's, unless the
// route sets its own).
#define UTP_ROUTE_MTU 1
#ifdef SOCK_CLOEXEC
#define ROUTE_SOCK_CLOEXEC SOCK_CLOEXEC
#else
#define ROUTE_SOCK_CLOEXEC 0 // macOS
#endif
// The MTU of network interface `index`; 0 if unknown.
static uint32 interface_mtu(unsigned index)
{
	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	if (if_indextoname(index, ifr.ifr_name) == NULL) return 0;
	int const fd = socket(AF_INET, SOCK_DGRAM | ROUTE_SOCK_CLOEXEC, 0);
	if (fd < 0) return 0;
	uint32 const mtu = ioctl(fd, SIOCGIFMTU, &ifr) == 0 && ifr.ifr_mtu > 0 ? (uint32)ifr.ifr_mtu : 0;
	close(fd);
	return mtu;
}

// The kernel pads each address in a routing message to this size: a sockaddr_in6 (28 bytes)
// takes 32 everywhere but macOS.
static size_t route_msg_padded(size_t len)
{
#ifdef __APPLE__
	size_t const align = sizeof(uint32_t);
#elif defined(__NetBSD__)
	size_t const align = sizeof(uint64_t);
#else
	size_t const align = sizeof(long);
#endif
	return (len + align - 1) / align * align;
}

// Every routing socket gets every reply: a sequence number per request tells this thread's apart.
static std::atomic<int> route_seq;

// The MTU of the route to `address`, from an RTM_GET request on a routing socket. 0 if unknown.
static uint32 route_mtu(const struct sockaddr *address, socklen_t address_len)
{
	if (address_len > sizeof(struct sockaddr_storage)) return 0;
	int const fd = socket(PF_ROUTE, SOCK_RAW | ROUTE_SOCK_CLOEXEC, 0);
	if (fd < 0) return 0;
	// the reply arrives among every other routing message on the system: don't wait forever
	struct timeval timeout = { 0, 100000 };
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

	// The request is an rt_msghdr, the destination and an empty interface address. Asking for the
	// interface is what makes NetBSD fill in rtm_index. sizeof(rt_msghdr) need not be a multiple of
	// the address's alignment, so the message is built in bytes.
	union { struct rt_msghdr hdr; unsigned char bytes[2048]; } buf;
	memset(&buf, 0, sizeof(buf));
	struct sockaddr_dl ifp;
	memset(&ifp, 0, sizeof(ifp));
	ifp.sdl_len = sizeof(ifp);
	ifp.sdl_family = AF_LINK;
	struct rt_msghdr request;
	memset(&request, 0, sizeof(request));
	request.rtm_msglen = (u_short)(sizeof(request) + route_msg_padded(address_len) + route_msg_padded(sizeof(ifp)));
	request.rtm_version = RTM_VERSION;
	request.rtm_type = RTM_GET;
	request.rtm_addrs = RTA_DST | RTA_IFP;
	request.rtm_pid = getpid();
	request.rtm_seq = ++route_seq;
#ifdef __OpenBSD__
	// the process's routing table: the socket only receives replies about it
	request.rtm_tableid = (u_short)getrtable();
#endif
	memcpy(buf.bytes, &request, sizeof(request));
	memcpy(buf.bytes + sizeof(request), address, address_len);
	((struct sockaddr*)(buf.bytes + sizeof(request)))->sa_len = (uint8_t)address_len;
	memcpy(buf.bytes + sizeof(request) + route_msg_padded(address_len), &ifp, sizeof(ifp));

	uint32 mtu = 0;
	if (write(fd, buf.bytes, request.rtm_msglen) == request.rtm_msglen) {
		// each message restarts the timeout, and a kernel short of buffers drops the reply: no read
		// starts once the timeout has passed in all
		std::chrono::steady_clock::time_point const give_up = std::chrono::steady_clock::now() + std::chrono::milliseconds(100);
		do {
			ssize_t const n = read(fd, buf.bytes, sizeof(buf.bytes));
			if (n <= 0) break;
			// a shorter message is another kind, such as an interface's arrival
			if (n < (ssize_t)sizeof(struct rt_msghdr)) continue;
			struct rt_msghdr reply;
			memcpy(&reply, buf.bytes, sizeof(reply));
			// another process's routing message
			if (reply.rtm_type != RTM_GET || reply.rtm_pid != request.rtm_pid || reply.rtm_seq != request.rtm_seq)
				continue;
			if (reply.rtm_errno == 0)
				mtu = reply.rtm_rmx.rmx_mtu > 0 ? (uint32)std::min<uint64>(reply.rtm_rmx.rmx_mtu, ETHERNET_MTU) : interface_mtu(reply.rtm_index);
			break;
		} while (std::chrono::steady_clock::now() < give_up);
	}
	close(fd);
	return mtu;
}
#endif

uint64 utp_default_get_udp_mtu(utp_callback_arguments *args) {
	// Since we don't know the local address of the interface,
	// be conservative and assume all IPv6 connections are Teredo.
	return (args->address->sa_family == AF_INET6) ? UDP_TEREDO_MTU : UDP_IPV4_MTU;
}

uint64 utp_route_udp_mtu(utp_callback_arguments *args) {
#if UTP_ROUTE_MTU
	// The MTU search only ever sends probes above the size it has
	// confirmed, so it may search up to the local route's MTU. Not above
	// an Ethernet MTU: a loopback or jumbo-frame route would make probes
	// larger than many programs' receive buffers.
	uint32 const mtu = route_mtu(args->address, args->address_len);
	// libutp passes a v4-mapped peer as AF_INET (PackedSockAddr)
	bool const ipv6 = args->address->sa_family == AF_INET6;
	// below the protocol's minimum the MTU is not one: treat it as unknown
	if (mtu >= (uint32)(ipv6 ? IPV6_MIN_MTU : IPV4_MIN_MTU)) return std::min<uint32>(mtu, ETHERNET_MTU) - udp_ip_overhead(ipv6);
#endif
	return utp_default_get_udp_mtu(args);
}

uint64 utp_default_get_udp_overhead(utp_callback_arguments *args) {
	// Since we don't know the local address of the interface,
	// be conservative and assume all IPv6 connections are Teredo.
	return (args->address->sa_family == AF_INET6) ? UDP_TEREDO_OVERHEAD : UDP_IPV4_OVERHEAD;
}

uint64 utp_default_get_random(utp_callback_arguments * /*args*/) {
#if defined(UTP_RANDOM_ARC4RANDOM)
	return arc4random();
#else
#if defined(UTP_RANDOM_WIN32)
	unsigned int value;
	if (rand_s(&value) == 0) return value;
#elif defined(UTP_RANDOM_GETRANDOM)
	// Fails with ENOSYS on a kernel without getrandom(), or EPERM under seccomp.
	uint32 value;
	ssize_t n;
	do {
		n = getrandom(&value, sizeof(value), 0);
	} while (n < 0 && errno == EINTR);
	if (n >= 0 && (size_t)n == sizeof(value)) return value;
#endif
	// Fallback when no OS source is available or the call fails: avoid rand(), whose global
	// state races across threads and belongs to the application.
	static std::atomic<uint32> fallback_seq;
	uint64 const seq = fallback_seq.fetch_add(1, std::memory_order_relaxed);
	// Signed-to-unsigned wrap and address-to-integer conversion are intentional for bit mixing.
	uint64 x = (uint64)std::chrono::steady_clock::now().time_since_epoch().count();
	x ^= (uint64)(uintptr_t)&fallback_seq;
	// SplitMix64 (Steele et al. 2014) golden-ratio step and Mix13 finalizer.
	uint64 const SPLITMIX_STEP = 0x9e3779b97f4a7c15ULL;
	uint64 const SPLITMIX_MUL1 = 0xbf58476d1ce4e5b9ULL;
	uint64 const SPLITMIX_MUL2 = 0x94d049bb133111ebULL;
	x += seq * SPLITMIX_STEP;
	x = (x ^ (x >> 30)) * SPLITMIX_MUL1;
	x = (x ^ (x >> 27)) * SPLITMIX_MUL2;
	return (x ^ (x >> 31)) & UINT32_MAX;
#endif
}
