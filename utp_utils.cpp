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

#include <stdlib.h>
#include <assert.h>
#include <algorithm>
#include "utp.h"
#include "utp_types.h"

#ifdef WIN32
	#define WIN32_LEAN_AND_MEAN
	#include <windows.h>
	#include <winsock2.h>
	#include <ws2tcpip.h>
#else //!WIN32
	#include <time.h>
	#include <sys/time.h>		// Linux needs both time.h and sys/time.h
	#include <sys/socket.h>
	#include <netinet/in.h>
	#include <unistd.h>
#endif

#if defined(__APPLE__)
	#include <mach/mach_time.h>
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
	#include <atomic>
#endif

#include "utp_utils.h"

#ifdef WIN32

typedef ULONGLONG (WINAPI GetTickCount64Proc)(void);
static GetTickCount64Proc *pt2GetTickCount64;
static GetTickCount64Proc *pt2RealGetTickCount;

static uint64 startPerformanceCounter;
static uint64 startGetTickCount;
// MSVC 6 standard doesn't like division with uint64s
static double counterPerMicrosecond;

static uint64 UTGetTickCount64()
{
	if (pt2GetTickCount64) {
		return pt2GetTickCount64();
	}
	if (pt2RealGetTickCount) {
		uint64 v = pt2RealGetTickCount();
		// fix return value from GetTickCount
		return (DWORD)v | ((v >> 0x18) & 0xFFFFFFFF00000000);
	}
	return (uint64)GetTickCount();
}

static void Time_Initialize()
{
	HMODULE kernel32 = GetModuleHandleA("kernel32.dll");
	pt2GetTickCount64 = (GetTickCount64Proc*)(void (*)(void))GetProcAddress(kernel32, "GetTickCount64");
	// not a typo. GetTickCount actually returns 64 bits
	pt2RealGetTickCount = (GetTickCount64Proc*)(void (*)(void))GetProcAddress(kernel32, "GetTickCount");

	uint64 frequency;
	QueryPerformanceCounter((LARGE_INTEGER*)&startPerformanceCounter);
	QueryPerformanceFrequency((LARGE_INTEGER*)&frequency);
	counterPerMicrosecond = (double)frequency / 1000000.0f;
	startGetTickCount = UTGetTickCount64();
}

static int64 abs64(int64 x) { return x < 0 ? -x : x; }

static uint64 __GetMicroseconds()
{
	static bool time_init = false;
	if (!time_init) {
		time_init = true;
		Time_Initialize();
	}

	uint64 counter;
	uint64 tick;

	QueryPerformanceCounter((LARGE_INTEGER*) &counter);
	tick = UTGetTickCount64();

	// unfortunately, QueryPerformanceCounter is not guaranteed
	// to be monotonic. Make it so.
	int64 ret = (int64)(((int64)counter - (int64)startPerformanceCounter) / counterPerMicrosecond);
	// if the QPC clock leaps more than one second off GetTickCount64()
	// something is seriously fishy. Adjust QPC to stay monotonic
	int64 tick_diff = tick - startGetTickCount;
	if (abs64(ret / 100000 - tick_diff / 100) > 10) {
		startPerformanceCounter -= (uint64)((int64)(tick_diff * 1000 - ret) * counterPerMicrosecond);
		ret = (int64)((counter - startPerformanceCounter) / counterPerMicrosecond);
	}
	return ret;
}

static inline uint64 UTP_GetMilliseconds()
{
	return GetTickCount();
}

#else //!WIN32

static inline uint64 UTP_GetMicroseconds(void);
static inline uint64 UTP_GetMilliseconds()
{
	return UTP_GetMicroseconds() / 1000;
}

#if defined(__APPLE__)

static uint64 __GetMicroseconds()
{
	// http://developer.apple.com/mac/library/qa/qa2004/qa1398.html
	// http://www.macresearch.org/tutorial_performance_and_time
	static mach_timebase_info_data_t sTimebaseInfo;
	static uint64_t start_tick = 0;
	uint64_t tick;
	// Returns a counter in some fraction of a nanoseconds
	tick = mach_absolute_time();
	if (sTimebaseInfo.denom == 0) {
		// Get the timer ratio to convert mach_absolute_time to nanoseconds
		mach_timebase_info(&sTimebaseInfo);
		start_tick = tick;
	}
	// Calculate the elapsed time, convert it to microseconds and return it.
	return ((tick - start_tick) * sTimebaseInfo.numer) / (sTimebaseInfo.denom * 1000);
}

#else // !__APPLE__

#if ! ((defined(_POSIX_TIMERS) && _POSIX_TIMERS > 0 && defined(CLOCK_MONOTONIC)) || defined(__OpenBSD__))
    #pragma message ("Using non-monotonic function gettimeofday() in UTP_GetMicroseconds()")
#endif

/* Unfortunately, #ifdef CLOCK_MONOTONIC is not enough to make sure that
   POSIX clocks work -- we could be running a recent libc with an ancient
   kernel (think OpenWRT). -- jch */

static uint64_t __GetMicroseconds()
{
	struct timeval tv;

	#if ((defined(_POSIX_TIMERS) && _POSIX_TIMERS > 0 && defined(CLOCK_MONOTONIC)) || defined(__OpenBSD__))
		static int have_posix_clocks = -1;
		int rc;

		if (have_posix_clocks < 0) {
			struct timespec ts;
			rc = clock_gettime(CLOCK_MONOTONIC, &ts);
			if (rc < 0) {
				have_posix_clocks = 0;
			} else {
				have_posix_clocks = 1;
			}
		}

		if (have_posix_clocks) {
			struct timespec ts;
			rc = clock_gettime(CLOCK_MONOTONIC, &ts);
			return uint64(ts.tv_sec) * 1000000 + uint64(ts.tv_nsec) / 1000;
		}
	#endif

	gettimeofday(&tv, NULL);
	return uint64(tv.tv_sec) * 1000000 + tv.tv_usec;
}

#endif //!__APPLE__

#endif //!WIN32

/*
 * Whew.  Okay.  After that #ifdef maze above, we now know we have a working
 * __GetMicroseconds() implementation on all platforms.
 * 
 * Because there are a number of assertions in libutp that will cause a crash
 * if monotonic time isn't monotonic, now apply some safety checks.  While in
 * principle we're already protecting ourselves in cases where non-monotonic
 * time is likely to happen, this protects all versions.
 */

static inline uint64 UTP_GetMicroseconds()
{
	static uint64 offset = 0, previous = 0;

	uint64 now = __GetMicroseconds() + offset;
	if (previous > now) {
		/* Eek! */
		offset += previous - now;
		now = previous;
	}
	previous = now;
	return now;
}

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
		uint64 const give_up = UTP_GetMicroseconds() + 100000;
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
				mtu = reply.rtm_rmx.rmx_mtu > 0 ? (uint32)reply.rtm_rmx.rmx_mtu : interface_mtu(reply.rtm_index);
			break;
		} while (UTP_GetMicroseconds() < give_up);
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
	return rand();
}

uint64 utp_default_get_milliseconds(utp_callback_arguments * /*args*/) {
	return UTP_GetMilliseconds();
}

uint64 utp_default_get_microseconds(utp_callback_arguments * /*args*/) {
	return UTP_GetMicroseconds();
}
