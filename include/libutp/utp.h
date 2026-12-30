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

#ifndef __UTP_H__
#define __UTP_H__

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
	#ifndef WIN32_LEAN_AND_MEAN
		#define WIN32_LEAN_AND_MEAN
	#endif
	#include <winsock2.h>
	#include <ws2tcpip.h>
#else
	#include <sys/socket.h>
#endif

#ifdef _MSC_VER
	#include <basetsd.h>
	typedef SSIZE_T ssize_t;
#else
	#include <sys/types.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

// Marks the public API, which is all that a Windows DLL of libutp exports. CMake defines
// libutp_EXPORTS while it builds the DLL, and UTP_DLL for the code that links to it.
#if defined(_WIN32) && defined(libutp_EXPORTS)
	#define UTP_API __declspec(dllexport)
#elif defined(_WIN32) && defined(UTP_DLL)
	#define UTP_API __declspec(dllimport)
#else
	#define UTP_API
#endif

typedef struct UTPSocket					utp_socket;
typedef struct struct_utp_context			utp_context;

enum {
	// The don't-fragment (DF) bit of UTP_SENDTO's datagrams, for IPv4 and IPv6, has two states:
	// - UTP_UDP_DONTFRAG: DF on.
	// - UTP_UDP_FRAGMENT: DF off.
	// IPv6 has no DF bit: there the two states say whether the host may fragment the datagram.
	// With neither flag, send as the socket does by default. Such a datagram is no larger than
	// the MTU floor, a size libutp expects the path to carry without fragmentation.

	// UTP_SENDTO flag: the datagram is an MTU probe. Send it with the
	// don't-fragment bit set, and never fragment it locally, even above a
	// path MTU the system has learned (Linux: IP_PMTUDISC_PROBE). A probe
	// that arrives in fragments confirms a size the path does not carry, and
	// every packet after it is fragmented. A host that cannot send probes
	// this way should answer UTP_GET_UDP_MTU with a size its paths carry,
	// such as the default, not with utp_route_udp_mtu().
	UTP_UDP_DONTFRAG = 2,	// Used to be a #define as UDP_IP_DONTFRAG
	// UTP_SENDTO flag: the datagram is larger than the current MTU floor, and
	// uTP cannot split it: it was built before the floor came down (an ICMP
	// report, a black hole, a smaller UTP_GET_UDP_MTU). The path may or may
	// not carry it.
	// Send it with DF off, so that it may be fragmented: for IPv4 by the host
	// or a router (Linux: IP_PMTUDISC_DONT), for IPv6 only by the host, as
	// IPv6 routers do not fragment. A host that cannot should send it as any
	// other datagram. Linux fragments IPv6 only to the path MTU it knows:
	// after a black hole, the datagram goes out whole and is lost again.
	UTP_UDP_FRAGMENT = 4,

	// UTP_SENDTO's buf is the packet libutp keeps for resending, not a temporary copy.
	// libutp frees or reuses it only while it processes an incoming packet, checks timeouts,
	// copies a socket's unacked payload into its packets (utp_write_ref_copy() moves them) or
	// is destroyed, and reports UTP_STATE_DESTROYING before it frees a socket's packets.
	// So the caller may queue the pointer instead of the bytes, if it sends the queue:
	// - before it calls utp_process_udp(), utp_process_udp_received(), utp_check_timeouts(),
	//   utp_write_ref_copy() or utp_destroy();
	// - before it returns from a callback in which it called utp_write(), utp_writev(),
	//   utp_write_ref() or utp_close(), because libutp processes the rest of the incoming packet
	//   after the callback;
	// - in the UTP_STATE_DESTROYING callback (set UTP_ON_STATE_CHANGE to get it).
	// If libutp sends the packet again before then, it rewrites the header in place, and
	// both sends carry the newer header.
	// Without this flag, buf is valid only during the callback. The address is valid only
	// during the callback, with or without it.
	UTP_UDP_STABLE_BUFFER = 8,

	// A data packet of a socket that writes by reference (UTP_WRITE_REF): buf and len are only
	// its header. The payload is the ref_len bytes at stream offset ref_offset of the socket's
	// stream, which the caller still holds (see utp_write_ref()). The datagram is the header
	// followed by that payload. socket is set. Set together with UTP_UDP_STABLE_BUFFER (the header,
	// too, is kept), except for an MTU probe (UTP_UDP_DONTFRAG): its buf is a copy of the header
	// with the padding, valid only during the callback.
	UTP_UDP_BY_REFERENCE = 16
};

enum {
	// socket has reveived syn-ack (notification only for outgoing connection completion)
	// this implies writability
	UTP_STATE_CONNECT = 1,

	// socket is able to send more data
	UTP_STATE_WRITABLE = 2,

	// connection closed
	UTP_STATE_EOF = 3,

	// socket is being destroyed, meaning all data has been sent if possible.
	// it is not valid to refer to the socket after this state change occurs
	UTP_STATE_DESTROYING = 4
};

UTP_API extern const char *utp_state_names[];

// Errors codes that can be passed to UTP_ON_ERROR callback
enum {
	UTP_ECONNREFUSED = 0,
	UTP_ECONNRESET,
	UTP_ETIMEDOUT,
	// a timeout after an ICMP report that the host or its net is unreachable
	UTP_EHOSTUNREACH,
	UTP_ENETUNREACH
};

UTP_API extern const char *utp_error_code_names[];

enum {
	// callback names
	UTP_ON_FIREWALL = 0,
	// Comes before the SYN-ACK is sent, so before any UTP_ON_ERROR,
	// UTP_ON_READ or UTP_ON_STATE_CHANGE of the socket.
	// An accepted socket gets UTP_ETIMEDOUT if the peer does not send
	// DATA or FIN within 30 s. Writes return 0 until the peer's first
	// DATA, and no UTP_STATE_WRITABLE follows: write once UTP_ON_READ runs.
	// utp_close() here refuses the peer: a RESET goes out in place of the
	// SYN-ACK. To refuse a peer by its address, use UTP_ON_FIREWALL: it
	// comes before the socket exists, and nothing is sent.
	UTP_ON_ACCEPT,
	UTP_ON_CONNECT,
	UTP_ON_ERROR,
	UTP_ON_READ,
	UTP_ON_OVERHEAD_STATISTICS,
	UTP_ON_STATE_CHANGE,
	UTP_GET_READ_BUFFER_SIZE,
	UTP_ON_DELAY_SAMPLE,
	// The largest UDP payload the MTU search may probe, for a peer. The
	// default is 1402 for IPv4 and 1232 for IPv6. For 20 or less, the size of
	// the uTP header, libutp uses 576 for IPv4 and 1232 for IPv6. A host
	// that sends UTP_UDP_DONTFRAG datagrams as that flag asks can set
	// utp_route_udp_mtu() here.
	UTP_GET_UDP_MTU,
	UTP_GET_UDP_OVERHEAD,
	UTP_GET_MILLISECONDS,
	UTP_GET_MICROSECONDS,
	UTP_GET_RANDOM,
	UTP_LOG,	// type is the line's level: UTP_LOG_NORMAL, UTP_LOG_MTU or UTP_LOG_DEBUG
	UTP_SENDTO,

	// context and socket options that may be set/queried
    UTP_LOG_NORMAL,
    UTP_LOG_MTU,
    UTP_LOG_DEBUG,
	// Buffer sizes in bytes, at least 1. Setting less returns -1 and changes nothing.
	UTP_SNDBUF,	// the most bytes in flight; one full packet always fits, even if it is larger
	UTP_RCVBUF,	// the receive window to advertise, less the bytes the application has not read;
			// a window smaller than the peer's packets can stop the peer from sending for good
	UTP_TARGET_DELAY,	// the queueing delay LEDBAT aims at, in us, at least 1; setting less returns -1
				// Limit: a route change that adds more than this to outbound one-way delay
				// holds the window to at most two packets for about 13 minutes of traffic
				// (longer while idle, since base delay ages only on incoming samples).
	UTP_ICMP_SOFT,		// socket only: while connecting, utp_process_icmp() takes no ICMP error as the end of the connection
	UTP_WRITE_REF,	// socket only: 1 before the first stream byte makes the socket write by reference; see utp_write_ref()
	UTP_NODELAY,	// socket only: 1 sends the end of a write, and utp_close()'s FIN, at once;
			// 0, the default, holds a packet that is not full while earlier ones are unacked, so
			// that the next write can fill it. Set it before a write that no other follows soon.

	UTP_ARRAY_SIZE	// must be last
};

UTP_API extern const char *utp_callback_names[];

typedef struct {
	utp_context *context;
	// UTP_SENDTO: NULL, except on a UTP_UDP_BY_REFERENCE send
	utp_socket *socket;
	size_t len;
	uint32_t flags;
	int callback_type;
	const uint8_t *buf;

	union {
		const struct sockaddr *address;
		int send;
		int sample_ms;
		int error_code;
		int state;
	};

	union {
		socklen_t address_len;
		int type;
	};

	// UTP_SENDTO with UTP_UDP_BY_REFERENCE: the payload's stream offset and length; 0 for other sends
	uint64_t ref_offset;
	size_t ref_len;
} utp_callback_arguments;

typedef uint64_t utp_callback_t(utp_callback_arguments *);

// Returned by utp_get_context_stats()
typedef struct {
	uint32_t _nraw_recv[5];	// total packets recieved less than 300/600/1200/MTU bytes fpr all connections (context-wide)
	uint32_t _nraw_send[5];	// total packets sent     less than 300/600/1200/MTU bytes for all connections (context-wide)
} utp_context_stats;

// Returned by utp_get_stats(). New fields are added at the end only.
typedef struct {
	uint64_t nbytes_recv;	// total bytes received
	uint64_t nbytes_xmit;	// total bytes transmitted
	uint32_t rexmit;		// packets resent, for any reason
	uint32_t fastrexmit;	// always 0: rexmit counts every resend
	uint32_t nxmit;		// transmit counter
	uint32_t nrecv;		// receive counter (total)
	uint32_t nduprecv;	// copies of a packet already received
	uint32_t mtu_guess;	// the MTU search's floor: the largest UDP payload known to get through,
				// and the size of every packet but a probe
	uint32_t mtu_ceiling;	// the MTU search's ceiling: the largest UDP payload it may probe
	uint32_t mtu_probes;	// MTU probes sent
	uint32_t mtu_probes_lost;	// MTU probes lost: a timeout, duplicate ACKs or a resend found them missing,
				// or an ICMP report quoted them
	uint32_t icmp_too_big;	// ICMP "fragmentation needed" or "packet too big" reports for this
				// connection: each one passed to utp_process_icmp_fragmentation(), and each
				// one about a packet in flight passed to utp_process_icmp()
	// Where the time went since the first utp_write(), in ms, up to the
	// clock libutp read last:
	uint32_t cwnd_limited_ms;	// data waited for the send window: the congestion window,
				// UTP_SNDBUF or the most packets libutp keeps in flight
	uint32_t rwnd_limited_ms;	// data waited for the receive window the peer advertised
	uint32_t app_limited_ms;	// the window had room: the app had nothing more to send, or nothing
	uint32_t loss_cuts;	// congestion window cuts for a loss, one per window of lost packets. A cut
				// halves the window, but does not take it below half of the window that
				// the lost packet went out under, nor below two packets. A timeout cuts
				// to one.
	uint64_t loss_cut_bytes;	// bytes those cuts took off the congestion window
	uint64_t delay_cut_bytes;	// bytes the delay control (LEDBAT) took off it, with the queuing delay
				// over UTP_TARGET_DELAY
} utp_socket_stats;

#define UTP_IOV_MAX 1024

// For utp_writev, to writes data from multiple buffers
struct utp_iovec {
	void *iov_base;
	size_t iov_len;
};

// utp_icmp_report.flags
enum {
	UTP_ICMP_V6 = 1 << 0,	// type and code are ICMPv6 numbers, else ICMPv4
};

// An ICMP or ICMPv6 error report on the UDP socket, as the host reads it
// (on Linux, from the socket's error queue), for utp_process_icmp()
typedef struct {
	const uint8_t *buffer;		// our packet's UDP payload, as the report quotes it
	size_t len;
	const struct sockaddr *to;	// our packet's destination; link-local IPv6 with its scope ID
	socklen_t tolen;
	const struct sockaddr *offender;	// the report's sender (Linux: SO_EE_OFFENDER); NULL or
									// an address not AF_INET or AF_INET6 if unknown
	socklen_t offenderlen;
	uint32_t flags;				// UTP_ICMP_*
	uint8_t type, code;
	uint32_t next_hop_mtu;		// "too big": the next-hop MTU, an IP size; 32 bits, as ICMPv6 has it
} utp_icmp_report;

// Public Functions
UTP_API	utp_context*	utp_init						(int version);
// Not from a callback: it frees the context and its sockets, which libutp still uses after the
// callback returns. Also destroys any socket that UTP_STATE_DESTROYING opens, so connecting on
// every UTP_STATE_DESTROYING never returns.
UTP_API	void			utp_destroy						(utp_context *ctx);
// libutp reads UTP_GET_MILLISECONDS with a NULL socket for its timers.
UTP_API	void			utp_set_callback				(utp_context *ctx, int callback_name, utp_callback_t *proc);
// A UTP_GET_UDP_MTU callback: where the system tells it, the MTU of the
// local route to the peer, capped at Ethernet's; elsewhere the default. Linux
// and Windows (10 version 1703 or later) give it for a connected socket, macOS
// and the BSDs in the routing table. It looks the route up with a socket of
// its own, one per lookup: a host whose socket is bound to an address or a
// device, or routed by its mark, should answer with its own route's MTU.
// On macOS and the BSDs it uses the process's routing table, not a socket's
// own (FreeBSD SO_SETFIB, OpenBSD SO_RTABLE), and waits for the routing
// reply on the caller's thread. A pledged OpenBSD process cannot use it:
// pledge() allows neither socket(AF_ROUTE) nor SIOCGIFMTU.
UTP_API	uint64_t		utp_route_udp_mtu				(utp_callback_arguments *args);
UTP_API	void*			utp_context_set_userdata		(utp_context *ctx, void *userdata);
UTP_API	void*			utp_context_get_userdata		(utp_context *ctx);
UTP_API	int				utp_context_set_option			(utp_context *ctx, int opt, int val);
UTP_API	int				utp_context_get_option			(utp_context *ctx, int opt);
// libutp can read buf and the address at to after a callback returns.
// A callback must not change or reuse either buffer until the call returns.
UTP_API	int				utp_process_udp					(utp_context *ctx, const uint8_t *buf, size_t len, const struct sockaddr *to, socklen_t tolen);
// Like utp_process_udp(), for a packet that arrived at received_us, such as from a kernel receive
// timestamp, in the clock of the UTP_GET_MICROSECONDS callback. The default is C++'s
// std::chrono::steady_clock in microseconds since its epoch: in C, clock_gettime() with
// CLOCK_MONOTONIC, or with CLOCK_MONOTONIC_RAW on macOS. The one-way delay and round-trip time
// samples use the arrival time; everything else, including the timestamps of packets sent
// meanwhile, uses the current time. A clock behind received_us, such as a time held from before
// the packet arrived, is raised to it, so no ACK is stamped before the packet it answers arrived.
// received_us 0 means the arrival time is unknown, as with utp_process_udp().
UTP_API	int				utp_process_udp_received		(utp_context *ctx, const uint8_t *buf, size_t len, const struct sockaddr *to, socklen_t tolen, uint64_t received_us);
// Deprecated: utp_process_icmp() takes every ICMP and ICMPv6 report, and
// decides itself what each one means
UTP_API	int				utp_process_icmp_error			(utp_context *ctx, const uint8_t *buffer, size_t len, const struct sockaddr *to, socklen_t tolen);
// Deprecated, as utp_process_icmp_error().
// next_hop_mtu: the MTU an ICMP "fragmentation needed" or ICMPv6 "packet too big" reports, an IP size
UTP_API	int				utp_process_icmp_fragmentation	(utp_context *ctx, const uint8_t *buffer, size_t len, const struct sockaddr *to, socklen_t tolen, uint16_t next_hop_mtu);
UTP_API	int				utp_process_icmp				(utp_context *ctx, const utp_icmp_report *report);
// Not from a callback: it frees closed sockets, which libutp may still use after the callback
// returns.
UTP_API	void			utp_check_timeouts				(utp_context *ctx);
UTP_API	void			utp_issue_deferred_acks			(utp_context *ctx);
// Until utp_context_clear_time(), libutp takes now_ms and now_us as the current time instead of
// calling the clock callbacks: for a caller that handles many packets at once, one clock read per
// batch instead of several per packet. The times are in the clocks of the UTP_GET_MILLISECONDS and
// UTP_GET_MICROSECONDS callbacks; utp_process_udp_received() names the default. A time earlier than
// one libutp already used is raised to it. Returns 1, or 0 and changes nothing if a time is
// already held, so only the caller that got 1 calls utp_context_clear_time().
UTP_API	int				utp_context_set_time			(utp_context *ctx, uint64_t now_ms, uint64_t now_us);
// Reads the context's clocks and holds them like utp_context_set_time(). A custom clock must accept
// a NULL socket here.
UTP_API	int				utp_context_hold_time			(utp_context *ctx);
// A libutp call in progress keeps the held time until it reads the clock again.
UTP_API	void			utp_context_clear_time			(utp_context *ctx);
UTP_API	utp_context_stats* utp_get_context_stats		(utp_context *ctx);
UTP_API	utp_socket*		utp_create_socket				(utp_context *ctx);
UTP_API	void*			utp_set_userdata				(utp_socket *s, void *userdata);
UTP_API	void*			utp_get_userdata				(utp_socket *s);
UTP_API	int				utp_setsockopt					(utp_socket *s, int opt, int val);
UTP_API	int				utp_getsockopt					(utp_socket *s, int opt);
// A link-local IPv6 peer needs its sin6_scope_id, the one recvfrom() reports for its packets:
// libutp tells such peers apart by it.
UTP_API	int				utp_connect						(utp_socket *s, const struct sockaddr *to, socklen_t tolen);
// Writing. Each socket writes one way, chosen before its first write. Both send the same bytes
// on the wire and resend lost packets the same way; they differ in who keeps the bytes until the
// peer ACKs them, since a resend needs them again.
//
// Copying, the default: libutp keeps them.
//   utp_write(), utp_writev()   libutp copies the bytes into its packets and keeps that copy until
//                               they are ACKed. The caller may reuse its buffer as soon as the
//                               call returns. Costs one copy of every byte.
//   utp_write_ref() and utp_write_ref_copy() return -1.
//
// By reference: the caller keeps them. Pays off for a caller that keeps its output in a buffer
// anyway and can send a datagram from two pieces (sendmsg() or sendmmsg() with iovecs): libutp
// then never copies or reads the payload. Set utp_setsockopt(s, UTP_WRITE_REF, 1) before the
// first stream byte is written; later it returns -1.
//   utp_write_ref(n)            in place of utp_write(): n more stream bytes that the caller keeps.
//                               libutp keeps only each packet's header.
//   UTP_SENDTO                  data packets come with UTP_UDP_BY_REFERENCE: send buf/len (the
//                               header) followed by the ref_len stream bytes at ref_offset.
//   utp_write_ref_acked()       the caller may free or reuse every stream byte before this offset.
//   utp_write_ref_copy()        before freeing bytes past that offset, e.g. before utp_close():
//                               libutp takes a copy, and the socket writes by copying from then on.
//   utp_write() and utp_writev() return -1.
//
// The stream offset of a byte is the number of bytes written to the socket before it.
//
// UTP_SENDTO may write to any socket. If it writes to the socket whose write called it, the new
// bytes can land between the bytes of that write.
UTP_API	ssize_t			utp_write						(utp_socket *s, void *buf, size_t count);
UTP_API	ssize_t			utp_writev						(utp_socket *s, struct utp_iovec *iovec, size_t num_iovecs);
// Callers test it to use utp_write_ref*(), UTP_WRITE_REF and UTP_UDP_BY_REFERENCE.
#define UTP_HAS_WRITE_REF 1
// Appends up to count stream bytes that the caller keeps, without copying them, and returns how
// many it took, as utp_write() does: fewer when the send window is full, and 0 when the socket is
// not connected. The next call starts at the byte after them. libutp sends them with
// UTP_UDP_BY_REFERENCE, as often as it resends them, until the peer ACKs them. The caller keeps
// every byte from utp_write_ref_acked() to the end of the stream unchanged until
// utp_write_ref_acked() passes it, utp_write_ref_copy() returns 0, the socket reports
// UTP_STATE_DESTROYING, or utp_destroy() returns. A caller that queues the UTP_SENDTO pointers
// instead of sending them in the callback keeps the bytes until that queue is sent, too.
UTP_API	ssize_t			utp_write_ref					(utp_socket *s, size_t count);
// The stream offset below which the peer has ACKed every byte. It moves only while libutp
// processes incoming packets (utp_process_udp()), and no callback reports it.
UTP_API	uint64_t		utp_write_ref_acked				(utp_socket *s);
// Hands libutp a copy of the stream from utp_write_ref_acked() to its end, as the iovecs in order,
// so that no packet refers to the caller's bytes any more. libutp may move packet buffers, so a
// caller that queues UTP_SENDTO pointers sends that queue first. Returns 0, or -1 if the iovecs do
// not hold exactly that many bytes or the socket does not write by reference.
// Not from UTP_SENDTO, UTP_LOG, UTP_ON_OVERHEAD_STATISTICS or a UTP_GET_* callback: libutp calls
// those while it writes or sends a packet, and goes on with that packet after they return.
UTP_API	int				utp_write_ref_copy				(utp_socket *s, const struct utp_iovec *iovec, size_t num_iovecs);
// Copies at most *addrlen bytes, then sets *addrlen to the full length of the address: a larger
// value than the one given means that the address was cut.
UTP_API	int				utp_getpeername					(utp_socket *s, struct sockaddr *addr, socklen_t *addrlen);
UTP_API	void			utp_read_drained				(utp_socket *s);
UTP_API	int				utp_get_delays					(utp_socket *s, uint32_t *ours, uint32_t *theirs, uint32_t *age);
// The smoothed round trip time in microseconds, from ACKs of packets sent
// once, in *rtt_us. Returns -1 before the first such ACK.
UTP_API	int				utp_get_rtt						(utp_socket *s, uint32_t *rtt_us);
UTP_API	utp_socket_stats* utp_get_stats					(utp_socket *s);
UTP_API	utp_context*	utp_get_context					(utp_socket *s);
// A socket from utp_create_socket() that was not given to utp_connect() is freed at once:
// UTP_STATE_DESTROYING comes before utp_close() returns.
UTP_API	void			utp_close						(utp_socket *s);

#ifdef __cplusplus
}
#endif

#endif //__UTP_H__
