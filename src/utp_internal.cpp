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

#include <stdio.h>
#include <stddef.h>
#include <assert.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <limits.h> // for UINT_MAX
#include <time.h>

// Pooled packet buffers are never freed, so AddressSanitizer would not see a use after
// free_packet(). Under ASan they are poisoned while in the pool.
#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define UTP_ASAN 1
#endif
#endif
#if defined(__SANITIZE_ADDRESS__)
#define UTP_ASAN 1
#endif
#ifdef UTP_ASAN
#include <sanitizer/asan_interface.h>
#else
#define ASAN_POISON_MEMORY_REGION(addr, size) ((void)(addr), (void)(size))
#define ASAN_UNPOISON_MEMORY_REGION(addr, size) ((void)(addr), (void)(size))
#endif

#include <algorithm>
#include <limits>

#include "utp_types.h"
#include "utp_packedsockaddr.h"
#include "utp_internal.h"
#include "utp_utils.h"

// How often utp_check_timeouts() checks a socket's timers, in ms: the timeout and the tail loss
// probe fire at most this late, small next to MIN_RTO.
#define	TIMEOUT_CHECK_INTERVAL	100
// Lower bound of the retransmission timeout, in ms. TCP's is 200 ms (RFC 6298 allows it); the
// margin covers an ACK held until the end of the peer's receive batch.
#define MIN_RTO 250
// A connection is reset after 4 unanswered resends, but not before the backed-off timeout has
// reached this many ms: about 31 s without an ACK, however low the RTO is.
#define MIN_GIVE_UP_TIMEOUT 16000
// An idle connection's window decays at a timeout only after this many ms without an ACK: the old
// 1 s RTO floor, so a sender that pauses between bursts keeps its window as before MIN_RTO fell.
#define MIN_IDLE_DECAY 1000
// An accepted connection is half open until the peer shows that it got the SYN-ACK. It ends with
// UTP_ETIMEDOUT this many ms after the SYN, or after the last repeated SYN answered.
#define SYN_RECV_TIMEOUT 30000

// number of bytes to increase max window size by, per RTT. This is
// scaled down linearly proportional to off_target. i.e. if all packets
// in one window have 0 delay, window size will increase by this number.
// Typically it's less. TCP increases one MSS per RTT, which is 1500
#define MAX_CWND_INCREASE_BYTES_PER_RTT 3000
#define CUR_DELAY_SIZE 3
// experiments suggest that a clock skew of 10 ms per 325 seconds
// is not impossible. Reset delay_base every 13 minutes. The clock
// skew is dealt with by observing the delay base in the other
// direction, and adjusting our own upwards if the opposite direction
// delay base keeps going down
#define DELAY_BASE_HISTORY 13
#define MAX_WINDOW_DECAY 100 // ms

#define REORDER_BUFFER_SIZE 32
#define REORDER_BUFFER_MAX_SIZE 1024
#define OUTGOING_BUFFER_MAX_SIZE 1024

#define PACKET_SIZE 1435

// this is the minimum max_window value. It can never drop below this
#define MIN_WINDOW_SIZE 10

// if we receive 4 or more duplicate acks, we resend the packet
// that hasn't been acked yet
#define DUPLICATE_ACKS_BEFORE_RESEND 3

// An MTU probe can be lost for a reason other than its size. The search
// lowers its ceiling only when this many probes in a row at one size are
// lost (RFC 8899, MAX_PROBES). The RFC's default is 3; 2 already keeps 1%
// random loss from lowering the ceiling (0 of 300 simulated connections, 3 at
// 3% loss), and each lost probe costs a resend of its data. Every size gets
// this many: the ceiling's first try, and each common or grid size
// (MTU_COMMON_SIZES, MTU_GRID).
#define MTU_PROBE_TRIES 2
// The MTU search ends once floor and ceiling are this many bytes apart or
// less: another probe would gain at most that, about 1% of a 1400-byte packet
#define MTU_SEARCH_DONE_GAP 16

// The IPv4 search's floor, a UDP payload: a 604-byte datagram, 28 bytes over
// IPV4_MIN_DATAGRAM. The floor libutp has always used
#define MTU_IPV4_FLOOR 576

// Common link MTUs (IP datagram bytes), largest first: jumbo, Ethernet,
// PPPoE, 6in4, GRE, 6in4 over PPPoE, DS-Lite, WireGuard (IPv4 outer, IPv6
// outer, over PPPoE), common VPNs, IPsec, IPv6 minimum, SLIP. Not the IPv4
// minimum, 576: it is the IPv4 floor.
// The search probes these sizes, and ends when none is left
// between floor and ceiling.
static const uint16 MTU_COMMON_SIZES[] = {
	9000, 1500, 1492, 1480, 1476, 1472, 1460, 1440, 1420, 1412, 1400, 1380, 1280, 1006
};
// Tunnel headers are mostly multiples of 20 bytes (IPv4 20, IPv6 40,
// WireGuard 60 and 80), and so are the paths they leave below a link's MTU.
// With no common size left, the search probes the IP sizes that are
// multiples of this, and bisects the last gap.
#define MTU_GRID 20

// Data timeouts in a row after which the path may have narrowed below the
// floor with no ICMP report: a black hole (RFC 8899, section 4.3). Its
// default MAX_PROBES is 3. libutp kills the connection at the 5th.
#define MTU_BLACK_HOLE_TIMEOUTS 3

// How many packets a packet's ack_nr may be behind the last one acked. A packet further behind is
// dropped: a sender with a spoofed address has to guess ack_nr. An ACK-only packet that late has
// no news: newer ACKs overtook it.
#define ACK_NR_ALLOWED_WINDOW DUPLICATE_ACKS_BEFORE_RESEND
// The same for DATA and FIN once connected. Newer ACKs can overtake them too, but they do have
// news, and the peer takes a drop for a loss. This is one full flight, the limit of RFC 5961,
// section 5.2.
#define DATA_ACK_NR_ALLOWED_WINDOW OUTGOING_BUFFER_MAX_SIZE

#define RST_INFO_TIMEOUT 10000
#define RST_INFO_LIMIT 1000
// 29 seconds determined from measuring many home NAT devices
#define KEEPALIVE_INTERVAL 29000
// How long (ms) a peer window too small for a full packet holds new packets before one window
// probe goes out: the ACK that opened the window may be lost.
#define WINDOW_PROBE_DELAY 15000
// How much older (µs) a peer's ACK with the same ack_nr may be and still count as one the
// network reordered. Far longer than two ACKs sent close together get swapped by; far shorter
// than the 71.6 minutes after which the 32-bit timestamp wraps and a newer one looks older.
#define WINDOW_REORDER_USEC 1000000


#define SEQ_NR_MASK 0xFFFF
#define ACK_NR_MASK 0xFFFF
#define TIMESTAMP_MASK 0xFFFFFFFF

#define DIV_ROUND_UP(num, denom) ((num + denom - 1) / denom)

// Cache the default clock for the whole API call. Custom clocks can be
// socket-specific, so read them at the original socket call sites.
static void utp_update_clock(utp_context *ctx, utp_socket *socket)
{
	if (ctx->callbacks[UTP_GET_MICROSECONDS] == &utp_default_get_microseconds) {
		ctx->current_us = utp_call_get_microseconds(ctx, socket);
#ifndef WIN32
		// The POSIX defaults use one clock. Windows has a separate millisecond clock.
		if (ctx->callbacks[UTP_GET_MILLISECONDS] == &utp_default_get_milliseconds) {
			ctx->current_ms = ctx->current_us / 1000;
			return;
		}
#endif
	}
	ctx->current_ms = utp_call_get_milliseconds(ctx, socket);
}

static uint64 utp_socket_microseconds(utp_context *ctx, utp_socket *socket)
{
	return ctx->callbacks[UTP_GET_MICROSECONDS] == &utp_default_get_microseconds
		? ctx->current_us : utp_call_get_microseconds(ctx, socket);
}

static uint64 utp_socket_milliseconds(utp_context *ctx, utp_socket *socket)
{
	return ctx->callbacks[UTP_GET_MILLISECONDS] == &utp_default_get_milliseconds
		? ctx->current_ms : utp_call_get_milliseconds(ctx, socket);
}

// The totals are derived from the following data:
//  45: IPv6 address including embedded IPv4 address
//  11: Scope Id
//   2: Brackets around IPv6 address when port is present
//   6: Port (including colon)
//   1: Terminating null byte
char addrbuf[65];
#define addrfmt(x, s) x.fmt(s, sizeof(s))


#if (defined(__SVR4) && defined(__sun))
	#pragma pack(1)
#else
	#pragma pack(push,1)
#endif


// these packet sizes are including the uTP header wich
// is either 20 or 23 bytes depending on version
#define PACKET_SIZE_EMPTY_BUCKET 0
#define PACKET_SIZE_EMPTY 23
#define PACKET_SIZE_SMALL_BUCKET 1
#define PACKET_SIZE_SMALL 373
#define PACKET_SIZE_MID_BUCKET 2
#define PACKET_SIZE_MID 723
#define PACKET_SIZE_BIG_BUCKET 3
#define PACKET_SIZE_BIG 1400
#define PACKET_SIZE_HUGE_BUCKET 4

struct PACKED_ATTRIBUTE PacketFormatV1 {
	// packet_type (4 high bits)
	// protocol version (4 low bits)
	byte ver_type;
	byte version() const { return ver_type & 0xf; }
	byte type() const { return ver_type >> 4; }
	void set_version_and_type(byte v, byte t) { ver_type = (v & 0xf) | (t << 4); }
	void set_version(byte v) { ver_type = (ver_type & 0xf0) | (v & 0xf); }
	void set_type(byte t) { ver_type = (ver_type & 0xf) | (t << 4); }

	// Type of the first extension header
	byte ext;
	// connection ID
	uint16_big connid;
	uint32_big tv_usec;
	uint32_big reply_micro;
	// receive window size in bytes
	uint32_big windowsize;
	// Sequence number
	uint16_big seq_nr;
	// Acknowledgment number
	uint16_big ack_nr;
};

// Header extensions. Padding fills an MTU probe up to the size being probed.
// Its bytes mean nothing; a receiver skips it as it skips any extension type
// it does not know. It takes the highest type, far from the ones in use: BEP 29
// defines 1 (selective ACK), libtorrent uses 3 (close reason), and libutp still
// parses 2 (extension bits), which BEP 29 dropped in 2012.
static const byte UTP_EXT_BITS = 2;
static const byte UTP_EXT_PADDING = 255;

// A selective ACK has one bit per packet, the first for ack_nr + 2. Its mask is as long as the
// packets held need, in multiples of 4 bytes (BEP 29), up to 124: upstream libutp built with
// UTP_DEBUG_LOGGING writes one character per bit into a 1024-byte log buffer, and a 128-byte
// mask leaves no room for its NUL. Packets held further along are reported once ack_nr moves.
static constexpr size_t SACK_MAX_BYTES = 124;
static_assert(SACK_MAX_BYTES % 4 == 0 && SACK_MAX_BYTES <= 255, "a multiple of 4 that fits the length byte");

// The most packets in flight: as many as the longest selective ACK libutp writes reports on.
// That is one for each bit, and the packet before the first bit, which is always missing.
// The peer could ACK a packet past them only once ack_nr moves, long after it arrived.
// Its RTT sample would be as long as the recovery, and so would the timeout.
// A peer that writes shorter masks, such as an older libutp, can still cause such samples.
static constexpr int MAX_FLIGHT_PACKETS = int(SACK_MAX_BYTES) * 8 + 1;
static_assert(MAX_FLIGHT_PACKETS < OUTGOING_BUFFER_MAX_SIZE, "room for the FIN");

struct PACKED_ATTRIBUTE PacketFormatAckV1 {
	PacketFormatV1 pf;
	byte ext_next;
	byte ext_len;
	byte acks[SACK_MAX_BYTES];
};

#if (defined(__SVR4) && defined(__sun))
	#pragma pack(0)
#else
	#pragma pack(pop)
#endif

enum {
	ST_DATA = 0,		// Data packet.
	ST_FIN = 1,			// Finalize the connection. This is the last packet.
	ST_STATE = 2,		// State packet. Used to transmit an ACK with no data.
	ST_RESET = 3,		// Terminate connection forcefully.
	ST_SYN = 4,			// Connect SYN
	ST_NUM_STATES		// used for bounds checking
};

#if UTP_DEBUG_LOGGING
static const cstr flagnames[] = {
	"ST_DATA","ST_FIN","ST_STATE","ST_RESET","ST_SYN"
};
#endif

enum CONN_STATE {
	CS_UNINITIALIZED = 0,
	CS_IDLE,
	CS_SYN_SENT,
	CS_SYN_RECV,
	CS_CONNECTED,
	CS_CONNECTED_FULL,
	CS_GOT_FIN,
	CS_DESTROY_DELAY,
	CS_FIN_SENT,
	CS_RESET,
	CS_DESTROY
};

#if UTP_DEBUG_LOGGING
static const cstr statenames[] = {
	"UNINITIALIZED", "IDLE","SYN_SENT", "SYN_RECV", "CONNECTED","CONNECTED_FULL","GOT_FIN","DESTROY_DELAY","FIN_SENT","RESET","DESTROY"
};
#endif

struct OutgoingPacket {
	size_t length;
	size_t payload;
	size_t padding; // an MTU probe's, while cur_window counts it
	uint64 time_sent; // microseconds
	uint64 send_nr; // per-socket transmission ordinal, updated in send_packet()
	// max_window when this copy went out, less any loss cut for the same ACK, and scaled if a
	// lowered UTP_SNDBUF has clamped max_window since. The copy's loss and the delay its ACK
	// reports share one halving: unless the window has grown since, they take it to half of this
	// and no lower.
	uint32 sent_window;
	uint transmissions:24;
	// How many packets sent after this one's last send selective ACKs have newly acked since,
	// capped at DUPLICATE_ACKS_BEFORE_RESEND. For a resend, sacked_send_nr() says which count.
	uint sacked_after:2;
	// An ACK or selective ACK covered this packet and reported it missing since its last send.
	bool missing_reported:1;
	// missing_reported held when send_packet() last transmitted this packet.
	bool last_send_reported_missing:1;
	bool need_resend:1;
	// sent as an MTU probe and counted lost for its size: resending it is
	// not a response to congestion
	bool lost_for_size:1;
	bool timed_out:1; // the oldest packet at an RTO; that RTO already set ssthresh
	// written with utp_write_ref(): data holds only the header, and the payload is the
	// caller's stream bytes at offset
	bool by_ref:1;
	// with by_ref: stream offset of the payload's first byte
	uint64 offset;
	// the padded size it went out at as an MTU probe, or 0
	uint32 probe_size;
	// Bytes that data can hold.
	size_t capacity;
	byte data[1];
};

// A pooled packet holds a header and payload up to the largest UDP payload of a 1500-byte
// Ethernet MTU, so every packet at libutp's default MTU fits. Bigger ones are allocated to size.
static const size_t POOLED_PACKET_DATA = 1500 - 20 - 8;
static constexpr size_t POOLED_PACKET_SIZE = offsetof(OutgoingPacket, data) + POOLED_PACKET_DATA;

// Largest uTP payload at the 1500-byte Ethernet MTU that utp_route_udp_mtu() caps at
// (POOLED_PACKET_DATA less the 20-byte uTP header: 1452 bytes).
static constexpr size_t REORDER_MAX_PACKET_PAYLOAD = POOLED_PACKET_DATA - sizeof(PacketFormatV1);

// The least payload bytes a socket may hold in the reorder buffer, whatever its opt_rcvbuf:
// all REORDER_BUFFER_MAX_SIZE - 1 (1023) slots of Ethernet-sized packets, 1,485,396 bytes.
// A sender stops counting SACKed packets toward cur_window, and get_rcv_window() does not
// subtract held bytes, so while a hole persists a well-behaved sender can fill every slot.
static constexpr size_t REORDER_BUFFER_MIN_CAP = (REORDER_BUFFER_MAX_SIZE - 1) * REORDER_MAX_PACKET_PAYLOAD;

// Sentinel stored in inbuf when a packet's sequence number is tracked without holding its
// payload (zero-byte packets, and any packet held in CS_FIN_SENT). Its value is 0 so
// *(uint*)pp reads a zero-byte length like a heap entry.
static uint reorder_empty_marker = 0;

static void free_inbuf_entry(void *const entry) noexcept
{
	if (entry != &reorder_empty_marker)
		free(entry);
}

// Returns a packet whose data holds at least data_size bytes; its other fields are unset.
static OutgoingPacket *alloc_packet(utp_context *ctx, size_t data_size)
{
	OutgoingPacket *pkt;
	if (data_size <= POOLED_PACKET_DATA) {
		if (!ctx->packet_pool.empty()) {
			pkt = (OutgoingPacket*)ctx->packet_pool.back();
			ctx->packet_pool.pop_back();
			ASAN_UNPOISON_MEMORY_REGION(pkt, POOLED_PACKET_SIZE);
		} else {
			pkt = (OutgoingPacket*)malloc(POOLED_PACKET_SIZE);
		}
		pkt->capacity = POOLED_PACKET_DATA;
	} else {
		pkt = (OutgoingPacket*)malloc(offsetof(OutgoingPacket, data) + data_size);
		pkt->capacity = data_size;
	}
	return pkt;
}

static void free_packet(utp_context *ctx, OutgoingPacket *pkt)
{
	if (pkt == NULL) return;
	if (pkt->capacity == POOLED_PACKET_DATA && ctx->packet_pool.size() < MAX_POOLED_PACKETS) {
		// packet_pool has room reserved for MAX_POOLED_PACKETS, so this does not allocate.
		ctx->packet_pool.push_back(pkt);
		ASAN_POISON_MEMORY_REGION(pkt, POOLED_PACKET_SIZE);
	} else {
		free(pkt);
	}
}

struct SizableCircularBuffer {
	// This is the mask. Since it's always a power of 2, adding 1 to this value will return the size.
	size_t mask;
	// This is the elements that the circular buffer points to
	void **elements;

	void *get(size_t i) const { assert(elements); return elements ? elements[i & mask] : NULL; }
	void put(size_t i, void *data) { assert(elements); elements[i&mask] = data; }

	void grow(size_t item, size_t index);
	void ensure_size(size_t item, size_t index) { if (index > mask) grow(item, index); }
	size_t size() { return mask + 1; }
};

// Item contains the element we want to make space for
// index is the index in the list.
void SizableCircularBuffer::grow(size_t item, size_t index)
{
	// Figure out the new size.
	size_t size = mask + 1;
	do size *= 2; while (index >= size);

	// Allocate the new buffer
	void **buf = (void**)calloc(size, sizeof(void*));

	size--;

	// Copy elements from the old buffer to the new buffer
	for (size_t i = 0; i <= mask; i++) {
		buf[(item - index + i) & size] = get(item - index + i);
	}

	// Swap to the newly allocated buffer
	mask = size;
	free(elements);
	elements = buf;
}

// compare if lhs is less than rhs, taking wrapping
// into account. if lhs is close to UINT_MAX and rhs
// is close to 0, lhs is assumed to have wrapped and
// considered smaller
static inline bool wrapping_compare_less(uint32 lhs, uint32 rhs, uint32 mask)
{
	// distance walking from lhs to rhs, downwards
	const uint32 dist_down = (lhs - rhs) & mask;
	// distance walking from lhs to rhs, upwards
	const uint32 dist_up = (rhs - lhs) & mask;

	// if the distance walking up is shorter, lhs
	// is less than rhs. If the distance walking down
	// is shorter, then rhs is less than lhs
	return dist_up < dist_down;
}

struct DelayHist {
	uint32 delay_base;

	// this is the history of delay samples,
	// normalized by using the delay_base. These
	// values are always greater than 0 and measures
	// the queuing delay in microseconds
	uint32 cur_delay_hist[CUR_DELAY_SIZE];
	size_t cur_delay_idx;

	// this is the history of delay_base. It's
	// a number that doesn't have an absolute meaning
	// only relative. It doesn't make sense to initialize
	// it to anything other than values relative to
	// what's been seen in the real world.
	uint32 delay_base_hist[DELAY_BASE_HISTORY];
	size_t delay_base_idx;
	// the time when we last stepped the delay_base_idx
	uint64 delay_base_time;

	bool delay_base_initialized;

	void clear(uint64 current_ms)
	{
		delay_base_initialized = false;
		delay_base = 0;
		cur_delay_idx = 0;
		delay_base_idx = 0;
		delay_base_time = current_ms;
		for (size_t i = 0; i < CUR_DELAY_SIZE; i++) {
			cur_delay_hist[i] = 0;
		}
		for (size_t i = 0; i < DELAY_BASE_HISTORY; i++) {
			delay_base_hist[i] = 0;
		}
	}

	void shift(const uint32 offset)
	{
		// the offset should never be "negative"
		// assert(offset < 0x10000000);

		// increase all of our base delays by this amount
		// this is used to take clock skew into account
		// by observing the other side's changes in its base_delay
		for (size_t i = 0; i < DELAY_BASE_HISTORY; i++) {
			delay_base_hist[i] += offset;
		}
		delay_base += offset;
	}

	void add_sample(const uint32 sample, uint64 current_ms)
	{
		// The two clocks (in the two peers) are assumed not to
		// progress at the exact same rate. They are assumed to be
		// drifting, which causes the delay samples to contain
		// a systematic error, either they are under-
		// estimated or over-estimated. This is why we update the
		// delay_base every two minutes, to adjust for this.

		// This means the values will keep drifting and eventually wrap.
		// We can cross the wrapping boundry in two directions, either
		// going up, crossing the highest value, or going down, crossing 0.

		// if the delay_base is close to the max value and sample actually
		// wrapped on the other end we would see something like this:
		// delay_base = 0xffffff00, sample = 0x00000400
		// sample - delay_base = 0x500 which is the correct difference

		// if the delay_base is instead close to 0, and we got an even lower
		// sample (that will eventually update the delay_base), we may see
		// something like this:
		// delay_base = 0x00000400, sample = 0xffffff00
		// sample - delay_base = 0xfffffb00
		// this needs to be interpreted as a negative number and the actual
		// recorded delay should be 0.

		// It is important that all arithmetic that assume wrapping
		// is done with unsigned intergers. Signed integers are not guaranteed
		// to wrap the way unsigned integers do. At least GCC takes advantage
		// of this relaxed rule and won't necessarily wrap signed ints.

		// remove the clock offset and propagation delay.
		// delay base is min of the sample and the current
		// delay base. This min-operation is subject to wrapping
		// and care needs to be taken to correctly choose the
		// true minimum.

		// specifically the problem case is when delay_base is very small
		// and sample is very large (because it wrapped past zero), sample
		// needs to be considered the smaller

		if (!delay_base_initialized) {
			// delay_base being 0 suggests that we haven't initialized
			// it or its history with any real measurements yet. Initialize
			// everything with this sample.
			for (size_t i = 0; i < DELAY_BASE_HISTORY; i++) {
				// if we don't have a value, set it to the current sample
				delay_base_hist[i] = sample;
				continue;
			}
			delay_base = sample;
			delay_base_initialized = true;
		}

		if (wrapping_compare_less(sample, delay_base_hist[delay_base_idx], TIMESTAMP_MASK)) {
			// sample is smaller than the current delay_base_hist entry
			// update it
			delay_base_hist[delay_base_idx] = sample;
		}

		// is sample lower than delay_base? If so, update delay_base
		if (wrapping_compare_less(sample, delay_base, TIMESTAMP_MASK)) {
			// sample is smaller than the current delay_base
			// update it
			delay_base = sample;
		}

		// this operation may wrap, and is supposed to
		const uint32 delay = sample - delay_base;
		// sanity check. If this is triggered, something fishy is going on
		// it means the measured sample was greater than 32 seconds!
		//assert(delay < 0x2000000);

		cur_delay_hist[cur_delay_idx] = delay;
		cur_delay_idx = (cur_delay_idx + 1) % CUR_DELAY_SIZE;

		// once every minute
		if (current_ms - delay_base_time > 60 * 1000) {
			delay_base_time = current_ms;
			delay_base_idx = (delay_base_idx + 1) % DELAY_BASE_HISTORY;
			// clear up the new delay base history spot by initializing
			// it to the current sample, then update it
			delay_base_hist[delay_base_idx] = sample;
			delay_base = delay_base_hist[0];
			// Assign the lowest delay in the last 2 minutes to delay_base
			for (size_t i = 0; i < DELAY_BASE_HISTORY; i++) {
				if (wrapping_compare_less(delay_base_hist[i], delay_base, TIMESTAMP_MASK))
					delay_base = delay_base_hist[i];
			}
		}
	}

	uint32 get_value()
	{
		uint32 value = UINT_MAX;
		for (size_t i = 0; i < CUR_DELAY_SIZE; i++) {
			value = std::min(cur_delay_hist[i], value);
		}
		// value could be UINT_MAX if we have no samples yet...
		return value;
	}
};

struct UTPSocket {
	~UTPSocket();

	PackedSockAddr addr;
	// addr as the sockaddr handed to the sendto, MTU and overhead callbacks, converted once when
	// addr is set rather than for every packet.
	PeerSockAddr peer_sockaddr;
	utp_context *ctx;

	int ida; //for ack socket list
	socklen_t peer_sockaddr_len; // here rather than beside peer_sockaddr: fills the hole before cur_window

	uint16 retransmit_count;

	uint16 reorder_count;
	byte duplicate_ack;

	// the number of packets in the send queue. Packets that haven't
	// yet been sent count as well as packets marked as needing resend
	// the oldest un-acked packet in the send queue is seq_nr - cur_window_packets
	uint16 cur_window_packets;

	// how much of the window is used, number of bytes in-flight
	// packets that have not yet been sent do not count, packets
	// that are marked as needing to be re-sent (due to a timeout)
	// don't count either
	size_t cur_window;
	// maximum window size, in bytes
	size_t max_window;

	// The part of a byte left over from window decreases above the delay target, in [0, 1).
	double delay_decrease_fraction;
	// The part of a byte left over from window increases below the delay target, in [0, 1).
	// Never reset: a stale remainder is worth less than a byte.
	double delay_increase_fraction;
	// UTP_SNDBUF setting, in bytes
	size_t opt_sndbuf;
	// UTP_RCVBUF setting, in bytes
	size_t opt_rcvbuf;
	// payload bytes held in the reorder buffer (inbuf)
	size_t reorder_bytes;

	// this is the target delay, in microseconds
	// for this socket. defaults to 100000.
	size_t target_delay;

	// Is a FIN packet in the reassembly buffer?
	bool got_fin:1;
	// UTP_ICMP_SOFT: take every ICMP error as soft
	bool icmp_soft:1;
	// Timeout procedure
	bool fast_timeout:1;
	// A tail loss probe went out since the peer last acknowledged the oldest packet
	bool probe_sent:1;
	// A timeout has resent since the peer last acknowledged a packet (retransmit_count skips
	// probe timeouts)
	bool timeout_resent:1;
	// A timeout shrank the window and the peer has acknowledged nothing since
	bool timeout_undo_pending:1;
	// The peer has sent a selective ACK: it adds one whenever it holds packets past a hole
	bool peer_sent_sack:1;
	// The UTP_ON_ERROR code of the last ICMP report that left the connection
	// open, given when a timeout ends it; -1: none since the peer's last packet
	int8 icmp_error;

	// max receive window for other end, in bytes
	size_t max_window_user;
	// seq_nr and ack_nr of the packet max_window_user came from
	uint16 window_seq_nr;
	uint16 window_ack_nr;
	// the peer's timestamp of the packet max_window_user came from
	uint32 window_usec;
	CONN_STATE state;
	// TickCount when the last halving for loss began (wraps)
	int64 last_rwin_decay;
	// The send_nr of the last packet sent, 0 before the first. send_packet() increments it.
	uint64 next_send_nr;
	// next_send_nr when the window was last cut for loss, or restarted from one packet by a
	// timeout, but not counting what the ACK or timeout that did it resent. A loss of a copy with
	// send_nr <= loss_cut_send_nr belongs to the window already cut (RFC 6675, section 5; RFC
	// 6582, section 4); a copy sent after the cut has a higher send_nr, even within the same
	// held-clock tick.
	// A cut that only completes or shares a halving moves it only up to the last copy sent under at
	// least twice what the cut leaves: copies sent after that still answer for their own losses.
	uint64 loss_cut_send_nr;
	// next_send_nr when the last halving for loss began, and the least fraction of the window that
	// losses sharing that halving may leave: 0.5 at its start, 1 once all of it is taken. Losses of
	// copies sent up to then share it, and so do all losses for MAX_WINDOW_DECAY.
	uint64 loss_halving_send_nr;
	double loss_keep_ratio;
	// The send_nr of the copy a tail loss probe replaced, while no later resend or ACK of the
	// oldest packet has settled it; 0 otherwise.
	uint64 probe_lost_send_nr;
	// That copy's sent_window.
	uint32 probe_lost_window;

	// the sequence number of the FIN packet. This field is only set
	// when we have received a FIN, and the flag field has the FIN flag set.
	// it is used to know when it is safe to destroy the socket, we must have
	// received all packets up to this sequence number first.
	uint16 eof_pkt;

	// All sequence numbers up to including this have been properly received
	// by us
	uint16 ack_nr;
	// Whether UTP_ON_READ has the packet after ack_nr now. ack_nr moves once it returns, so that
	// a later packet that arrives in the callback is held, and read after this one.
	bool reading;
	// This is the sequence number for the next packet to be sent.
	uint16 seq_nr;

	uint16 timeout_seq_nr;

	// The first packet that three duplicate ACKs without a selective ACK may resend, so that
	// they resend each packet once, and the next one that the fast timeout-retry resends.
	// selective_ack() and resend_lost_packets() do not check it: they go by send_nr and
	// time_sent, and resend a packet again when its resend is lost.
	uint16 fast_resend_seq_nr;

	uint32 reply_micro;

	uint64 last_got_packet;
	// When the peer last acknowledged a packet, in ms
	uint64 last_acked;
	// The latest send time, in microseconds, of a packet the peer has acknowledged
	uint64 latest_acked_send_time;
	uint64 last_sent_packet;
	uint64 last_measured_delay;

	// timestamp of the last time the cwnd was full
	// this is used to prevent the congestion window
	// from growing when we're not sending at capacity
	mutable uint64 last_maxed_out_window;

	void *userdata;

	// The smoothed round trip time and its variance in us. In whole ms a LAN's
	// samples read 0 or 1, and an average of them stops moving within a few ms
	// of the samples.
	uint64 rtt_us;
	uint64 rtt_var_us;
	// false until the first sample
	bool got_rtt;
	// Round trip timeout
	uint rto;
	DelayHist rtt_hist;
	uint retransmit_timeout;
	// The RTO timer will timeout here.
	uint64 rto_timeout;
	// When a window probe is due, unless the peer acks a packet, advertises a window of 0, or opens
	// its window and closes it again before
	uint64 zerowindow_time;
	// Probes of a window of 0 sent since the peer last advertised it
	byte window_probes;

	// Connection IDs are 16 bits, as on the wire. The two IDs of a
	// connection are one apart, so they can be 0xffff and 0.
	uint16 conn_seed;
	// Connection ID for packets I receive
	uint16 conn_id_recv;
	// Connection ID for packets I send
	uint16 conn_id_send;
	// Last rcv window we advertised, in bytes
	size_t last_rcv_win;

	DelayHist our_hist;
	DelayHist their_hist;

	// extension bytes from SYN packet
	byte extensions[8];

	// flush_packets() starts here: every packet in flight before it has been sent and
	// is not waiting to be resent. Outside the window it is ignored.
	uint16 flush_from;

	// Stream bytes written so far: the stream offset of the next byte written
	uint64 write_offset;

	// UTP_WRITE_REF: the caller writes only with utp_write_ref() and keeps the bytes
	bool write_ref;

	// MTU Discovery
	// time when we should restart the MTU discovery
	uint64 mtu_discover_time;
	// ceiling and floor of binary search. floor is the largest size known
	// to get through, and the size of every new packet. last is the size
	// of the next probe
	uint32 mtu_ceiling, mtu_floor, mtu_last;
	// we only ever have a single probe in flight at any given time: this
	// packet, or NULL. ack_packet() clears it before it frees the packet,
	// and utp_write_ref_copy() moves it to the copy that replaces it
	OutgoingPacket *mtu_probe;
	// probes lost in a row at mtu_probe_losses_size or less
	uint32 mtu_probe_losses, mtu_probe_losses_size;
	// the last probe counted lost: an ACK of its padded copy after the
	// resend shows that size (its probe_size) gets through
	uint32 mtu_lost_seq;
	// the ceiling needs no probe before the search ends (mtu_probe_lost())
	bool mtu_ceiling_probed;
	// with no common size left between floor and ceiling, probe the grid
	// (MTU_GRID) and bisect, instead of ending the search
	bool mtu_grid_search;
	// the ceiling is the next-hop MTU of an ICMP report: lost, it goes below
	// its probe's size, not kept as at the first try (mtu_probe_lost())
	bool mtu_ceiling_reported;

	// this is the average delay samples, as compared to the initial
	// sample. It's averaged over 5 seconds
	int32 average_delay;
	// this is the sum of all the delay samples
	// we've made recently. The important distinction
	// of these samples is that they are all made compared
	// to the initial sample, this is to deal with
	// wrapping in a simple way.
	int64 current_delay_sum;
	// number of sample ins current_delay_sum
	int current_delay_samples;
	// initialized to 0, set to the first raw delay sample
	// each sample that's added to current_delay_sum
	// is subtracted from the value first, to make it
	// a delay relative to this sample
	uint32 average_delay_base;
	// the next time we should add an average delay
	// sample into average_delay_hist
	uint64 average_sample_time;
	// the estimated clock drift between our computer
	// and the endpoint computer. The unit is microseconds
	// per 5 seconds
	int32 clock_drift;
	// just used for logging
	int32 clock_drift_raw;

	SizableCircularBuffer inbuf, outbuf;

	// Public per-socket statistics, returned by utp_get_stats()
	utp_socket_stats _stats;

	// What holds data back since send_limit_ms, for the *_limited_ms stats.
	// is_full() and is_write_full() set it each time they decide.
	enum SendLimit : uint8 { SEND_LIMIT_NONE, SEND_LIMIT_APP, SEND_LIMIT_CWND, SEND_LIMIT_RWND };
	SendLimit send_limit;
	uint64 send_limit_ms;
	// Add the time since send_limit_ms to the stat of send_limit, then switch to `limit`.
	void set_send_limit(SendLimit limit);

	// true if we're in slow-start (exponential growth) phase
	bool slow_start;

	// the slow-start threshold, in bytes
	size_t ssthresh;
	// The most bytes in flight since inflight_peak_ms, about one round trip, as RFC 7661's
	// pipeACK: slow start grows the window only while this is half of it or more.
	size_t inflight_peak;
	uint64 inflight_peak_ms;

	// The congestion state before the last timeout, restored if it proves spurious
	size_t undo_max_window;
	bool undo_slow_start;
	size_t undo_ssthresh;
	uint32 undo_loss_cuts;
	uint64 undo_loss_cut_bytes;
	uint64 undo_loss_cut_send_nr;
	// When the oldest packet was resent before the timeout it judges, in microseconds. Later
	// resends move its time_sent.
	uint64 undo_first_resend;

	void undo_spurious_timeout(bool oldest_acked, uint32 peer_time, uint32 peer_reply_micro);

	UTP_PRINTF_FORMAT(3, 4)
	void log(int level, char const *fmt, ...)
	{
		va_list va;
		char buf[4096], buf2[4096];

		// don't bother with vsnprintf() etc calls if we're not going to log.
		if (!ctx->would_log(level)) {
			return;
		}

		va_start(va, fmt);
		vsnprintf(buf, 4096, fmt, va);
		va_end(va);
		buf[4095] = '\0';

		snprintf(buf2, 4096, "%p %s %06u %s", (void*)this, addrfmt(addr, addrbuf), conn_id_recv, buf);
		buf2[4095] = '\0';

		ctx->log_unchecked(this, "%s", buf2);
	}

	void schedule_ack();
	// Whether an ACK sent now has a selective ACK: packets are held past a hole. The peer's
	// FIN drops those past eof_pkt, so none are held once ack_nr reaches it.
	[[nodiscard]] bool sends_selective_ack() const noexcept { return reorder_count != 0; }

	// called every time mtu_floor or mtu_ceiling are adjusted
	void mtu_search_update();
	void mtu_probe_lost();
	void mtu_probe_mark_lost();
	void mtu_packet_lost(const OutgoingPacket *pkt, const char *tag);
	bool mtu_timeout();
	void packets_after(uint16 seq, bool &acked, bool &unacked) const;
	void mtu_too_big(uint16 quoted_seq, uint32 reported);
	void mtu_reset(uint32 max_ceiling = UINT32_MAX);
	void mtu_search_from_ceiling(uint32 grid_floor, bool reported);
	void mtu_log(const char *tag);
	uint32 mtu_family_floor() const;
	bool mtu_no_common_size_above(uint32 floor) const;
	uint32 mtu_common_size(uint32 lo, uint32 hi, bool median) const;
	uint32 mtu_grid_size(uint32 lo, uint32 hi) const;
	size_t mtu_probe_size_wanted(size_t length, bool &lone) const;
	size_t mtu_probe_size_for(const OutgoingPacket *pkt) const;

	// Give the application the payload of the packet after ack_nr
	void deliver_payload(const byte *data, size_t len);
	// How many packets past the next one expected packet `seq` is: 0 for that one, and close to
	// SEQ_NR_MASK for one received before.
	[[nodiscard]] uint past_expected(uint16 seq) const noexcept
	{
		return (seq - ack_nr - 1) & SEQ_NR_MASK;
	}
	// The most payload bytes the reorder buffer may hold: one receive window SACKed and
	// another in flight behind the same hole, as get_rcv_window() ignores held bytes.
	[[nodiscard]] size_t reorder_cap() const noexcept { return std::max(2 * opt_rcvbuf, REORDER_BUFFER_MIN_CAP); }
	// Remove packet `seq` from the reorder buffer. Returns its entry, for the caller to pass
	// to free_inbuf_entry(), or NULL if it is not held.
	[[nodiscard]] void *take_reorder_entry(size_t seq) noexcept;
	// Free payloads held in the reorder buffer, keeping only sequence markers
	void drop_reorder_payload() noexcept;
	// Free all entries held in the reorder buffer
	void clear_reorder_buffer() noexcept;
	// Free entries in the reorder buffer past eof_pkt
	void drop_reorder_past_eof() noexcept;

	// Calculates the current receive window
	size_t get_rcv_window()
	{
		// Trim window down according to what's already in buffer.
		const size_t numbuf = utp_call_get_read_buffer_size(this->ctx, this);
		assert((int)numbuf >= 0);
		return opt_rcvbuf > numbuf ? opt_rcvbuf - numbuf : 0;
	}

	// Test if we're ready to decay max_window
	// XXX this breaks when spaced by > INT_MAX/2, which is 49
	// days; the failure mode in that case is we do an extra decay
	// or fail to do one when we really shouldn't.
	bool can_decay_win(int64 msec) const
	{
                return (msec - last_rwin_decay) >= MAX_WINDOW_DECAY;
	}

	void resend_lost_packets(uint16 reported_end, uint64 cut_send_nr);

	// `seq` was resent or acked: see fast_resend_seq_nr
	void skip_fast_resend_past(const uint16 seq) noexcept
	{
		const uint16 next = (seq + 1) & ACK_NR_MASK;
		if (wrapping_compare_less(fast_resend_seq_nr, next, ACK_NR_MASK))
			fast_resend_seq_nr = next;
	}

	// A probe lost the first time was most likely too big: no congestion response for it (RFC
	// 8899, section 3)
	bool probe_lost_first_time(const OutgoingPacket *pkt) const
	{
		return pkt->transmissions == 1 && (pkt == mtu_probe || pkt->lost_for_size);
	}

	// The shortest round trip seen recently, in milliseconds
	[[nodiscard]] uint shortest_rtt() const noexcept
	{
		return rtt_hist.delay_base_initialized ? rtt_hist.delay_base : rtt_ms();
	}

	// Whether the window already answers for a copy sent at `send_nr` under a window of
	// `sent_window`: a loss cut or a timeout since covers it, or the window is down to half of that.
	[[nodiscard]] bool window_answers(const uint64 send_nr, const size_t sent_window) const noexcept
	{
		return send_nr <= loss_cut_send_nr || sent_window / 2 >= max_window;
	}

	// Halve the congestion window for the loss of a copy sent at `lost_send_nr`
	// under a window of `lost_window`, unless the window already answers for it.
	// `cut_send_nr` is the new cut boundary. If the window shrank since that copy
	// went out, cut only what is left to half of `lost_window`, and move the
	// boundary only past the copies that this answers for. A loss of a copy sent
	// before the last halving for loss began, or found less than MAX_WINDOW_DECAY
	// after that, takes no more than what is left of that halving. Never drop
	// below two full packets, RFC 6817's MIN_CWND (or MIN_WINDOW_SIZE): with one
	// in flight, no later packet's ACK can show its loss, and a window below one
	// could hold every new packet until a timeout.
	void maybe_decay_win(const uint64 current_ms, const uint64 lost_send_nr, const size_t lost_window,
		const uint64 cut_send_nr) noexcept
	{
		if (window_answers(lost_send_nr, lost_window))
			return;
		const size_t before = max_window;
		if (lost_send_nr > loss_halving_send_nr && can_decay_win(current_ms)) {
			if (before >= lost_window)
				loss_cut_send_nr = cut_send_nr;
			loss_halving_send_nr = cut_send_nr;
			loss_keep_ratio = 0.5;
			last_rwin_decay = current_ms;
		} else if (loss_keep_ratio >= 1) {
			return;
		}
		const size_t floor = std::min(before, std::max<size_t>(2 * get_packet_size(), MIN_WINDOW_SIZE));
		max_window = std::max({std::max(before, lost_window) / 2, size_t(before * loss_keep_ratio), floor});
		if (max_window < before) {
			if (loss_keep_ratio <= 0.5) // the first cut of this halving
				++_stats.loss_cuts;
			_stats.loss_cut_bytes += before - max_window;
			for (int i = 0; i < cur_window_packets; ++i) {
				OutgoingPacket *const pkt = (OutgoingPacket*)outbuf.get(seq_nr - i - 1);
				if (pkt == NULL)
					continue;
				if (pkt->send_nr > cut_send_nr) // this ACK resent it before the cut: count it as sent after
					pkt->sent_window = uint32(max_window);
				else if (pkt->sent_window / 2 >= max_window) // answered, even if the window grows again
					loss_cut_send_nr = std::max(loss_cut_send_nr, pkt->send_nr);
			}
		}
		loss_keep_ratio = before >= lost_window || max_window <= floor
			? 1 : std::min(1.0, loss_keep_ratio * before / max_window);
		slow_start = false;
		ssthresh = max_window;
	}

	size_t get_header_size() const
	{
		return sizeof(PacketFormatV1);
	}

	size_t get_udp_mtu()
	{
		return utp_call_get_udp_mtu(this->ctx, this, &peer_sockaddr.sa, peer_sockaddr_len);
	}

	// Not get_udp_overhead(): libutp's default adds Teredo's outer headers for
	// IPv6, and those are not part of a link's MTU
	uint32 ip_overhead() const { return udp_ip_overhead(addr.get_family() == AF_INET6); }

	size_t get_udp_overhead()
	{
		return utp_call_get_udp_overhead(this->ctx, this, &peer_sockaddr.sa, peer_sockaddr_len);
	}

	size_t get_overhead()
	{
		return get_udp_overhead() + get_header_size();
	}

	void send_data(byte* b, size_t length, bandwidth_type_t type, uint32 flags = 0, const OutgoingPacket *ref = NULL,
		size_t padding = 0);

	// Send an ST_STATE packet that acks up to `ack`
	void send_state(uint16 ack);

	void send_ack();

	void send_keep_alive();

	void send_window_probe();

	static void send_rst(utp_context *ctx,
						 const PackedSockAddr &addr, uint32 conn_id_send,
						 uint16 ack_nr, uint16 seq_nr);

	void send_packet(OutgoingPacket *pkt);

	// Whether to give up on a peer that answered neither a packet nor the `resends` copies after
	// it, the last of which waited `timeout` ms.
	[[nodiscard]] static constexpr bool gives_up(const uint resends, const uint timeout) noexcept
	{
		return resends >= 4 && timeout >= MIN_GIVE_UP_TIMEOUT;
	}
	// Whether the window has no room for `bytes` of payload.
	// `resend`: the packet to send is a resend, which never waits for a lone MTU probe
	bool is_full(size_t bytes, bool resend = false);
	// Whether a write must wait: the window is full, or MAX_FLIGHT_PACKETS are queued
	[[nodiscard]] bool is_write_full(size_t bytes);
	// Mark the socket writable if a write need not wait any more
	void notify_writable();
	// the most bytes in flight: the congestion window, the peer's receive
	// window and opt_sndbuf. Not std::min() over an initializer list: that puts
	// the values in an array on the stack, and GCC then keeps is_full() out of line.
	// NOLINTNEXTLINE(modernize-min-max-use-initializer-list)
	size_t max_send() const { return std::min(std::min(max_window, opt_sndbuf), max_window_user); }
	// The smoothed round trip time in ms, rounded, for the RTO and the logs
	[[nodiscard]] uint rtt_ms() const noexcept { return (uint)((rtt_us + 500) / 1000); }
	[[nodiscard]] bool answers_last_send(const OutgoingPacket *pkt, uint64 now, uint32 peer_time, uint32 peer_reply_micro) const noexcept;
	[[nodiscard]] uint64 sacked_send_nr(const OutgoingPacket *pkt, uint64 now, uint32 peer_time, uint32 peer_reply_micro) const noexcept;
	[[nodiscard]] uint sent_after_past_sack(uint64 after_send_nr, int reported_bits) const noexcept;
	bool flush_packets();
	[[nodiscard]] bool sends_each_new_packet();
	void write_outgoing_packet(size_t payload, uint flags, struct utp_iovec *iovec, size_t num_iovecs, bool flush = true);

	#ifdef _DEBUG
	void check_invariant();
	#endif

	void abort_connection(int err);
	void check_timeouts();
	// The payload in one ACK whose delay may shrink the window: what the window does not answer
	// for already, less late ACKs of an earlier copy, which say nothing of the last one's window.
	struct DelayCredit {
		size_t bytes = 0;
		size_t sent_window = std::numeric_limits<size_t>::max(); // the lowest of its packets
	};
	int ack_packet(uint16 seq, uint64 now, uint32 peer_time, uint32 peer_reply_micro, DelayCredit& credit);
	[[nodiscard]] size_t selective_ack_bytes(uint base, const byte* mask, byte len, int64& min_rtt, uint64 now, uint32 peer_time, uint32 peer_reply_micro, bool& newly_acked, uint64& max_sacked_send_nr) const noexcept;
	void selective_ack(uint base, const byte *mask, byte len, uint64 now, uint32 peer_time, uint32 peer_reply_micro, uint64 cut_send_nr, DelayCredit& credit);
	void resend_lost(uint16 v, OutgoingPacket *pkt, uint64 cut_send_nr);
	[[nodiscard]] size_t delay_decrease(const DelayCredit& credit, double overshoot) noexcept;
	int apply_ccontrol(size_t bytes_acked, const DelayCredit& credit, size_t prev_peer_window,
		uint32 actual_delay, int64 min_rtt);
	// returns the max number of bytes of payload the uTP
	// connection is allowed to send
	size_t get_packet_size() const { return mtu_floor - get_header_size(); }
	// The application's clock may be a 32-bit counter, and wrap (utp_clock_floor()).
	[[nodiscard]] bool window_probe_due() const noexcept
	{
		return (int)(ctx->current_ms - zerowindow_time) >= 0;
	}
	// The most payload of a new packet. A peer window below a full packet holds new packets, so
	// that they do not shrink to each small opening (RFC 9293, 3.8.6.2.1), until a window probe
	// is due: a packet that fits the window. Only with no packet before it, which would take some
	// of the window.
	[[nodiscard]] size_t new_packet_size() const noexcept
	{
		const size_t packet_size = get_packet_size();
		return cur_window_packets == 0 && max_window_user > 0 && window_probe_due()
			? std::min(packet_size, max_window_user) : packet_size;
	}
	// Whether the peer may still be half open: it accepted this connection, and we have written no
	// data. A copy of the SYN's number does not complete the connection (BEP 29: CS_SYN_RECV).
	[[nodiscard]] bool peer_half_open() const noexcept
	{
		return write_offset == 0 && conn_id_send == (uint16)(conn_id_recv + 1);
	}
	// The payload of the last packet while it waits to go out: the next write joins it if it has room.
	[[nodiscard]] size_t unsent_payload() const noexcept
	{
		const OutgoingPacket *const pkt = cur_window_packets > 0
			? (const OutgoingPacket*)outbuf.get(seq_nr - 1) : NULL;
		return pkt != NULL && pkt->transmissions == 0 ? pkt->payload : 0;
	}
	// The congestion window when the handshake completes: TCP's initial window (RFC 5681, 3.1), the
	// most RFC 6817 allows LEDBAT. One packet if a SYN or a SYN-ACK was resent. The family's floor
	// keeps the packets below the size, over 2190 bytes, for which TCP's window is two.
	[[nodiscard]] size_t initial_window() const noexcept
	{
		constexpr size_t FOUR_PACKETS_MAX_SIZE = 1095;
		const size_t packet_size = get_packet_size();
		if (retransmit_count > 0) return packet_size;
		return (packet_size <= FOUR_PACKETS_MAX_SIZE ? 4 : 3) * packet_size;
	}
};

// Call it before the UTP_SENDTO of the packet that carries the ACK: a packet that the
// application hands to libutp in that callback schedules the next ACK.
static void removeSocketFromAckList(UTPSocket *conn)
{
	const auto ida = conn->ida;
	if (ida < 0)
		return;

	auto& acks = conn->ctx->ack_sockets;
	assert(acks[ida]->ida == ida);

	// fast-remove `conn` from acks by swapping w/last and resizing.
	// update `ida` index for both swapped sockets.
	// note the steps need to be safe even when conn == acks.back()
	std::swap(acks[ida], acks.back());
	acks[ida]->ida = ida;
	acks.resize(acks.size() - 1U);
	conn->ida = -1;
}

static void utp_register_sent_packet(utp_context *ctx, size_t length)
{
	if (length <= PACKET_SIZE_MID) {
		if (length <= PACKET_SIZE_EMPTY) {
			ctx->context_stats._nraw_send[PACKET_SIZE_EMPTY_BUCKET]++;
		} else if (length <= PACKET_SIZE_SMALL) {
			ctx->context_stats._nraw_send[PACKET_SIZE_SMALL_BUCKET]++;
		} else
			ctx->context_stats._nraw_send[PACKET_SIZE_MID_BUCKET]++;
	} else {
		if (length <= PACKET_SIZE_BIG) {
			ctx->context_stats._nraw_send[PACKET_SIZE_BIG_BUCKET]++;
		} else
			ctx->context_stats._nraw_send[PACKET_SIZE_HUGE_BUCKET]++;
	}
}

static void send_to_sockaddr(utp_context *ctx, const byte *p, size_t len, const PeerSockAddr &to, socklen_t tolen, uint32 flags)
{
	utp_register_sent_packet(ctx, len);
	utp_call_sendto(ctx, NULL, p, len, &to.sa, tolen, flags);
}

void send_to_addr(utp_context *ctx, const byte *p, size_t len, const PackedSockAddr &addr, uint32 flags = 0)
{
	PeerSockAddr to;
	const socklen_t tolen = addr.to_sockaddr(&to);
	send_to_sockaddr(ctx, p, len, to, tolen, flags);
}

void UTPSocket::schedule_ack()
{
	if (ida == -1){
		#if UTP_DEBUG_LOGGING
		log(UTP_LOG_DEBUG, "schedule_ack");
		#endif
		ida = ctx->ack_sockets.size();
		ctx->ack_sockets.push_back(this);
	} else {
		#if UTP_DEBUG_LOGGING
		log(UTP_LOG_DEBUG, "schedule_ack: already in list");
		#endif
	}
}

// @ref: a packet written with utp_write_ref(); b is then its header, and length counts its payload too
void UTPSocket::send_data(byte* b, size_t length, bandwidth_type_t type, uint32 flags, const OutgoingPacket *ref,
	size_t padding)
{
	// time stamp this packet with local time, the stamp goes into
	// the header of every packet at the 8th byte for 8 bytes :
	// two integers, check packet.h for more
	uint64 time = utp_socket_microseconds(ctx, this);

	PacketFormatV1* b1 = (PacketFormatV1*)b;
	b1->tv_usec = (uint32)time;
	b1->reply_micro = reply_micro;

	last_sent_packet = ctx->current_ms;

	_stats.nbytes_xmit += length;
	++_stats.nxmit;

	if (ctx->callbacks[UTP_ON_OVERHEAD_STATISTICS]) {
		size_t n;
		if (type == payload_bandwidth) {
			// if this packet carries payload, just
			// count the header as overhead
			type = header_overhead;
			n = get_overhead() + padding;
		} else {
			n = length + get_udp_overhead();
		}
		utp_call_on_overhead_statistics(ctx, this, true, n, type);
	}
#if UTP_DEBUG_LOGGING
	int flags2 = b1->type();
	uint16 seq_nr = b1->seq_nr;
	uint16 ack_nr = b1->ack_nr;
	log(UTP_LOG_DEBUG, "send %s len:%u id:%u timestamp:" I64u " reply_micro:%u flags:%s seq_nr:%u ack_nr:%u",
		addrfmt(addr, addrbuf), (uint)length, conn_id_send, time, reply_micro, flagnames[flags2],
		seq_nr, ack_nr);
#endif
	if (ref) {
		utp_register_sent_packet(ctx, length);
		utp_call_sendto_ref(ctx, this, b, length - ref->payload, ref->offset, ref->payload,
			&peer_sockaddr.sa, peer_sockaddr_len, flags);
	} else {
		send_to_sockaddr(ctx, b, length, peer_sockaddr, peer_sockaddr_len, flags);
	}
}

void UTPSocket::send_state(const uint16 ack)
{
	PacketFormatAckV1 pfa;

	size_t len;
	last_rcv_win = get_rcv_window();
	pfa.pf.set_version_and_type(1, ST_STATE);
	pfa.pf.ext = 0;
	pfa.pf.connid = conn_id_send;
	pfa.pf.ack_nr = ack;
	pfa.pf.seq_nr = seq_nr;
	pfa.pf.windowsize = (uint32)last_rcv_win;
	len = sizeof(PacketFormatV1);

	if (sends_selective_ack()) {
		// if reorder count > 0, send an EACK.
		pfa.pf.ext = 1;
		pfa.ext_next = 0;

		// reorder count should only be non-zero
		// if the packet ack_nr + 1 has not yet
		// been received
		assert(inbuf.get(ack + 1) == NULL);
		// Generate bit mask of segments received: every packet held that the mask has a bit for
		// (SACK_MAX_BYTES), so the peer need not resend any of them, and sees each hole in one
		// round trip. A packet held is less than inbuf.size() - 1 past the next one expected
		// (utp_process_incoming() grows inbuf to hold it). A keepalive acks one packet less
		// (send_keep_alive()), which puts that packet a bit further along: scan every slot of
		// inbuf the mask has a bit for. The slots of the packets up to the next one expected are
		// empty. No more than reorder_count packets are held: stop once that many are marked.
		const size_t window = std::min(inbuf.size(), SACK_MAX_BYTES * 8);
		memset(pfa.acks, 0, ((window + 31) / 32) * 4);
		size_t last = 0;
		for (size_t i = 0, held = 0; i < window && held < reorder_count; i++) {
			if (inbuf.get(ack + i + 2) != NULL) {
				pfa.acks[i >> 3] |= (byte)(1 << (i & 7));
				last = i;
				++held;

				#if UTP_DEBUG_LOGGING
				log(UTP_LOG_DEBUG, "EACK packet [%u]", (uint16)(ack + i + 2));
				#endif
			}
		}
		const size_t sack_len = (last / 32 + 1) * 4;
		pfa.ext_len = (byte)sack_len;
		len += sack_len + 2;

		#if UTP_DEBUG_LOGGING
		log(UTP_LOG_DEBUG, "Sending EACK %u [%u] len:%u", ack, conn_id_send, (uint)sack_len);
		#endif
	} else {
		#if UTP_DEBUG_LOGGING
		log(UTP_LOG_DEBUG, "Sending ACK %u [%u]", ack, conn_id_send);
		#endif
	}

	removeSocketFromAckList(this);
	send_data((byte*)&pfa, len, ack_overhead);
}

void UTPSocket::send_ack()
{
	send_state(ack_nr);
}

void UTPSocket::send_keep_alive()
{
	// A due ACK does the job of the keepalive too, and the peer needs its ack_nr.
	if (ida != -1) {
		send_ack();
		return;
	}

	const uint16 ack = ack_nr - 1;

	#if UTP_DEBUG_LOGGING
	log(UTP_LOG_DEBUG, "Sending KeepAlive ACK %u [%u]", ack, conn_id_send);
	#endif

	send_state(ack);
}

// Ask the peer for its window, with nothing in flight: a copy of the last packet it acked, with
// one byte in place of the payload (BEP 29: ST_DATA always has one). The peer drops the byte as a
// duplicate, and its ACK carries the window. A new byte would be past the window: a peer that
// drops it never acks it, and the timeouts would end a connection whose peer is alive.
// An ACK goes first: a libutp peer reads no ack_nr or window from a duplicate, and an ICMP error
// about one counts as late (icmp_in_flight()).
void UTPSocket::send_window_probe()
{
	assert(cur_window_packets == 0);

	send_ack();
	// A callback of the ACK's may have queued a packet: seq_nr - 1 is then not an acked one, and
	// the peer would take the byte for data.
	if (cur_window_packets > 0) return;

	byte packet[sizeof(PacketFormatV1) + 1] = {};
	PacketFormatV1 *const p1 = (PacketFormatV1*)packet;
	p1->set_version_and_type(1, ST_DATA);
	p1->connid = conn_id_send;
	p1->windowsize = (uint32)last_rcv_win;
	p1->seq_nr = (uint16)(seq_nr - 1);
	p1->ack_nr = ack_nr;

	#if UTP_DEBUG_LOGGING
	log(UTP_LOG_DEBUG, "Sending window probe %u [%u]", (uint)window_probes, conn_id_send);
	#endif

	send_data(packet, sizeof(packet), ack_overhead);
}

void UTPSocket::send_rst(utp_context *ctx,
	const PackedSockAddr &addr, uint32 conn_id_send, uint16 ack_nr, uint16 seq_nr)
{
	PacketFormatV1 pf1;
	zeromem(&pf1);

	size_t len;
	pf1.set_version_and_type(1, ST_RESET);
	pf1.ext = 0;
	pf1.connid = conn_id_send;
	pf1.ack_nr = ack_nr;
	pf1.seq_nr = seq_nr;
	pf1.windowsize = 0;
	len = sizeof(PacketFormatV1);

//	LOG_DEBUG("%s: Sending RST id:%u seq_nr:%u ack_nr:%u", addrfmt(addr, addrbuf), conn_id_send, seq_nr, ack_nr);
//	LOG_DEBUG("send %s len:%u id:%u", addrfmt(addr, addrbuf), (uint)len, conn_id_send);
	send_to_addr(ctx, (const byte*)&pf1, len, addr);
}

// Fills `pad` bytes, at least PROBE_PADDING_MIN, with header extensions, and
// returns the end. Each extension is a 2-byte header (the next extension's
// type, the length) and up to 255 zero bytes.
//
// Many deployed copies of libutp drop a packet whose first extension type is
// 3 or more. So the chain starts with an extension-bits header of zeros,
// which libutp stores and never reads, and at least one padding extension
// follows it: PROBE_PADDING_MIN is both headers, with the padding one empty.
static const uint32 PROBE_PADDING_MIN = (2 + 8) + 2;
static byte *write_padding(byte *p, size_t pad)
{
	assert(pad >= PROBE_PADDING_MIN);
	p[0] = UTP_EXT_PADDING;
	p[1] = 8;
	memset(p + 2, 0, 8);
	p += 2 + 8;
	pad -= 2 + 8;
	while (pad > 0) {
		size_t len = std::min<size_t>(pad - 2, 255);
		// one byte left over could not hold another extension's header
		if (pad - 2 - len == 1) len--;
		pad -= 2 + len;
		p[0] = pad > 0 ? UTP_EXT_PADDING : 0;
		p[1] = (byte)len;
		memset(p + 2, 0, len);
		p += 2 + len;
	}
	return p;
}

void UTPSocket::send_packet(OutgoingPacket *pkt)
{
	// only count against the quota the first time we
	// send the packet. Don't enforce quota when closing
	// a socket. Only enforce the quota when we're sending
	// at slow rates (max window < packet size)

	uint64 const cur_time = utp_socket_milliseconds(ctx, this);

	if (pkt->transmissions == 0 || pkt->need_resend) {
		cur_window += pkt->payload;
	} else {
		// a fast resend of the probe goes out without the padding
		cur_window -= pkt->padding;
	}
	pkt->padding = 0;
	inflight_peak = std::max(inflight_peak, cur_window);

	pkt->need_resend = false;

	PacketFormatV1* p1 = (PacketFormatV1*)pkt->data;
	p1->ack_nr = ack_nr;
	// A resend, or a packet that waited in outbuf, would otherwise advertise the window from
	// when it was built; a peer that takes the window from every packet (libtorrent) can then
	// send more than our buffer has room for.
	last_rcv_win = get_rcv_window();
	p1->windowsize = (uint32)last_rcv_win;
	pkt->time_sent = utp_socket_microseconds(ctx, this);
	pkt->send_nr = ++next_send_nr;
	pkt->sent_window = uint32(max_window);
	pkt->sacked_after = 0;
	pkt->last_send_reported_missing = pkt->missing_reported;
	pkt->missing_reported = false;

	//socklen_t salen;
	//SOCKADDR_STORAGE sa = addr.get_sockaddr_storage(&salen);

	if (mtu_discover_time < cur_time) {
		// it's time to reset our MTU assupmtions
		// and trigger a new search
		mtu_reset();
	}

	uint16 const pkt_seq_nr = p1->seq_nr;
	// A resend of the oldest packet restarts the timeout, as in TCP (RFC 6298, 5.3): whatever
	// resent it, its ACK has a round trip to come back. It also supersedes any pending tail
	// loss probe for that packet.
	if (pkt->transmissions > 0 && pkt_seq_nr == ((seq_nr - cur_window_packets) & ACK_NR_MASK)) {
		rto_timeout = ctx->current_ms + retransmit_timeout;
		probe_lost_send_nr = 0;
		duplicate_ack = 0;
	}
	if (pkt->transmissions > 0 && pkt == mtu_probe) {
		// The probe is being resent, so it was lost. Its resend is
		// unpadded, and an ACK of it must not confirm the probe's size.
		// As at a timeout (mtu_timeout()), it was lost for its size only if a
		// packet after it was acked or none was sent: else with the flight.
		bool acked, unacked;
		packets_after(pkt_seq_nr, acked, unacked);
		if (acked || !unacked)
			mtu_packet_lost(pkt, "PROBE-RESEND");
		else
			mtu_probe = NULL;
	}
	size_t const probe_size = mtu_probe_size_for(pkt);
	if (probe_size != 0) {
		// mtu_probe_size_wanted() probes no size above the ceiling
		assert(probe_size <= mtu_ceiling);
		mtu_probe = pkt;
		pkt->probe_size = (uint32)probe_size;
		++_stats.mtu_probes;
		log(UTP_LOG_MTU, "MTU [PROBE] floor:%d ceiling:%d current:%d"
			, mtu_floor, mtu_ceiling, pkt->probe_size);
	}

	if (pkt->transmissions > 0) ++_stats.rexmit;
	pkt->transmissions++;
	bandwidth_type_t const type = (state == CS_SYN_SENT) ? connect_overhead
		: (pkt->transmissions == 1) ? payload_bandwidth
		: retransmit_overhead;
	if (probe_size == 0) {
		// The packet carries ack_nr, so an ACK scheduled before it need not follow. Not while
		// packets are held past a hole: only an ST_STATE carries the selective ACK that tells the
		// peer which, so the ACK stays scheduled for that alone (utp_issue_deferred_acks()).
		if (!sends_selective_ack())
			removeSocketFromAckList(this);
		// built before the floor came down
		send_data((byte*)pkt->data, pkt->length, type,
			UTP_UDP_STABLE_BUFFER | (pkt->length > mtu_floor ? UTP_UDP_FRAGMENT : 0),
			pkt->by_ref ? pkt : NULL);
		return;
	}

	// The padding goes into a copy, so a resend of a lost probe goes out at
	// the packet's own size and fits where the floor does.
	size_t const header_size = get_header_size();
	byte *probe = (byte*)malloc(probe_size);
	memcpy(probe, pkt->data, header_size);
	// a data packet carries no extension (write_outgoing_packet()), and only
	// data packets are probes (mtu_probe_size_for())
	assert(((PacketFormatV1*)probe)->ext == 0);
	((PacketFormatV1*)probe)->ext = UTP_EXT_BITS;
	pkt->padding = probe_size - pkt->length;
	cur_window += pkt->padding;
	inflight_peak = std::max(inflight_peak, cur_window);
	byte *p = write_padding(probe + header_size, pkt->padding);
	// a packet written by reference holds no payload: it goes by reference after the padding
	if (!pkt->by_ref) memcpy(p, pkt->data + header_size, pkt->length - header_size);
	// The path may drop the probe for its size, so a scheduled ACK still goes out on its own.
	send_data(probe, probe_size, type, UTP_UDP_DONTFRAG, pkt->by_ref ? pkt : NULL, pkt->padding);
	free(probe);
}

// The size to probe with `pkt`, a packet about to be sent, or 0 for none.
//
// While the search is open, packets are mtu_floor bytes or less, a size
// known to get through. One new data packet at a time is the probe: it is
// padded to mtu_last, the size being probed, and sent with
// UTP_UDP_DONTFRAG. The probe waits until the window has room for enough
// packets after it to raise duplicate ACKs, so its loss is seen in a round
// trip rather than at a timeout. A window that stays too small for that, out
// of slow start or capped by the peer or UTP_SNDBUF, sends the probe when
// nothing else is in flight, once there is an RTT sample: a timeout then
// blames the probe alone, without a congestion response.
size_t UTPSocket::mtu_probe_size_for(const OutgoingPacket *pkt) const
{
	const PacketFormatV1 *p1 = (const PacketFormatV1*)pkt->data;
	uint16 const pkt_seq_nr = p1->seq_nr;
	// a packet built before the floor came down goes with UTP_UDP_FRAGMENT
	if (pkt->transmissions > 0 || p1->type() != ST_DATA || pkt->length > mtu_floor)
		return 0;
	bool const oldest = pkt_seq_nr == ((seq_nr - cur_window_packets) & ACK_NR_MASK);
	bool lone;
	size_t const probe_size = mtu_probe_size_wanted(pkt->length, lone);
	if (lone && !oldest) return 0;
	// the padding counts against the window too (pkt->padding); is_full()
	// keeps room for it
	if (probe_size == 0 || cur_window + (probe_size - pkt->length) > max_send()) return 0;
	return probe_size;
}

// The size a new data packet of `length` bytes, header included, is to be
// probed at, once the window has room for its padding; 0 if it is not to be a
// probe. `lone`: only with no packet before it in flight.
// mtu_probe_size_for() describes the rules.
size_t UTPSocket::mtu_probe_size_wanted(size_t length, bool &lone) const
{
	lone = false;
	if (mtu_floor >= mtu_ceiling || mtu_probe != NULL) return 0;
	// no probe fits: see the last check below
	if (max_send() < length + PROBE_PADDING_MIN - get_header_size()) return 0;

	// A probe bigger than a window the peer or UTP_SNDBUF keep smaller would
	// never go out, and the search would stop: take the next lower common
	// size until it fits, or halve toward the floor when none is left. The
	// ceiling stays: the path did not refuse the size, and the window may grow.
	size_t target = mtu_last;
	size_t const room = std::min(opt_sndbuf, max_window_user);
	while (target - mtu_floor > MTU_SEARCH_DONE_GAP && room < target - get_header_size()) {
		uint32 const common = mtu_common_size(mtu_floor + PROBE_PADDING_MIN, (uint32)target, false);
		target = common != 0 ? common : (mtu_floor + target) / 2;
	}
	// a full packet near the end of the search has no room for the padding
	// at the target: probe the smallest size that has
	size_t const probe_size = std::max<size_t>(target, length + PROBE_PADDING_MIN);
	if (probe_size > mtu_ceiling) return 0;

	size_t const padding = probe_size - length;
	// the probe, its padding, and enough packets after it to raise
	// duplicate ACKs
	size_t const probe_window = (DUPLICATE_ACKS_BEFORE_RESEND + 1) * get_packet_size() + padding;
	bool const window_stays_small = !slow_start || room < probe_window;
	// Before the first RTT sample, a timeout takes seconds to show a lone probe lost.
	if (max_send() < probe_window && !(window_stays_small && got_rtt)) return 0;
	// A lone probe must fit once the window drains: otherwise is_full()
	// holds every new packet for a probe mtu_probe_size_for() never sends
	if (max_send() < probe_size - get_header_size()) return 0;
	lone = max_send() < probe_window;
	return probe_size;
}

bool UTPSocket::is_full(size_t bytes, const bool resend)
{
	bytes = std::min(bytes, get_packet_size());
	size_t const max_send = this->max_send();

	#if UTP_DEBUG_LOGGING
	log(UTP_LOG_DEBUG, "is_full:%s. cur_window:%u pkt:%u max:%u cur_window_packets:%u max_window:%u"
		, (cur_window + bytes > max_send) ? "true" : "false"
		, (uint)cur_window, (uint)bytes, (uint)max_send, cur_window_packets
		, (uint)max_window);
	#endif

	// A probe is due: keep room for its padding. In a full window each ACK
	// frees about one packet, which the next one takes, so padding larger
	// than that would never fit (mtu_probe_size_for()), and the search would
	// stall. The window holds at least four packets and the padding
	// (mtu_probe_size_wanted()), so the room comes as it drains.
	size_t const length = bytes + get_header_size();
	bool lone;
	size_t const probe_size = mtu_probe_size_wanted(length, lone);
	size_t const reserve = probe_size != 0 && !lone ? probe_size - length : 0;

	// A lone probe is due instead: it goes out only as the oldest packet,
	// with nothing else in flight. In a full window that stays small, each
	// ACK frees room for the next packet while others are still in flight,
	// so no new packet would ever be the oldest. Hold new packets until the
	// window drains, once per probe. A resend still goes out: it cannot be the
	// probe, and it must be acked before a new packet can be the oldest.
	bool const lone_probe_waits = !resend && lone && cur_window > 0;

	if (lone_probe_waits || cur_window + bytes + reserve > max_send) {
		last_maxed_out_window = ctx->current_ms;
		// a lone probe waits for the MTU search, which is ours
		set_send_limit(!lone_probe_waits && max_send == max_window_user ? SEND_LIMIT_RWND : SEND_LIMIT_CWND);
		return true;
	}
	set_send_limit(SEND_LIMIT_APP);
	return false;
}

bool UTPSocket::is_write_full(size_t const bytes)
{
	if (cur_window_packets < MAX_FLIGHT_PACKETS) return is_full(bytes);

	#if UTP_DEBUG_LOGGING
	log(UTP_LOG_DEBUG, "is_write_full:true cur_window_packets:%d MAX:%d", cur_window_packets, MAX_FLIGHT_PACKETS);
	#endif

	last_maxed_out_window = ctx->current_ms;
	set_send_limit(SEND_LIMIT_CWND);
	return true;
}

void UTPSocket::notify_writable()
{
	if (state == CS_CONNECTED_FULL && !is_write_full(new_packet_size())) {
		state = CS_CONNECTED;
		#if UTP_DEBUG_LOGGING
		log(UTP_LOG_DEBUG, "Socket writable. max_window:%u cur_window:%u packet_size:%u",
			(uint)max_window, (uint)cur_window, (uint)get_packet_size());
		#endif
		utp_call_on_state_change(this->ctx, this, UTP_STATE_WRITABLE);
	}
}

void UTPSocket::set_send_limit(SendLimit limit)
{
	uint32 const ms = (uint32)(ctx->current_ms - send_limit_ms);
	switch (send_limit) {
	case SEND_LIMIT_NONE: break;
	case SEND_LIMIT_APP: _stats.app_limited_ms += ms; break;
	case SEND_LIMIT_CWND: _stats.cwnd_limited_ms += ms; break;
	case SEND_LIMIT_RWND: _stats.rwnd_limited_ms += ms; break;
	}
	send_limit = limit;
	send_limit_ms = ctx->current_ms;
}

bool UTPSocket::flush_packets()
{
	size_t packet_size = get_packet_size();

	// Start at flush_from, or at the oldest packet in flight if it is outside the window.
	// Packets before it need nothing, so a window of sent packets is not scanned again
	// for every new packet or ACK.
	const uint16 oldest = (seq_nr - cur_window_packets) & ACK_NR_MASK;
	uint16 first = oldest;
	if (((flush_from - oldest) & ACK_NR_MASK) <= cur_window_packets) {
		first = flush_from;
	}
	flush_from = first;

	// send packets that are waiting on the pacer to be sent
	// i has to be an unsigned 16 bit counter to wrap correctly
	// signed types are not guaranteed to wrap the way you expect
	for (uint16 i = first; i != seq_nr; ++i) {
		OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(i);
		if (pkt == 0 || (pkt->transmissions > 0 && pkt->need_resend == false)) {
			if (flush_from == i) flush_from = i + 1;
			continue;
		}
		// have we run out of quota? Each packet waits for the room of a full one, until a window
		// probe is due: then one that fits the window goes. With nothing in flight, one resend
		// goes out even past the window: the peer's window may stay under one packet, and in
		// CS_GOT_FIN no timeout resends.
		const bool resend = pkt->transmissions > 0;
		const size_t room = window_probe_due() ? pkt->payload : packet_size;
		if (is_full(room, resend) && !(resend && cur_window == 0)) return true;

		// Nagle check
		// don't send the last packet if we have one packet in-flight
		// and the current packet is still smaller than packet_size.
		// A resend cannot grow: it goes.
		if (i != ((seq_nr - 1) & ACK_NR_MASK) ||
			cur_window_packets == 1 ||
			pkt->payload >= packet_size ||
			pkt->transmissions > 0) {
			send_packet(pkt);
			if (flush_from == i) flush_from = i + 1;
		}
	}
	return false;
}

// Whether flush_packets() would send each full packet written from now on as soon as it is
// written, while the window has room: no packet waits to be sent, except perhaps a partial last
// packet, which the next write fills. Not while an MTU probe is due: is_full() then keeps room
// for its padding, or holds new packets for a lone probe. Not when the next send_packet() resets
// the MTU search: packets after it take the new packet size.
bool UTPSocket::sends_each_new_packet()
{
	if (mtu_discover_time < utp_socket_milliseconds(ctx, this)) return false;
	size_t const length = get_packet_size() + get_header_size();
	// a probe only the oldest packet may carry counts too
	bool lone;
	if (mtu_probe_size_wanted(length, lone) != 0) return false;
	if (flush_from == seq_nr) return true;
	if (flush_from != uint16(seq_nr - 1)) return false;
	const OutgoingPacket *last = (OutgoingPacket*)outbuf.get(seq_nr - 1);
	return last == NULL
		|| (last->transmissions > 0 ? !last->need_resend : last->payload < get_packet_size());
}

// @payload: number of bytes to send
// @flags: either ST_DATA, or ST_FIN
// @iovec: base address of iovec array, or NULL for bytes written with utp_write_ref()
// @num_iovecs: number of iovecs in array
// @flush: false leaves the packet queued for a later flush_packets()
void UTPSocket::write_outgoing_packet(size_t payload, uint flags, struct utp_iovec *iovec, size_t num_iovecs, bool const flush)
{
	// Setup initial timeout timer
	if (cur_window_packets == 0) {
		retransmit_timeout = rto;
		rto_timeout = ctx->current_ms + retransmit_timeout;
		assert(cur_window == 0);
	}

	size_t packet_size = get_packet_size();
	const bool by_ref = iovec == NULL;
	do {
		assert(cur_window_packets < OUTGOING_BUFFER_MAX_SIZE);
		assert(flags == ST_DATA || flags == ST_FIN);

		size_t added = 0;

		OutgoingPacket *pkt = NULL;

		if (cur_window_packets > 0) {
			pkt = (OutgoingPacket*)outbuf.get(seq_nr - 1);
		}

		const size_t header_size = get_header_size();
		bool append = true;

		// if there's any room left in the last packet in the window
		// and it hasn't been sent yet, fill that frame first
		// Every unsent packet was written the same way as these bytes (UTP_WRITE_REF; and
		// utp_write_ref_copy() leaves the socket copying), so they extend it.
		if (payload && pkt && !pkt->transmissions && pkt->payload < packet_size) {
			// ... except an empty one from a zero-byte utp_write(), which UTP_WRITE_REF allows
			// after: it holds no bytes, so it takes this write's way.
			if (by_ref && pkt->payload == 0) pkt->by_ref = true;
			assert(pkt->by_ref == by_ref);
			// Use the previous unsent packet
			added = std::min(payload + pkt->payload, std::max(packet_size, pkt->payload)) - pkt->payload;
			const size_t needed = header_size + (by_ref ? 0 : pkt->payload + added);
			if (needed > pkt->capacity) {
				// The packet outgrows its buffer: the MTU is above POOLED_PACKET_DATA (from a
				// caller's MTU callback) and a pooled first packet is appended to, or the MTU
				// has grown since the packet was allocated.
				OutgoingPacket *bigger = alloc_packet(ctx, needed);
				const size_t capacity = bigger->capacity;
				memcpy(bigger, pkt, offsetof(OutgoingPacket, data) + header_size + (by_ref ? 0 : pkt->payload));
				bigger->capacity = capacity;
				free_packet(ctx, pkt);
				pkt = bigger;
				outbuf.put(seq_nr - 1, pkt);
			}
			append = false;
			assert(!pkt->need_resend);
		} else {
			// Create the packet to send.
			added = payload;
			pkt = alloc_packet(ctx, header_size + (by_ref ? 0 : added));
			pkt->payload = 0;
			pkt->padding = 0;
			pkt->send_nr = 0;
			pkt->sent_window = 0;
			pkt->transmissions = 0;
			pkt->sacked_after = 0;
			pkt->missing_reported = false;
			pkt->last_send_reported_missing = false;
			pkt->need_resend = false;
			pkt->lost_for_size = false;
			pkt->timed_out = false;
			pkt->by_ref = by_ref && added > 0;
			pkt->offset = write_offset;
			pkt->probe_size = 0;
		}

		if (added && !by_ref) {
			assert(flags == ST_DATA);

			// Fill it with data from the upper layer.
			unsigned char *p = pkt->data + header_size + pkt->payload;
			size_t needed = added;

			/*
			while (needed) {
				*p = *(char*)iovec[0].iov_base;
				p++;
				iovec[0].iov_base = (char *)iovec[0].iov_base + 1;
				needed--;
			}
			*/

			for (size_t i = 0; i < num_iovecs && needed; i++) {
				if (iovec[i].iov_len == 0)
					continue;

				size_t num = std::min(needed, iovec[i].iov_len);
				memcpy(p, iovec[i].iov_base, num);

				p += num;

				iovec[i].iov_len -= num;
				iovec[i].iov_base = (byte*)iovec[i].iov_base + num;	// iovec[i].iov_base += num, but without void* pointers
				needed -= num;
			}

			assert(needed == 0);
		}
		pkt->payload += added;
		pkt->length = header_size + pkt->payload;
		write_offset += added;
		last_rcv_win = get_rcv_window();

		PacketFormatV1* p1 = (PacketFormatV1*)pkt->data;
		p1->set_version_and_type(1, flags);
		p1->ext = 0;
		p1->connid = conn_id_send;
		p1->windowsize = (uint32)last_rcv_win;
		p1->ack_nr = ack_nr;

		if (append) {
			// Remember the message in the outgoing queue.
			outbuf.ensure_size(seq_nr, cur_window_packets);
			outbuf.put(seq_nr, pkt);
			p1->seq_nr = seq_nr;
			seq_nr++;
			cur_window_packets++;
		}

		payload -= added;

	} while (payload);

	if (flush) flush_packets();
}

#ifdef _DEBUG
void UTPSocket::check_invariant()
{
	if (reorder_count > 0) {
		assert(inbuf.get(ack_nr + 1) == NULL);
	}

	size_t held_packets = 0;
	size_t held_bytes = 0;
	for (size_t i = 0; i <= inbuf.mask; i++) {
		const void *const pp = inbuf.elements[i];
		if (pp == NULL) continue;
		held_packets++;
		if (pp != &reorder_empty_marker) {
			assert(*(const uint*)pp > 0);
			held_bytes += *(const uint*)pp;
		}
	}
	assert(held_packets == reorder_count);
	assert(held_bytes == reorder_bytes);

	size_t outstanding_bytes = 0;
	for (int i = 0; i < cur_window_packets; ++i) {
		OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(seq_nr - i - 1);
		if (pkt == 0) continue;
		if (pkt->transmissions == 0) assert(!pkt->missing_reported);
		if (pkt->transmissions <= 1) assert(!pkt->last_send_reported_missing);
		if (pkt->transmissions == 0 || pkt->need_resend) continue;
		outstanding_bytes += pkt->payload + pkt->padding;
	}
	assert(outstanding_bytes == cur_window);
	assert(loss_cut_send_nr <= next_send_nr);
	if (probe_lost_send_nr != 0) {
		const OutgoingPacket *const oldest_pkt = cur_window_packets > 0
			? (const OutgoingPacket*)outbuf.get(seq_nr - cur_window_packets) : NULL;
		assert(probe_sent && oldest_pkt != NULL && oldest_pkt->transmissions > 1
			&& probe_lost_send_nr < oldest_pkt->send_nr);
	}

	// flush_packets() starts at flush_from: every packet before it has been sent and is not
	// waiting for a resend. A flush_from outside the window means a full scan, and holds nothing.
	const uint16 oldest = (seq_nr - cur_window_packets) & ACK_NR_MASK;
	const uint16 flushed = (flush_from - oldest) & ACK_NR_MASK;
	if (flushed <= cur_window_packets) {
		for (uint16 i = 0; i < flushed; ++i) {
			assert(outbuf.get(oldest + i) == NULL
				|| (((OutgoingPacket*)outbuf.get(oldest + i))->transmissions > 0
					&& !((OutgoingPacket*)outbuf.get(oldest + i))->need_resend));
		}
	}
}
#endif

// End the connection on a RESET, an ICMP error or a timeout, and report
// `err`. A socket the user closed goes to CS_DESTROY to be freed. A socket
// already ended is left alone, so that its error is not repeated.
void UTPSocket::abort_connection(int err)
{
	switch(state) {
		case CS_UNINITIALIZED:
		case CS_IDLE:
		case CS_RESET:
		case CS_DESTROY:
			#if UTP_DEBUG_LOGGING
			log(UTP_LOG_DEBUG, "abort in state %s, ignoring", statenames[state]);
			#endif
			return;

		case CS_DESTROY_DELAY:
		case CS_FIN_SENT:
			state = CS_DESTROY;
			// as in check_timeouts(): with nothing of ours in flight, the
			// connection was done
			if (cur_window_packets == 0) return;
			break;

		default:
			state = CS_RESET;
			break;
	}

	clear_reorder_buffer();

	#if UTP_DEBUG_LOGGING
	log(UTP_LOG_DEBUG, "abort, state %s, error %d", statenames[state], err);
	#endif
	utp_call_on_error(ctx, this, err);
}

void UTPSocket::check_timeouts()
{
	#ifdef _DEBUG
	check_invariant();
	#endif

	// this invariant should always be true
	assert(cur_window_packets == 0 || outbuf.get(seq_nr - cur_window_packets));

	#if UTP_DEBUG_LOGGING
	log(UTP_LOG_DEBUG, "CheckTimeouts timeout:%d max_window:%u cur_window:%u "
			 "state:%s cur_window_packets:%u",
			 (int)(rto_timeout - ctx->current_ms), (uint)max_window, (uint)cur_window,
			 statenames[state], cur_window_packets);
	#endif

	if (state != CS_DESTROY) flush_packets();

	switch (state) {
	case CS_FIN_SENT:
		// The peer acked our FIN: the connection is done. It does not end in
		// utp_process_incoming(): the packet with that ACK may be the peer's
		// FIN, which needs an ACK too.
		if (cur_window_packets == 0) {
			state = CS_DESTROY;
			break;
		}
		// fall through
	case CS_SYN_SENT:
	case CS_SYN_RECV:
	case CS_CONNECTED_FULL:
	case CS_CONNECTED: {

		// No data fits a window of 0: while a write waits for it to open, ask the peer for it.
		// Without an answer, ask again, and give up, when the timeouts below would for a packet.
		if (state == CS_CONNECTED_FULL && max_window_user == 0 && cur_window_packets == 0
			&& window_probe_due()) {
			if (window_probes > 0 && gives_up(window_probes - 1U, rto << (window_probes - 1U))) {
				abort_connection(icmp_error >= 0 ? icmp_error : (int)UTP_ETIMEDOUT);
				return;
			}
			if (peer_half_open()) {
				// A half-open peer gives up after a while: one new byte goes past its window.
				max_window_user = 1;
			} else {
				send_window_probe();
				const uint answer_timeout = rto << window_probes;
				zerowindow_time = ctx->current_ms + answer_timeout;
				++window_probes;
			}
		}

		// Tail loss probe. The peer ACKs what arrives, so two round trips without an ACK for
		// any packet, since the oldest packet in flight went out, mean the last packets, or the
		// ACKs for them, were lost, and nothing later will arrive to reveal it. Packets from the
		// peer that acknowledge nothing new do not count. Resending the oldest unacked packet
		// makes the peer ACK either way: it fills the gap, or the peer already has it and ACKs
		// again. (A newer packet the peer holds out of order is dropped without an ACK.) That
		// ACK lets resend_lost_packets() resend the rest, instead of a timeout resending the
		// whole window from a one-packet window. Once a timeout has resent, the timeouts' backoff
		// alone paces further resends (timeout_resent is false again after the next ACK).
		// The 10 ms cover an ACK the peer holds briefly, and a path under 1 ms, where rtt is 0.
		// The probe goes no later than the timeout would (RFC 8985, 7.2): on a path where two
		// round trips exceed the timeout, it goes in its place. Then the timeout restarts, so the
		// probe's ACK has a round trip to come back (7.3).
		const uint probe_timeout = 2U * rtt_ms() + 10U;
		const bool rto_due = (int)(ctx->current_ms - rto_timeout) >= 0 && rto_timeout > 0;
		const uint16 oldest = (seq_nr - cur_window_packets) & ACK_NR_MASK;
		// Not while the peer's window is closed: it holds back on purpose. Not while the oldest
		// packet is the MTU probe: its ACK may only be late, and the timeout judges its size.
		if (cur_window_packets > 0 && !probe_sent && !timeout_resent && got_rtt && state != CS_FIN_SENT
			&& max_window_user > 0 && (mtu_probe == NULL || outbuf.get(oldest) != mtu_probe)
			&& (rto_due || (int)(ctx->current_ms - last_acked) >= (int)probe_timeout)) {
			OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(oldest);
			if (pkt != NULL && pkt->transmissions > 0 && !pkt->need_resend
				&& (rto_due || utp_socket_microseconds(ctx, this) - pkt->time_sent >= uint64(probe_timeout) * 1000U)) {
				const uint64 lost_send_nr = pkt->send_nr;
				const uint32 lost_window = pkt->sent_window;
				probe_sent = true;
				log(UTP_LOG_NORMAL, "Tail loss probe. Resend seq_nr:%u", oldest);
				send_packet(pkt);
				probe_lost_send_nr = lost_send_nr;
				probe_lost_window = lost_window;
				skip_fast_resend_past(oldest);
			}
		}

		if ((int)(ctx->current_ms - rto_timeout) >= 0
			&& rto_timeout > 0) {

			// Half open for SYN_RECV_TIMEOUT. The application holds the socket since
			// UTP_ON_ACCEPT: tell it, and leave the socket for it to close.
			if (state == CS_SYN_RECV) {
				abort_connection(UTP_ETIMEDOUT);
				return;
			}

			// the window cut below is at the size of the lost packets;
			// mtu_timeout() may lower it
			int const packet_size = get_packet_size();
			bool const ignore_loss = mtu_timeout();

			/*
			OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(seq_nr - cur_window_packets);

			// If there were a lot of retransmissions, force recomputation of round trip time
			if (pkt->transmissions >= 4)
				rtt = 0;
			*/

			// Increase RTO
			const uint new_timeout = ignore_loss ? retransmit_timeout : retransmit_timeout * 2;

			// A SYN gets only 2 resends.
			if (gives_up(retransmit_count, retransmit_timeout)
				|| (state == CS_SYN_SENT && retransmit_count >= 2)) {
				abort_connection(icmp_error >= 0 ? icmp_error : (int)UTP_ETIMEDOUT);
				return;
			}

			retransmit_timeout = new_timeout;
			rto_timeout = ctx->current_ms + new_timeout;

			if (!ignore_loss) {
				// On Timeout
				duplicate_ack = 0;

				if ((cur_window_packets == 0) && ((int)max_window > packet_size)) {
					// we don't have any packets in-flight, even though
					// we could. This implies that the connection is just
					// idling. No need to be aggressive about resetting the
					// congestion window. Just let it decay by a 3:rd.
					// don't set it any lower than the packet size though
					if ((int)(ctx->current_ms - last_acked) >= MIN_IDLE_DECAY)
						max_window = std::max<size_t>(max_window * 2 / 3, size_t(packet_size));
				} else {
					// With packets in flight, the oldest is in outbuf (the resend below asserts
					// it). Its timed_out bit tells a repeated timeout of these packets from the
					// first. retransmit_count can't: any ACK, a selective one too, clears it, and
					// an MTU probe's timeout counts in it.
					const OutgoingPacket *oldest_pkt = cur_window_packets > 0
						? (OutgoingPacket*)outbuf.get(seq_nr - cur_window_packets) : NULL;
					const bool first_timeout = oldest_pkt != NULL && !oldest_pkt->timed_out;

					// The first timeout of these packets may be spurious: a delay spike, not a
					// loss. Keep the state it replaces, for the first ACK to judge. The timeouts
					// after it, until an ACK, are the same spike's: the first ACK still judges.
					// Not when a packet waits for a resend already: RACK or an earlier timeout
					// found a loss, which an undo would take back.
					if (first_timeout) {
						undo_max_window = max_window;
						undo_slow_start = slow_start;
						undo_ssthresh = ssthresh;
						undo_loss_cuts = _stats.loss_cuts;
						undo_loss_cut_bytes = _stats.loss_cut_bytes;
						undo_loss_cut_send_nr = loss_cut_send_nr;
						bool loss_known = false;
						for (int i = 0; i < cur_window_packets && !loss_known; ++i) {
							const OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(seq_nr - i - 1);
							loss_known = pkt != NULL && pkt->need_resend;
						}
						timeout_undo_pending = !loss_known;
						if (timeout_undo_pending) {
							// Judge only if it was resent once before (the tail loss probe, RACK, a
							// selective ACK or an earlier timeout), which restarted the timeout, and
							// measure from that resend: an ACK echoing an earlier copy answers the
							// original. A probe lost for its size went out once more, unpadded, before
							// any congestion resend. The peer echoes the last packet it took, not the one
							// that filled the gap: measured from the timeout's own resend, a packet of
							// ours reordered behind it would pass a real loss for a delay spike. Resent
							// twice, the first resend's time is gone.
							const uint first_sends = oldest_pkt->lost_for_size ? 2U : 1U;
							timeout_undo_pending = oldest_pkt->transmissions == first_sends + 1;
							undo_first_resend = oldest_pkt->time_sent;
						}
					}

					// Packets in flight timed out, or the window is one packet or less:
					// delay shrank it, or timeouts on an idle connection decayed it.
					// Restart from one packet. Slow start doubles the window, so when data
					// was lost, stop it at half of what was in flight, as TCP does (RFC
					// 5681 3.1). With nothing in flight nothing was lost, so ssthresh
					// stays, as on TCP's restart after idle (RFC 5681 4.1). A repeated
					// timeout of the same packets keeps the ssthresh of the first: the
					// window is already one packet, and halving that would end the next
					// slow start after two. cur_window > 0, so there is an oldest packet.
					if (cur_window > 0 && first_timeout) {
						ssthresh = cur_window / 2;
					}
					// In each case, keep it at two packets of the current size or more (RFC
					// 5681, equation 4): with less, the first ACK ends slow start before the
					// window doubles.
					ssthresh = std::max<size_t>(ssthresh, 2 * size_t(packet_size));
					if ((size_t)packet_size < max_window) {
						++_stats.loss_cuts;
						_stats.loss_cut_bytes += max_window - packet_size;
					}
					max_window = packet_size;
					slow_start = true;
					loss_cut_send_nr = next_send_nr;
				}
			}

			// every packet should be considered lost
			flush_from = seq_nr - cur_window_packets;
			for (int i = 0; i < cur_window_packets; ++i) {
				OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(seq_nr - i - 1);
				if (pkt == 0 || pkt->transmissions == 0 || pkt->need_resend) continue;
				pkt->need_resend = true;
				assert(cur_window >= pkt->payload + pkt->padding);
				cur_window -= pkt->payload + pkt->padding;
				pkt->padding = 0;
			}

			// the RTO resends the oldest packet below: a later timeout of it is a repeat. Not when
			// it sends it for the first time: no copy of it was in flight, so the RTO set no ssthresh.
			if (!ignore_loss && cur_window_packets > 0) {
				OutgoingPacket *const resent = (OutgoingPacket*)outbuf.get(seq_nr - cur_window_packets);
				if (resent->transmissions > 0)
					resent->timed_out = true;
			}

			if (cur_window_packets > 0) {
				// a probe lost for its size is no timeout of the path: no black
				// hole, no dead connection
				if (!ignore_loss) retransmit_count++;
				timeout_resent = true;
				// used in parse_log.py
				log(UTP_LOG_NORMAL, "Packet timeout. Resend. seq_nr:%u. timeout:%u "
					"max_window:%u cur_window_packets:%d"
					, seq_nr - cur_window_packets, retransmit_timeout
					, (uint)max_window, int(cur_window_packets));

				fast_timeout = true;
				timeout_seq_nr = seq_nr;

				OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(seq_nr - cur_window_packets);
				assert(pkt);

				// Re-send the packet.
				send_packet(pkt);
				skip_fast_resend_past((seq_nr - cur_window_packets) & ACK_NR_MASK);
			}
		}

		// Mark the socket as writable. If the cwnd has grown, or if the number of
		// bytes in-flight is lower than cwnd, we need to make the socket writable again
		// in case it isn't
		notify_writable();

		if (state >= CS_CONNECTED && state < CS_GOT_FIN) {
			if ((int)(ctx->current_ms - last_sent_packet) >= KEEPALIVE_INTERVAL) {
				send_keep_alive();
			}
		}
		break;
	}

	// Close?
	case CS_GOT_FIN:
	case CS_DESTROY_DELAY:
		if ((int)(ctx->current_ms - rto_timeout) >= 0) {
			state = (state == CS_DESTROY_DELAY) ? CS_DESTROY : CS_RESET;
			if (cur_window_packets > 0) {
				utp_call_on_error(ctx, this, UTP_ECONNRESET);
			}
		}
		break;
	// prevent warning
	case CS_UNINITIALIZED:
	case CS_IDLE:
	case CS_RESET:
	case CS_DESTROY:
		break;
	}
}

// this should be called every time we change mtu_floor or mtu_ceiling
void UTPSocket::mtu_search_update()
{
	assert(mtu_floor <= mtu_ceiling);

	// enable a new probe to be sent
	mtu_probe = NULL;
	mtu_probe_losses = 0;

	// Binary search over the common sizes the floor can be padded to
	// (PROBE_PADDING_MIN) below the ceiling; the upper median favours the
	// larger sizes
	uint32 const lo = mtu_floor + PROBE_PADDING_MIN;
	uint32 common = mtu_common_size(lo, mtu_ceiling, true);
	// A common size less than PROBE_PADDING_MIN below a ceiling still to be
	// probed gives way to it, as to a larger common size: once it is the
	// floor, a full packet cannot be padded to the ceiling (1464 bytes, below
	// Ethernet's 1472), and the search would end short of it. Not with
	// mtu_grid_search: a ceiling an invalid ICMP report guessed, or one whose
	// probe was lost already (mtu_probe_lost()), is no likelier the path's
	if (common != 0 && !mtu_ceiling_probed && !mtu_grid_search && mtu_ceiling - common < PROBE_PADDING_MIN)
		common = mtu_ceiling;
	// if the floor and ceiling are close enough, consider the
	// MTU binary search complete. With no common size left, a path between
	// the common sizes is rare: stop there too, unless mtu_grid_search
	bool const done = mtu_ceiling - mtu_floor <= MTU_SEARCH_DONE_GAP
		|| (common == 0 && !mtu_grid_search);
	if (done) {
		// The search stops up to MTU_SEARCH_DONE_GAP bytes short of the
		// ceiling, which is often the path's MTU itself: the host's, the
		// route's with utp_route_udp_mtu(), or an ICMP report's. Probe it
		// once first. Not when a full packet has no room to be padded to it
		// (mtu_probe_size_for()): the probe would never go out, and the
		// search never end.
		if (!mtu_ceiling_probed && mtu_ceiling >= lo) {
			mtu_last = mtu_ceiling;
			return;
		}
		// Then a common size left within MTU_SEARCH_DONE_GAP: it is likely
		// the path's MTU (1472 bytes IP, 12 bytes over a 1460-byte floor)
		if (common != 0) {
			mtu_last = common;
			return;
		}
		// We set the current value to floor since that's the only size we
		// know can go through, and the ceiling to floor to terminate the
		// searching
		mtu_last = mtu_floor;
		mtu_log("DONE");
		mtu_ceiling = mtu_floor;
		assert(mtu_floor <= mtu_ceiling);
		// Do another search in 30 minutes
		mtu_discover_time = utp_socket_milliseconds(ctx, this) + 30 * 60 * 1000;
		return;
	}
	uint32 const grid = common != 0 ? 0 : mtu_grid_size(lo, mtu_ceiling);
	mtu_last = common != 0 ? common : grid != 0 ? grid : (mtu_floor + mtu_ceiling) / 2;
}

// The oldest packet in flight timed out: settle the MTU probe, and search
// again after MTU_BLACK_HOLE_TIMEOUTS in a row. Returns
// whether the loss was the probe's size alone, which needs no congestion
// response.
bool UTPSocket::mtu_timeout()
{
	// The oldest packet not acked is the probe, and it was the only
	// packet sent or a packet after it was selectively acked:
	// everything else arrived, so it was most likely dropped for its
	// size. If every packet sent timed out, that says nothing about
	// its size.
	uint16 const oldest = (seq_nr - cur_window_packets) & ACK_NR_MASK;
	// `unacked`: a packet after the oldest was sent and not acked,
	// so it timed out too
	bool acked, unacked;
	packets_after(oldest, acked, unacked);
	OutgoingPacket *first = (OutgoingPacket*)outbuf.get(oldest);
	// A probe lost for its size says nothing about congestion (RFC
	// 8899, section 3). To accelerate the binary search for the MTU,
	// resend immediately and don't reset the window size. Not when
	// its unpadded resend is lost too, or when other packets timed
	// out with it: that loss is congestion's
	bool const ignore_loss = first != NULL && !unacked && probe_lost_first_time(first);
	if (first != NULL && (acked || !unacked))
		mtu_packet_lost(first, "PROBE-TIMEOUT");
	// we dropped the probe: allow a new one
	mtu_probe = NULL;
	log(UTP_LOG_MTU, "MTU [TIMEOUT]");

	// Packets larger than the family floor, yet no larger than the
	// floor, lost again and again: the path may have narrowed below
	// the floor. Larger ones, built before an ICMP report lowered it,
	// go out with UTP_UDP_FRAGMENT and say nothing. A probe counts at
	// its packet's size: send_packet() pads a copy. Search again from
	// the family floor. mtu_reset() probes the ceiling first: after an
	// outage, its ACK restores the old floor if the search had ended
	// at the ceiling. A ceiling an ICMP report gave still holds.
	if (retransmit_count == MTU_BLACK_HOLE_TIMEOUTS - 1 && first != NULL
		&& first->length > mtu_family_floor() && first->length <= mtu_floor) {
		mtu_log("BLACK-HOLE");
		mtu_floor = mtu_family_floor();
		mtu_reset(mtu_ceiling_reported ? mtu_ceiling : UINT32_MAX);
	}
	return ignore_loss;
}

// Of the packets in the window after `seq`: `acked`, one was acked;
// `unacked`, one was sent and not acked.
void UTPSocket::packets_after(uint16 seq, bool &acked, bool &unacked) const
{
	acked = unacked = false;
	uint16 const oldest = (seq_nr - cur_window_packets) & ACK_NR_MASK;
	for (int i = ((seq - oldest) & ACK_NR_MASK) + 1; i < cur_window_packets; ++i) {
		OutgoingPacket const *p = (OutgoingPacket*)outbuf.get(oldest + i);
		if (p == NULL) acked = true;
		else if (p->transmissions > 0) unacked = true;
	}
}

// Count the probe in flight lost, and mark it lost for its size, so its resend gets no
// congestion response. Each packet keeps its own mark: a second probe lost
// before the first is resent must not clear the first one's
void UTPSocket::mtu_probe_mark_lost()
{
	++_stats.mtu_probes_lost;
	mtu_probe->lost_for_size = true;
	mtu_lost_seq = ((PacketFormatV1*)mtu_probe->data)->seq_nr;
}

// `pkt`, sent before, was lost. If it is the probe, count the loss and log `tag`.
void UTPSocket::mtu_packet_lost(const OutgoingPacket *pkt, const char *tag)
{
	if (pkt == mtu_probe) {
		mtu_probe_lost();
		mtu_log(tag);
	}
}

// The probe was lost: probe its size again, or lower the ceiling below it
// after MTU_PROBE_TRIES losses in a row. A probe at the host's ceiling with
// the search still wide open is the first try (mtu_reset()): its losses send
// the search on below it instead, and keep the ceiling, which is not probed
// again (mtu_ceiling_probed) unless no common size is below it.
void UTPSocket::mtu_probe_lost()
{
	mtu_probe_mark_lost();
	// Losses count for the largest size lost in a row: a smaller probe, made
	// to fit the window, says that size fails too. A larger one starts anew.
	if (mtu_probe_losses == 0 || mtu_probe->probe_size > mtu_probe_losses_size) {
		mtu_probe_losses = 0;
		mtu_probe_losses_size = mtu_probe->probe_size;
	}
	if (++mtu_probe_losses < MTU_PROBE_TRIES) {
		mtu_probe = NULL;
		return;
	}
	bool const lost_ceiling = mtu_probe_losses_size == mtu_ceiling && mtu_ceiling - mtu_floor > MTU_SEARCH_DONE_GAP;
	if (lost_ceiling && !mtu_ceiling_reported) {
		// With no common size below, binary search, and try the ceiling
		// again at the end (mtu_search_update()). Not from a floor an earlier
		// search found: that search ended there.
		if (mtu_no_common_size_above(mtu_family_floor()))
			mtu_grid_search = true;
		else
			mtu_ceiling_probed = true;
		mtu_search_update();
		// Tunnels often use the IPv6 minimum MTU: probe it next. For IPv6
		// it is the floor. Below a jumbo ceiling, probe Ethernet first.
		uint32 const ipv6_min = IPV6_MIN_MTU - ip_overhead();
		uint32 const ethernet = ETHERNET_MTU - ip_overhead();
		if (mtu_floor + PROBE_PADDING_MIN <= ethernet && ethernet < mtu_ceiling)
			mtu_last = ethernet;
		else if (mtu_floor + PROBE_PADDING_MIN <= ipv6_min && ipv6_min < mtu_ceiling)
			mtu_last = ipv6_min;
		return;
	}
	// A reported ceiling lost with no common size below: search the grid,
	// as below a host ceiling lost at its first try
	if (lost_ceiling && mtu_no_common_size_above(mtu_floor))
		mtu_grid_search = true;
	mtu_ceiling = mtu_probe_losses_size - 1;
	mtu_ceiling_reported = false;
	// just below a lost size, the ceiling is worth a probe only as a common size
	mtu_ceiling_probed = mtu_common_size(mtu_ceiling, mtu_ceiling + 1, false) == 0;
	mtu_search_update();
}

bool UTPSocket::mtu_no_common_size_above(uint32 floor) const
{
	return mtu_common_size(floor + PROBE_PADDING_MIN, mtu_ceiling, false) == 0;
}

// The size the family is sure to carry. Less would not pass TCP... IPv6
// guarantees a 1280-byte MTU (RFC 8200): 1232 bytes of UDP payload.
uint32 UTPSocket::mtu_family_floor() const
{
	return addr.get_family() == AF_INET6 ? IPV6_MIN_MTU - ip_overhead() : MTU_IPV4_FLOOR;
}

// The common size (MTU_COMMON_SIZES as UDP payload) in [lo, hi): the upper
// median of those there if `median`, else the largest; 0 if there is none.
// A size less than PROBE_PADDING_MIN below another (1412 and 1420) gives
// way to it: once the lower one is the floor, a full packet cannot be
// padded to the upper one, and the search would end short of it.
uint32 UTPSocket::mtu_common_size(uint32 lo, uint32 hi, bool median) const
{
	uint32 const overhead = ip_overhead();
	uint32 sizes[std::size(MTU_COMMON_SIZES)];
	size_t n = 0;
	for (uint16 const mtu : MTU_COMMON_SIZES) {
		uint32 const size = mtu - overhead;
		if (lo <= size && size < hi) sizes[n++] = size;
	}
	if (n == 0) return 0;
	// largest first: the upper median is the ((n - 1) / 2)th
	size_t i = median ? (n - 1) / 2 : 0;
	while (i > 0 && sizes[i - 1] - sizes[i] < PROBE_PADDING_MIN) --i;
	return sizes[i];
}

// The upper median of the sizes in [lo, hi) whose IP datagram is a multiple
// of MTU_GRID bytes, as UDP payload; 0 if there is none.
uint32 UTPSocket::mtu_grid_size(uint32 lo, uint32 hi) const
{
	uint32 const overhead = ip_overhead();
	uint32 const first = (lo + overhead + MTU_GRID - 1) / MTU_GRID;
	uint32 const last = (hi + overhead - 1) / MTU_GRID;
	if (first > last) return 0;
	return (first + (last - first + 1) / 2) * MTU_GRID - overhead;
}

// Probe the ceiling first; lost, the search goes on below it
// (mtu_probe_lost()). With no common size above `grid_floor` it goes over the
// grid, also when a probe made smaller to fit the window is lost in place of
// the ceiling's. `reported`: the ceiling is an ICMP report's.
void UTPSocket::mtu_search_from_ceiling(uint32 grid_floor, bool reported)
{
	mtu_ceiling_reported = reported;
	mtu_ceiling_probed = false;
	mtu_grid_search = mtu_no_common_size_above(grid_floor);
	mtu_search_update();
	mtu_last = mtu_ceiling;
}

void UTPSocket::mtu_log(const char *tag)
{
	log(UTP_LOG_MTU, "MTU [%s] floor:%d ceiling:%d current:%d", tag, mtu_floor, mtu_ceiling, mtu_last);
}

// An ICMP report: the packet `quoted_seq` was too big for a hop that takes
// `reported` bytes of UDP payload, or 0 if the report gives no valid size.
void UTPSocket::mtu_too_big(uint16 quoted_seq, uint32 reported)
{
	// The report is about the probe only if it quotes the probe's seq_nr. A
	// late report can quote an earlier probe, already counted lost.
	bool const about_probe = mtu_probe != NULL
		&& quoted_seq == ((const PacketFormatV1*)mtu_probe->data)->seq_nr;
	uint32 const too_big = about_probe ? mtu_probe->probe_size : mtu_ceiling;
	if (about_probe && reported >= too_big) {
		// The probe was too big, yet no bigger than the report says fits: the
		// report is wrong for this path (a later hop, a tunnel's headers).
		// Probing the reported size again is lost again, and each report would
		// re-arm it: count the probe lost, as a timeout would. RFC 8899
		// section 4.6.2 discards such a report instead; the probe's timeout or
		// duplicate ACKs then end the same way.
		mtu_probe_lost();
		mtu_log("ICMP");
		return;
	}

	if (about_probe) mtu_probe_mark_lost();
	if (reported >= mtu_ceiling) {
		// A late report about an earlier probe, or one about a packet the
		// ceiling already allows: nothing to learn (RFC 8899, section 4.6.2).
		// Acting on it would cancel the probe in flight, forget its losses and
		// move the next probe to the ceiling.
	} else if (reported != 0) {
		mtu_ceiling = reported;
		// every packet is mtu_floor bytes: a route narrower than it must lower it
		mtu_floor = std::min(mtu_floor, mtu_ceiling);
		// The floor may be lower than the report: there might be more
		// segments with smaller MTUs after the one that sent it. But test
		// the reported size first.
		mtu_search_from_ceiling(mtu_floor, true);
	} else {
		// Otherwise, binary search. We can't trust the next hop mtu, and
		// unless the report quotes the probe we don't know what size the
		// packet that failed was. It seems reasonably conservative to just
		// lower the ceiling: below the probe, which was too big, or else
		// below the ceiling. This should not happen on working networks anyway.
		mtu_ceiling = (mtu_floor + too_big) / 2;
		// a guess, not a probed size: no cutoff at it
		mtu_ceiling_probed = mtu_ceiling_reported = false;
		mtu_grid_search = true;
		mtu_search_update();
	}
	mtu_log("ICMP");
}

// `max_ceiling`: a ceiling an earlier ICMP report gave
void UTPSocket::mtu_reset(uint32 max_ceiling)
{
	mtu_ceiling = std::min<uint32>(get_udp_mtu(), max_ceiling);
	// get_packet_size() is the floor less the uTP header, and the floor is at
	// most the ceiling: a smaller ceiling (0 when UTP_GET_UDP_MTU is unset)
	// would wrap around
	assert(mtu_ceiling > get_header_size());
	// Keep the size the last search confirmed, so packets stay that size and
	// the search probes only above it, unless the host's MTU for this route
	// is now smaller.
	mtu_floor = std::min<uint32>(mtu_floor ? mtu_floor : mtu_family_floor(), mtu_ceiling);
	// The ceiling is the host's or the route's MTU, which is often the
	// path's: probe it first, and the search may end at the first ACK. A
	// reported ceiling the host's MTU does not lower is still the report's.
	mtu_search_from_ceiling(mtu_family_floor(), mtu_ceiling == max_ceiling);
	mtu_log("RESET");
	assert(mtu_floor <= mtu_ceiling);
	mtu_discover_time = utp_socket_milliseconds(ctx, this) + 30 * 60 * 1000;
}

// Whether an ACK says when the packet it answers was sent: not if the peer sends no timestamps, nor
// with a reply_micro of 0 (nothing received yet) or INT_MAX.
[[nodiscard]] static constexpr bool has_timestamps(const uint32 peer_time, const uint32 peer_reply_micro) noexcept
{
	return peer_time != 0 && peer_reply_micro != 0 && peer_reply_micro != INT_MAX;
}

// The peer's time minus its reply_micro is our timestamp on the packet it last received, plus how
// long it held the ACK: at or after `send_time` means the ACK answers a copy sent then or later.
// Without timestamps: false.
[[nodiscard]] static constexpr bool echoes_send_since(const uint64 send_time, const uint32 peer_time, const uint32 peer_reply_micro) noexcept
{
	return has_timestamps(peer_time, peer_reply_micro)
		&& int32(peer_time - peer_reply_micro - uint32(send_time)) >= 0;
}

bool UTPSocket::answers_last_send(const OutgoingPacket *const pkt, const uint64 now,
	const uint32 peer_time, const uint32 peer_reply_micro) const noexcept
{
	if (pkt->transmissions == 1)
		return true;
	return has_timestamps(peer_time, peer_reply_micro)
		? echoes_send_since(pkt->time_sent, peer_time, peer_reply_micro)
		: now >= pkt->time_sent
			&& now - pkt->time_sent >= std::max<uint64>(uint64(shortest_rtt()) * 1000U, 1000U);
}

// Highest send_nr of `pkt` that a selective ACK proves the peer holds, or 0 when `pkt` was resent
// without the peer having reported it missing (or the ACK echoes an earlier copy).
uint64 UTPSocket::sacked_send_nr(const OutgoingPacket *const pkt, const uint64 now,
	const uint32 peer_time, const uint32 peer_reply_micro) const noexcept
{
	if (pkt->transmissions == 1)
		return pkt->send_nr;
	return pkt->last_send_reported_missing && answers_last_send(pkt, now, peer_time, peer_reply_micro)
		? pkt->send_nr : 0;
}

uint UTPSocket::sent_after_past_sack(const uint64 after_send_nr, const int reported_bits) const noexcept
{
	const uint16 oldest = (seq_nr - cur_window_packets) & ACK_NR_MASK;
	uint count = 0;
	for (int i = 1 + reported_bits; i < cur_window_packets; ++i) {
		const OutgoingPacket *const pkt = (const OutgoingPacket*)outbuf.get(oldest + i);
		if (pkt != NULL && pkt->transmissions > 0 && pkt->send_nr > after_send_nr) {
			if (++count >= DUPLICATE_ACKS_BEFORE_RESEND)
				break;
		}
	}
	return count;
}

// Judges the last timeout by the first ACK after it that acknowledges anything. The timeout was
// spurious, a delay spike and not a loss, if that ACK covers the oldest packet and answers the
// original, a copy sent before the resend that came before the timeout: its timestamps echo a
// copy stamped before that resend (Eifel detection, RFC 3522). The round trip cannot tell: an ACK
// that came less than a round trip after that resend would have come before the timeout. Then the
// window from before the timeout comes back, and the packets the timeout marked lost count as in
// flight again, so they are not resent (the Eifel response, RFC 4015).
void UTPSocket::undo_spurious_timeout(bool oldest_acked, uint32 peer_time, uint32 peer_reply_micro)
{
	timeout_undo_pending = false;

	// A selective ACK without the oldest packet: it is missing
	if (!oldest_acked) return;

	const OutgoingPacket *oldest = (OutgoingPacket*)outbuf.get(seq_nr - cur_window_packets);
	if (oldest == NULL || oldest->transmissions < 2)
		return;

	// Without a timestamp, no undo.
	if (!has_timestamps(peer_time, peer_reply_micro)
		|| echoes_send_since(undo_first_resend, peer_time, peer_reply_micro))
		return;

	log(UTP_LOG_NORMAL, "Spurious timeout. max_window:%u timeout_window:%u", (uint)undo_max_window, (uint)max_window);
	// Take back the timeout's cut, and any cut since
	max_window = undo_max_window;
	slow_start = undo_slow_start;
	ssthresh = undo_ssthresh;
	_stats.loss_cuts = undo_loss_cuts;
	_stats.loss_cut_bytes = undo_loss_cut_bytes;
	loss_cut_send_nr = undo_loss_cut_send_nr;
	fast_timeout = false;
	for (int i = 0; i < cur_window_packets; ++i) {
		OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(seq_nr - i - 1);
		if (pkt == NULL || !pkt->need_resend) continue;
		pkt->need_resend = false;
		cur_window += pkt->payload;
	}
}

// returns:
// 0: the packet was acked.
// 1: it means that the packet had already been acked
// 2: the packet has not been sent yet
int UTPSocket::ack_packet(const uint16 seq, const uint64 now, const uint32 peer_time, const uint32 peer_reply_micro, DelayCredit& credit)
{
	OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(seq);

	// the packet has already been acked (or not sent)
	if (pkt == NULL) {

		#if UTP_DEBUG_LOGGING
		log(UTP_LOG_DEBUG, "got ack for:%u (already acked, or never sent)", seq);
		#endif

		return 1;
	}

	// can't ack packets that haven't been sent yet!
	if (pkt->transmissions == 0) {

		#if UTP_DEBUG_LOGGING
		log(UTP_LOG_DEBUG, "got ack for:%u (never sent, pkt_size:%u need_resend:%u)",
			seq, (uint)pkt->payload, pkt->need_resend);
		#endif

		return 2;
	}

	#if UTP_DEBUG_LOGGING
	log(UTP_LOG_DEBUG, "got ack for:%u (pkt_size:%u need_resend:%u)",
		seq, (uint)pkt->payload, pkt->need_resend);
	#endif

	// Whether the ACK answers the resend, or an earlier copy: then the resend's send time says
	// nothing about what the peer has received (RFC 8985, step 2). The ACK's timestamps tell, however
	// soon or late it comes: the round trip misjudges a short path, where the round trips measured
	// with a full window include queueing and a resend's ACK comes back faster, and a delay spike,
	// where the original's ACK comes a round trip after the resend. Without timestamps, an ACK
	// less than a round trip after the resend, and at least 1 ms (rtt is 0 on a path under 1 ms),
	// answers an earlier copy.
	const bool last_send = answers_last_send(pkt, now, peer_time, peer_reply_micro);
	if (last_send)
		latest_acked_send_time = std::max(latest_acked_send_time, pkt->time_sent);
	// A tail loss probe went out and no ACK or resend of the oldest packet settled it since: the
	// ACK of the oldest packet, the one the probe resent, repairs a loss. The probe left the
	// window alone: respond as to any other loss (RFC 8985, 7.4.2). A selective ACK of another
	// resent packet does not: its loss was answered when it was resent. Without DSACK nothing
	// tells that only the original's ACK was lost: the peer drops the duplicate as old before it
	// records its timestamp, so the ACK's timestamps look the same either way. An ACK of a held
	// original repairs nothing. A packet lost for its size, an MTU probe, says nothing about
	// congestion (RFC 8899, section 3).
	bool const is_oldest = seq == ((seq_nr - cur_window_packets) & ACK_NR_MASK);
	if (probe_lost_send_nr != 0 && is_oldest && pkt->transmissions > 1 && !pkt->lost_for_size && last_send) {
		log(UTP_LOG_NORMAL, "Tail loss probe repaired seq_nr:%u", seq);
		maybe_decay_win(ctx->current_ms, probe_lost_send_nr, probe_lost_window, next_send_nr);
	}
	if (last_send && !window_answers(pkt->send_nr, pkt->sent_window)) {
		credit.bytes += pkt->payload;
		credit.sent_window = std::min<size_t>(credit.sent_window, pkt->sent_window);
	}
	outbuf.put(seq, NULL);

	// The probe arrived at its padded size: a cumulative or a selective ACK.
	// A resent probe is no longer the probe (send_packet()). A probe counted
	// lost arrived too, if the ACK's timestamps echo the padded copy and not
	// the resend: a late ACK must not lower the ceiling below a size that fits.
	// The peer echoes the last packet it took, not the one acked: a packet of
	// ours sent before the resend and reordered behind it, or a peer whose ACK
	// clock lags the arrival time it measures, makes the resend's ACK echo an
	// earlier copy too. A lone probe's resend comes a whole timeout after it:
	// only an echo older than the resend by half the timeout is the padded
	// copy's. Else the floor would rise to a size the path dropped.
	uint32 const arrived = pkt == mtu_probe ? pkt->probe_size
		: pkt->lost_for_size && seq == mtu_lost_seq && pkt->transmissions == 2
			&& has_timestamps(peer_time, peer_reply_micro)
			&& !echoes_send_since(pkt->time_sent - uint64(rto) * 500U, peer_time, peer_reply_micro)
			? pkt->probe_size : 0;
	if (pkt == mtu_probe) mtu_probe = NULL;
	if (arrived > mtu_floor) {
		mtu_floor = arrived;
		mtu_ceiling = std::max(mtu_ceiling, mtu_floor);
		mtu_search_update();
		mtu_log("ACK");
	}

	// if we never re-sent the packet, update the RTT estimate
	if (pkt->transmissions == 1) {
		// Estimate the round trip time. A UTP_GET_MICROSECONDS that steps back
		// (or an earlier arrival time) gives no sample.
		if (now >= pkt->time_sent) {
			const uint64 ertt_us = now - pkt->time_sent;
			if (!got_rtt) {
				// First round trip time sample
				got_rtt = true;
				rtt_us = ertt_us;
				rtt_var_us = ertt_us / 2;
			} else {
				// Compute new round trip times
				const uint64 delta = rtt_us > ertt_us ? rtt_us - ertt_us : ertt_us - rtt_us;
				rtt_var_us = rtt_var_us - rtt_var_us / 4 + delta / 4;
				rtt_us = rtt_us - rtt_us / 8 + ertt_us / 8;
			}
			rtt_hist.add_sample((uint32)(ertt_us / 1000), ctx->current_ms);
			const uint rtt_var_ms = (uint)((rtt_var_us + 500) / 1000);
			rto = std::max<uint>(rtt_ms() + rtt_var_ms * 4U, MIN_RTO);

			#if UTP_DEBUG_LOGGING
			log(UTP_LOG_DEBUG, "rtt:%u avg:%u var:%u rto:%u",
				(uint)(ertt_us / 1000), rtt_ms(), rtt_var_ms, rto);
			#endif
		}

	}
	retransmit_timeout = rto;
	rto_timeout = ctx->current_ms + rto;
	// if need_resend is set, this packet has already
	// been considered timed-out, and is not included in
	// the cur_window anymore
	if (!pkt->need_resend) {
		assert(cur_window >= pkt->payload + pkt->padding);
		cur_window -= pkt->payload + pkt->padding;
	}
	free_packet(ctx, pkt);
	retransmit_count = 0;
	timeout_resent = false;
	last_acked = ctx->current_ms;
	// The probe resent the oldest packet: a selective ACK of a later one, sent before the probe
	// arrived, leaves its repair to judge.
	if (is_oldest) {
		probe_sent = false;
		probe_lost_send_nr = 0;
	}
	return 0;
}

// count the number of bytes that were acked by the EACK header
size_t UTPSocket::selective_ack_bytes(const uint base, const byte *const mask, const byte len, int64& min_rtt,
	const uint64 now, const uint32 peer_time, const uint32 peer_reply_micro, bool& newly_acked, uint64& max_sacked_send_nr) const noexcept
{
	if (cur_window_packets == 0) return 0;

	size_t acked_bytes = 0;

	for (int bits = len * 8 - 1; bits >= 0; --bits) {
		if (!(mask[bits >> 3] & (1 << (bits & 7))))
			continue;

		const uint16 v = (base + bits) & ACK_NR_MASK;

		// Ignore sequence numbers outside (oldest, seq_nr).
		if (((seq_nr - v - 1) & ACK_NR_MASK) >= (uint16)(cur_window_packets - 1))
			continue;

		// Ignore packets we haven't sent yet or packets that have already been acked.
		const OutgoingPacket *const pkt = (const OutgoingPacket*)outbuf.get(v);
		if (!pkt || pkt->transmissions == 0)
			continue;

		assert((int)(pkt->payload) >= 0);
		newly_acked = true;
		// The caller counts one duplicate ACK however many bits are new, so a timestamp is enough
		// here, whether or not the peer had reported pkt missing: if the bits are for earlier
		// copies, a packet sent since pkt's resend still arrived.
		max_sacked_send_nr = std::max(max_sacked_send_nr,
			echoes_send_since(pkt->time_sent, peer_time, peer_reply_micro) ? pkt->send_nr
				: sacked_send_nr(pkt, now, peer_time, peer_reply_micro));
		acked_bytes += pkt->payload;
		// a resent packet's time_sent is its last resend, so the ACK may answer an
		// earlier copy: only a packet sent once gives a round trip (Karn's rule)
		if (pkt->transmissions == 1) {
			if (pkt->time_sent < now)
				min_rtt = std::min<int64>(min_rtt, now - pkt->time_sent);
			else
				min_rtt = std::min<int64>(min_rtt, 50000);
		}
	}
	return acked_bytes;
}

// A packet the peer has not acknowledged, sent well before one it has, is lost (RACK, RFC
// 8985). This resends a packet whose later resend is lost, and the rest of a gap after the
// few packets selective_ack() resends, which would otherwise wait for a timeout. A quarter of
// the round trip tolerates reordering. A resent packet counts as sent at its resend, so it is
// resent again only once a packet sent after that resend is acknowledged.
// Only packets before `reported_end` count: the ACK says nothing of later ones, which may
// have arrived. A selective ACK covers the packets its mask has bits for (sack_reported_bits()),
// so the tail of a gap past them is resent once a later ACK covers it. An ST_STATE without one
// covers every packet sent (see utp_process_incoming()).
void UTPSocket::resend_lost_packets(const uint16 reported_end, const uint64 cut_send_nr)
{
	if (cur_window_packets == 0 || latest_acked_send_time == 0)
		return;

	const uint16 oldest = (seq_nr - cur_window_packets) & ACK_NR_MASK;
	const uint16 n_reported = (reported_end - oldest) & ACK_NR_MASK;
	// none when a reordered ACK ends before the oldest packet in flight
	const int n = n_reported < 0x8000 ? std::min<int>(cur_window_packets, n_reported) : 0;

	// At least 1 ms, so a path under 4 ms still tolerates some reordering.
	const uint64 reorder_window_us = std::max<uint64>(rtt_us / 4U, 1000U);
	if (latest_acked_send_time < reorder_window_us)
		return;
	const uint64 lost_before = latest_acked_send_time - reorder_window_us;
	int lost = 0;
	uint16 first_lost = 0;
	for (int i = 0; i < n; ++i) {
		OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(oldest + i);
		if (pkt == NULL)
			continue; // acked
		if (pkt->need_resend) {
			if (pkt->time_sent < lost_before)
				pkt->missing_reported = true;
			continue; // already queued for resending
		}
		if (pkt->transmissions == 0)
			break; // not sent yet
		if (pkt->time_sent >= lost_before) {
			// first transmissions go out in sequence order, so later ones are newer still
			if (pkt->transmissions == 1)
				break;
			continue;
		}
		const uint16 v = (oldest + i) & ACK_NR_MASK;
		// used in parse_log.py
		log(UTP_LOG_NORMAL, "Packet %u lost. Resending", v);
		if (!probe_lost_first_time(pkt))
			maybe_decay_win(ctx->current_ms, pkt->send_nr, pkt->sent_window, cut_send_nr);
		// A lost packet no longer takes room in the window, as after a timeout; flush_packets()
		// resends it once the window has room.
		pkt->need_resend = true;
		pkt->missing_reported = true;
		assert(cur_window >= pkt->payload + pkt->padding);
		cur_window -= pkt->payload + pkt->padding;
		pkt->padding = 0;
		if (lost++ == 0)
			first_lost = v;
	}
	if (lost == 0)
		return;

	// The first lost packet goes at once, whatever the window, as TCP's fast retransmit does
	// (RFC 5681, 3.2): lost packets the ACK does not report on may still fill the window.
	send_packet((OutgoingPacket*)outbuf.get(first_lost));
	skip_fast_resend_past(first_lost);
	// flush_packets() resends the rest once the window has room. The packets before
	// flush_from were sent and need nothing: start it at the first lost one. A flush_from
	// outside the window, left behind by an ACK, already means a scan from the oldest.
	const uint16 flushed = (flush_from - oldest) & ACK_NR_MASK;
	if (flushed <= cur_window_packets && ((first_lost - oldest) & ACK_NR_MASK) < flushed)
		flush_from = first_lost;
}

enum { MAX_EACK = 128 };

// How many bits of a selective ACK of `len` bytes report on a packet. Older versions of libutp
// send 4 bytes and fill only 30 of the 32 bits, so the last two bits of a 4-byte mask say
// nothing. They send no other length: a longer mask reports with every bit, and so does a
// shorter one (BEP 29 asks for multiples of 4 bytes; libtorrent sends any length).
[[nodiscard]] static constexpr int sack_reported_bits(const byte len) noexcept
{
	return len == 4 ? 30 : len * 8;
}

[[nodiscard]] static bool sack_is_empty(const byte *const mask, const byte len) noexcept
{
	return std::all_of(mask, mask + len, [](const byte b) noexcept { return b == 0; });
}

void UTPSocket::selective_ack(const uint base, const byte *const mask, const byte len, const uint64 now, const uint32 peer_time, const uint32 peer_reply_micro, const uint64 cut_send_nr, DelayCredit& credit)
{
	if (cur_window_packets == 0) return;

	const int reported_bits = sack_reported_bits(len);
	int bits = len * 8 - 1;
	const uint16 oldest = (seq_nr - cur_window_packets) & ACK_NR_MASK;
	// A current empty SACK with a sent packet past reported_bits means the peer holds a packet past
	// the mask; otherwise only zero bits below a set bit were overtaken by an arrived packet.
	// The highest send_nr of those the peer may hold, or 0 if this is no such SACK.
	uint64 past_empty_sack = 0;
	if (((base - oldest) & ACK_NR_MASK) == 1 && sack_is_empty(mask, len)) {
		for (int i = 1 + reported_bits; i < cur_window_packets; ++i) {
			const OutgoingPacket *const pkt = (const OutgoingPacket*)outbuf.get(oldest + i);
			if (pkt != NULL && pkt->transmissions > 0)
				past_empty_sack = std::max(past_empty_sack, pkt->send_nr);
		}
	}
	bool seen_acked = past_empty_sack != 0;

	// Newly-acknowledged packets seen above v during this reverse scan: total count (for
	// first-transmission holes, which precede every higher seq_nr) and top three send_nrs (for
	// resent holes, which only packets transmitted after that resend can prove lost).
	uint new_any = 0;
	uint64 new1 = 0, new2 = 0, new3 = 0;

	// resends is a stack of sequence numbers we need to resend. Since we
	// iterate in reverse over the acked packets, at the end, the top packets
	// are the ones we want to resend
	int resends[MAX_EACK];
	int nr = 0;

#if UTP_DEBUG_LOGGING
	// a digit per bit, and the NUL: len is a byte, so up to 255 * 8 digits
	char bitmask[255 * 8 + 1] = {0};
	int counter = bits;
	for (int i = 0; i <= bits; ++i) {
		bool bit_set = counter >= 0 && mask[counter>>3] & (1 << (counter & 7));
		bitmask[i] = bit_set ? '1' : '0';
		--counter;
	}

	log(UTP_LOG_DEBUG, "Got EACK [%s] base:%u", bitmask, base);
#endif

	do {
		// Iterate from higher sequence numbers down to base - 1 (bits == -1), covering both the
		// selective ACK mask and the hole immediately below base when it is still in flight.
		const uint16 v = (base + bits) & ACK_NR_MASK;

		// Ignore sequence numbers outside [oldest, seq_nr).
		if (((seq_nr - v - 1) & ACK_NR_MASK) >= (uint16)cur_window_packets)
			continue;

		const bool bit_set = bits >= 0 && (mask[bits>>3] & (1 << (bits & 7)));

		// ignore bits that represents packets we haven't sent yet
		// or packets that have already been acked
		OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(v);
		if (bit_set && (!pkt || pkt->transmissions > 0))
			seen_acked = true;
		if (!pkt || pkt->transmissions == 0) {

			#if UTP_DEBUG_LOGGING
			log(UTP_LOG_DEBUG, "skipping %u. pkt:%p transmissions:%u %s",
				v, (void*)pkt, pkt?pkt->transmissions:0, pkt?"(not sent yet?)":"(already acked?)");
			#endif
			continue;
		}

		// Count the number of segments that were successfully received past it.
		if (bit_set) {
			// A reordered old SACK whose mask still covers oldest cannot cumulatively ACK it here.
			if (v == oldest)
				continue;
			if (new_any < DUPLICATE_ACKS_BEFORE_RESEND)
				++new_any;
			const uint64 s = sacked_send_nr(pkt, now, peer_time, peer_reply_micro);
			if (s > new1) { new3 = new2; new2 = new1; new1 = s; }
			else if (s > new2) { new3 = new2; new2 = s; }
			else if (s > new3) { new3 = s; }
			ack_packet(v, now, peer_time, peer_reply_micro, credit);
			continue;
		}

		if (seen_acked && bits < reported_bits
			&& (pkt->transmissions == 1 || new1 > pkt->send_nr
				|| (past_empty_sack > pkt->send_nr
					&& answers_last_send(pkt, now, peer_time, peer_reply_micro))))
			pkt->missing_reported = true;

		const uint add = pkt->transmissions == 1 ? new_any
			: (new1 > pkt->send_nr) + (new2 > pkt->send_nr) + (new3 > pkt->send_nr);
		const bool was_at_limit = pkt->sacked_after >= DUPLICATE_ACKS_BEFORE_RESEND;
		pkt->sacked_after = std::min<uint>(DUPLICATE_ACKS_BEFORE_RESEND, pkt->sacked_after + add);

		// The ACK that takes the count to the limit resends at once (up to four packets), past the
		// window too: a fast resend. A queued packet is not in cur_window, so a resend of it for
		// each later ACK would overfill the window: flush_packets() sends it when there is room.
		if (pkt->sacked_after >= DUPLICATE_ACKS_BEFORE_RESEND && !(pkt->need_resend && was_at_limit)) {
			// resends is a stack, and we're mostly interested in the top of it
			// if we're full, just throw away the lower half
			if (nr >= MAX_EACK - 2) {
				memmove(resends, &resends[MAX_EACK/2], MAX_EACK/2 * sizeof(resends[0]));
				nr -= MAX_EACK / 2;
			}
			resends[nr++] = v;

			#if UTP_DEBUG_LOGGING
			log(UTP_LOG_DEBUG, "no ack for %u", v);
			#endif

		} else {

			#if UTP_DEBUG_LOGGING
			log(UTP_LOG_DEBUG, "not resending %u sacked_after:%u dup_ack:%u fast_resend_seq_nr:%u",
				v, pkt->sacked_after, duplicate_ack, fast_resend_seq_nr);
			#endif
		}
	} while (--bits >= -1);

	int i = 0;
	while (nr > 0) {
		// base + bits above can pass 65535: compare seq_nrs masked
		uint v = resends[--nr] & ACK_NR_MASK;
		// don't consider the tail of 0:es to be lost packets
		// only unacked packets with acked packets after should
		// be considered lost
		OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(v);

		// this may be an old (re-ordered) packet, and some of the
		// packets in here may have been acked already. In which
		// case they will not be in the send queue anymore
		if (!pkt) continue;

		// On Loss
		resend_lost(v, pkt, cut_send_nr);

		// Re-send max 4 packets.
		if (++i >= 4) break;
	}
}

// Resend packet v, presumed lost. Cuts the window for the loss as
// maybe_decay_win() allows, but not for an MTU probe lost the first time, nor
// for a packet still waiting for its resend: resend_lost_packets() or a
// timeout has judged the loss of that copy.
void UTPSocket::resend_lost(const uint16 v, OutgoingPacket *const pkt, const uint64 cut_send_nr)
{
	// used in parse_log.py
	log(UTP_LOG_NORMAL, "Packet %u lost. Resending", v);

	// before send_packet() assigns a new send_nr for the resend
	if (!pkt->need_resend && !probe_lost_first_time(pkt))
		maybe_decay_win(ctx->current_ms, pkt->send_nr, pkt->sent_window, cut_send_nr);
	mtu_packet_lost(pkt, "PROBE-RESEND");

	pkt->missing_reported = true;
	send_packet(pkt);
	skip_fast_resend_past(v);
}

size_t UTPSocket::delay_decrease(const DelayCredit& credit, const double overshoot) noexcept
{
	// Delay alone never takes the window below two packets:
	// RFC 6817's MIN_CWND, which LEDBAT++ requires. Below that,
	// nothing is in flight to measure the delay with. Nor does it go
	// below half of the window the ACKed packets were sent under, which
	// it shares with loss cuts (maybe_decay_win()).
	const size_t floor = std::max(2 * get_packet_size(), credit.sent_window / 2);
	const size_t limit = max_window - std::min(max_window, floor);
	const double gain = delay_decrease_fraction + credit.bytes * std::min(overshoot, 0.5);
	const size_t whole_bytes = static_cast<size_t>(gain);
	delay_decrease_fraction = gain - whole_bytes;
	return std::min(whole_bytes, limit);
}

// Returns the delay sample for UTP_ON_DELAY_SAMPLE, in ms: our delay before
// the clock drift penalty.
int UTPSocket::apply_ccontrol(const size_t bytes_acked, const DelayCredit& credit,
	const size_t prev_peer_window, const uint32 actual_delay, const int64 min_rtt)
{
	// the delay can never be greater than the rtt. The min_rtt
	// variable is the RTT in microseconds

	assert(min_rtt >= 0);
	int32 our_delay = std::min<uint32>(our_hist.get_value(), uint32(min_rtt));
	assert(our_delay != INT_MAX);
	assert(our_delay >= 0);
	const int delay_sample_ms = our_delay / 1000;

	// This test the connection under heavy load from foreground
	// traffic. Pretend that our delays are very high to force the
	// connection to use sub-packet size window sizes
	//our_delay *= 4;

	// target is microseconds
	int target = target_delay;
	if (target <= 0) target = 100000;

	// this is here to compensate for very large clock drift that affects
	// the congestion controller into giving certain endpoints an unfair
	// share of the bandwidth. We have an estimate of the clock drift
	// (clock_drift). The unit of this is microseconds per 5 seconds.
	// empirically, a reasonable cut-off appears to be about 200000
	// (which is pretty high). The main purpose is to compensate for
	// people trying to "cheat" uTP by making their clock run slower,
	// and this definitely catches that without any risk of false positives
	// if clock_drift < -200000 start applying a penalty delay proportional
	// to how far beoynd -200000 the clock drift is
	int32 penalty = 0;
	if (clock_drift < -200000) {
		penalty = (-clock_drift - 200000) / 7;
		our_delay += penalty;
	}

	double off_target = target - our_delay;

	// the min around the bytes_acked protects against the case where the window size was recently
	// shrunk and the number of acked bytes exceeds that. This is considered no more than one full
	// window, in order to keep the gain within sane boundries.
	assert(bytes_acked > 0);
	double window_factor = std::min<double>(bytes_acked, max_window) / std::max<double>(max_window, bytes_acked);

	double scaled_gain;
	if (off_target >= 0) {
		// Below the target, grow by at most MAX_CWND_INCREASE_BYTES_PER_RTT per round trip:
		//
		//    (off_target / target) * (bytes_acked / max_window) * MAX_CWND_INCREASE_BYTES_PER_RTT
		//
		// scaling the increase by the fraction of the window this ack represents, and by how far
		// below the target the delay is. off_target is at most target, so a garbage delay (a
		// wrapped timestamp, a malicious peer) cannot grow the window faster.
		double delay_factor = off_target / target;
		scaled_gain = MAX_CWND_INCREASE_BYTES_PER_RTT * window_factor * delay_factor;

		// the +1. is to allow for floating point imprecision
		assert(scaled_gain <= 1. + MAX_CWND_INCREASE_BYTES_PER_RTT * window_factor);
	} else {
		// Above the target, shrink in proportion to the window and to how far the delay
		// overshoots, by at most half the window per round trip: LEDBAT++'s multiplicative
		// decrease (§4.2, draft-irtf-iccrg-ledbat-plus-plus). A fixed gain would shrink a
		// large window by a few kilobytes per round trip, so the queue it built when the
		// bottleneck slowed down would take tens of seconds to drain. The clock drift
		// penalty above counts as overshoot too: a peer that slows its clock to look less
		// loaded gets the window a truly loaded path would.
		const double overshoot = -off_target / target;
		scaled_gain = -double(delay_decrease(credit, overshoot));
	}

	if (scaled_gain > 0 && ctx->current_ms - last_maxed_out_window > 1000) {
		// if it was more than 1 second since we tried to send a packet
		// and stopped because we hit the max window, we're most likely rate
		// limited (which prevents us from ever hitting the window size)
		// if this is the case, we cannot let the max_window grow indefinitely
		scaled_gain = 0;
	}

	// Grow to at most twice the peer's window: one loss cut then still leaves room for all of it.
	// The path is not tested beyond that window, and a larger max_window could go out as one burst
	// when it opens.
	//
	// Use the window from before the ACK if it is larger: an ACK of a whole flight shows only what
	// that flight left of it.
	uint64 const larger_peer_window = std::max(prev_peer_window, max_window_user);
	uint64 const growth_limit = std::max<uint64>(max_window, 2 * larger_peer_window);

	size_t ledbat_cwnd;
	if (scaled_gain > 0) {
		// An ACK of one packet can earn less than a byte: carry the fraction to the next ACK.
		const double total_gain = delay_increase_fraction + scaled_gain;
		const size_t whole_bytes = static_cast<size_t>(total_gain);
		ledbat_cwnd = size_t(std::min<uint64>(max_window + whole_bytes, growth_limit));
		delay_increase_fraction = total_gain - whole_bytes;
	} else {
		ledbat_cwnd = (max_window + scaled_gain < MIN_WINDOW_SIZE) ? MIN_WINDOW_SIZE : (size_t)(max_window + scaled_gain);
	}

	// Only a negative gain, a delay over the target, makes the window smaller here.
	size_t const before = max_window;
	if (slow_start) {
		// TCP-style slow start: the window grows by what was acked, doubling every
		// round trip until it reaches ssthresh or the delay nears the target. One ACK
		// can at most double it: a cumulative ACK for a flight sent under a larger
		// window, as after a timeout, must not jump the window by that flight.
		// The window grows only while at least half of it was in flight over the
		// last round trip (RFC 7661): growth while the application or the peer's
		// receive window holds sending back would open a window the path was never
		// tested at.
		size_t const ss_cwnd = size_t(std::min<uint64>(
			max_window + std::min(bytes_acked, max_window), growth_limit));
		if (our_delay > target / 4) {
			// The delay sample lags the queue by a round trip, in which slow start
			// doubles the window, so the queue is about twice what the sample shows.
			// Exiting at a quarter of the target keeps that doubling under the target.
			max_window = ledbat_cwnd;
			ssthresh = std::min(ssthresh, max_window);
		} else if (inflight_peak * 2 < max_window) {
			// Up to the window an MTU probe needs (mtu_probe_size_wanted(): four packets and the
			// padding, which is less than the ceiling): else a sender that keeps less in flight
			// never gets a probe out.
			size_t const probe_window = mtu_floor < mtu_ceiling
				? (DUPLICATE_ACKS_BEFORE_RESEND + 1) * get_packet_size() + mtu_ceiling : 0;
			max_window = std::max(std::min({ ss_cwnd, std::max(probe_window, max_window), ssthresh }),
				ledbat_cwnd);
		} else {
			max_window = std::max(std::min(ss_cwnd, ssthresh), ledbat_cwnd);
		}
		if (max_window >= ssthresh) slow_start = false;
	} else {
		max_window = ledbat_cwnd;
	}
	// a new sample each round trip, from what was in flight before this ACK. At least 1 ms: under
	// 0.5 ms rtt_ms() is 0, and each ACK would start a sample.
	if (ctx->current_ms - inflight_peak_ms >= std::max<uint>(rtt_ms(), 1U)) {
		inflight_peak = cur_window + bytes_acked;
		inflight_peak_ms = ctx->current_ms;
	}
	if (max_window < before) _stats.delay_cut_bytes += before - max_window;


	// make sure that the congestion window is below max
	// make sure that we don't shrink our window too small
	const size_t unclamped = std::min(before, max_window);
	max_window = clamp<size_t>(max_window, MIN_WINDOW_SIZE, opt_sndbuf);
	if (max_window < unclamped) {
		// The application lowered UTP_SNDBUF, which is no answer to a loss or a delay: scale
		// the windows of the packets in flight with it.
		const double scale = double(max_window) / unclamped;
		for (int i = 0; i < cur_window_packets; ++i) {
			OutgoingPacket *const pkt = (OutgoingPacket*)outbuf.get(seq_nr - i - 1);
			if (pkt != NULL)
				pkt->sent_window = uint32(pkt->sent_window * scale);
		}
		probe_lost_window = uint32(probe_lost_window * scale);
	}

	// used in parse_log.py
	log(UTP_LOG_NORMAL, "actual_delay:%u our_delay:%d their_delay:%u off_target:%d max_window:%u "
			"delay_base:%u delay_sum:%d target_delay:%d acked_bytes:%u cur_window:%u "
			"scaled_gain:%f rtt:%u rate:%u wnduser:%u rto:%u timeout:%d get_microseconds:" I64u " "
			"cur_window_packets:%u packet_size:%u their_delay_base:%u their_actual_delay:%u "
			"average_delay:%d clock_drift:%d clock_drift_raw:%d delay_penalty:%d "
			"current_delay_sum:%" PRId64
			"current_delay_samples:%d average_delay_base:%d last_maxed_out_window:" I64u " opt_sndbuf:%d "
			"current_ms:" I64u "",
			actual_delay, our_delay / 1000, their_hist.get_value() / 1000,
			int(off_target / 1000), uint(max_window), uint32(our_hist.delay_base),
			int((our_delay + their_hist.get_value()) / 1000), int(target / 1000), uint(bytes_acked),
			(uint)cur_window, (float)(scaled_gain), rtt_ms(),
			(uint)(max_window * 1000 / (rtt_hist.delay_base?rtt_hist.delay_base:50)),
			(uint)max_window_user, rto, (int)(rto_timeout - ctx->current_ms),
			utp_socket_microseconds(ctx, this), cur_window_packets, (uint)get_packet_size(),
			their_hist.delay_base, their_hist.delay_base + their_hist.get_value(),
			average_delay, clock_drift, clock_drift_raw, penalty / 1000,
			current_delay_sum, current_delay_samples, average_delay_base,
			uint64(last_maxed_out_window), int(opt_sndbuf), uint64(ctx->current_ms));
	return delay_sample_ms;
}

static void utp_register_recv_packet(UTPSocket *conn, size_t len)
{
	++conn->_stats.nrecv;
	conn->_stats.nbytes_recv += len;

	if (len <= PACKET_SIZE_MID) {
		if (len <= PACKET_SIZE_EMPTY) {
			conn->ctx->context_stats._nraw_recv[PACKET_SIZE_EMPTY_BUCKET]++;
		} else if (len <= PACKET_SIZE_SMALL) {
			conn->ctx->context_stats._nraw_recv[PACKET_SIZE_SMALL_BUCKET]++;
		} else
			conn->ctx->context_stats._nraw_recv[PACKET_SIZE_MID_BUCKET]++;
	} else {
		if (len <= PACKET_SIZE_BIG) {
			conn->ctx->context_stats._nraw_recv[PACKET_SIZE_BIG_BUCKET]++;
		} else
			conn->ctx->context_stats._nraw_recv[PACKET_SIZE_HUGE_BUCKET]++;
	}
}

// Walks the extension chain of a packet of `len` bytes, at least a header. Returns where the
// payload starts, or nullptr if an extension runs past the end of the packet or extension bits
// are not 8 bytes long. Points `*sack` and `*bits`, if given, at the selective ACK and the
// extension bits the chain has.
[[nodiscard]] static const byte *parse_extensions(const byte *const packet, size_t const len,
	const byte **const sack = nullptr, const byte **const bits = nullptr) noexcept
{
	const byte *const end = packet + len;
	const byte *p = packet + sizeof(PacketFormatV1);
	uint type = ((const PacketFormatV1*)packet)->ext;
	while (type != 0) {
		// an extension: the next one's type, its length, then its bytes
		if (end - p < 2 || end - p - 2 < p[1]) return nullptr;
		if (type == 1 && sack != nullptr) *sack = p + 2; // selective ACK
		if (type == UTP_EXT_BITS) {
			if (p[1] != 8) return nullptr;
			if (bits != nullptr) *bits = p + 2;
		}
		type = p[0];
		p += 2 + p[1];
	}
	return p;
}

// Process an incoming packet
// syn is true if this is the first packet received. It will cut off parsing
// as soon as the header is done
size_t utp_process_incoming(UTPSocket *conn, const byte *packet, size_t len, bool syn, uint64 received_us)
{
	utp_register_recv_packet(conn, len);

	utp_update_clock(conn->ctx, conn);

	const PacketFormatV1 *pf1 = (PacketFormatV1*)packet;
	const byte *packet_end = packet + len;

	uint16 pk_seq_nr = pf1->seq_nr;
	uint16 pk_ack_nr = pf1->ack_nr;
	uint8 pk_flags   = pf1->type();

	if (pk_flags >= ST_NUM_STATES) return 0;

	#if UTP_DEBUG_LOGGING
	conn->log(UTP_LOG_DEBUG, "Got %s. seq_nr:%u ack_nr:%u state:%s timestamp:" I64u " reply_micro:%u"
		, flagnames[pk_flags], pk_seq_nr, pk_ack_nr, statenames[conn->state]
		, uint64(pf1->tv_usec), (uint32)(pf1->reply_micro));
	#endif

	// mark receipt time
	uint64 time = received_us ? received_us : utp_socket_microseconds(conn->ctx, conn);
	// The clock never reads earlier than an arrival it was given (a time held before the packet
	// arrived, a receive timestamp ahead of the clock), as utp_context_set_time() raises a time
	// earlier than one already used: else the ACK would be stamped before the packet it answers
	// arrived, and the peer would read its echo as an earlier copy's.
	if (received_us > conn->ctx->last_time_us) {
		conn->ctx->current_us = conn->ctx->last_time_us = received_us;
		conn->ctx->floor_us = true;
	}

	// window packets size is used to calculate a minimum
	// permissible range for received acks. connections with acks falling
	// out of this range are dropped
	const int allowed_window = pk_flags == ST_STATE || conn->state < CS_CONNECTED
		? ACK_NR_ALLOWED_WINDOW : DATA_ACK_NR_ALLOWED_WINDOW;
	const uint16 curr_window = conn->cur_window_packets + allowed_window;

	// ignore packets whose ack_nr is invalid. This would imply a spoofed address
	// or a malicious attempt to attach the uTP implementation.
	// acking a packet that hasn't been sent yet!
	// SYN packets have an exception, since there are no previous packets
	if ((pk_flags != ST_SYN || conn->state != CS_SYN_RECV) && 
		(wrapping_compare_less(conn->seq_nr - 1, pk_ack_nr, ACK_NR_MASK)
		|| wrapping_compare_less(pk_ack_nr, conn->seq_nr - 1 - curr_window, ACK_NR_MASK))) {
#if UTP_DEBUG_LOGGING
	conn->log(UTP_LOG_DEBUG, "Invalid ack_nr: %u. our seq_nr: %u last unacked: %u"
	, pk_ack_nr, conn->seq_nr, (conn->seq_nr - conn->cur_window_packets) & ACK_NR_MASK);
#endif
		return 0;
	}

	// DATA or FIN that newer ACKs overtook: take its payload, but not its ack_nr, its selective ACK
	// or its window.
	const bool overtaken = wrapping_compare_less(pk_ack_nr,
		conn->seq_nr - 1 - conn->cur_window_packets - ACK_NR_ALLOWED_WINDOW, ACK_NR_MASK);

	// RSTs are handled earlier, since the connid matches the send id not the recv id
	assert(pk_flags != ST_RESET);

	// TODO: maybe send a ST_RESET if we're in CS_RESET?

	const byte *selack_ptr = NULL;
	const byte *ext_bits = NULL;

	// Unpack UTP packet options
	if (conn->get_header_size() > len) {

		#if UTP_DEBUG_LOGGING
		conn->log(UTP_LOG_DEBUG, "Invalid packet size (less than header size)");
		#endif

		return 0;
	}
	// Data pointer, past the extension headers
	const byte *const data = parse_extensions(packet, len, overtaken ? NULL : &selack_ptr,
		&ext_bits);
	if (data == NULL) {

		#if UTP_DEBUG_LOGGING
		conn->log(UTP_LOG_DEBUG, "Invalid extension chain");
		#endif

		return 0;
	}
	if (ext_bits != NULL) {
		memcpy(conn->extensions, ext_bits, 8);

		#if UTP_DEBUG_LOGGING
		conn->log(UTP_LOG_DEBUG, "got extension bits:%02x%02x%02x%02x%02x%02x%02x%02x",
			conn->extensions[0], conn->extensions[1], conn->extensions[2], conn->extensions[3],
			conn->extensions[4], conn->extensions[5], conn->extensions[6], conn->extensions[7]);
		#endif
	}

	if (conn->state == CS_SYN_SENT) {
		// if this is a syn-ack, initialize our ack_nr
		// to match the sequence number we got from
		// the other end
		conn->ack_nr = (pk_seq_nr - 1) & SEQ_NR_MASK;
		conn->window_seq_nr = conn->ack_nr;
		conn->window_ack_nr = pk_ack_nr;
		conn->window_usec = pf1->tv_usec;
	}

	conn->last_got_packet = conn->ctx->current_ms;
	conn->icmp_error = -1;

	if (syn) {
		return 0;
	}

	uint seqnr = conn->past_expected(pk_seq_nr);

	// Getting an invalid sequence number?
	if (seqnr >= REORDER_BUFFER_MAX_SIZE) {
		if (seqnr >= (SEQ_NR_MASK + 1) - REORDER_BUFFER_MAX_SIZE && pk_flags != ST_STATE) {
			++conn->_stats.nduprecv;
			conn->schedule_ack();
		}

		#if UTP_DEBUG_LOGGING
		conn->log(UTP_LOG_DEBUG, "    Got old Packet/Ack (%u/%u)=%u"
			, pk_seq_nr, conn->ack_nr, seqnr);
		#endif
		return 0;
	}

	// A copy of the packet that UTP_ON_READ has now
	if (conn->reading && seqnr == 0 && pk_flags != ST_STATE) {
		++conn->_stats.nduprecv;
		conn->schedule_ack();
		return 0;
	}

	// Process acknowledgment
	// acks is the number of packets that was acked
	int acks = (pk_ack_nr - (conn->seq_nr - 1 - conn->cur_window_packets)) & ACK_NR_MASK;

	// this happens when we receive an old ack nr
	if (acks > conn->cur_window_packets) acks = 0;

	// figure out how many bytes were acked
	size_t acked_bytes = 0;
	bool newly_acked = false;

	// the minimum rtt of all acks
	// this is the upper limit on the delay we get back
	// from the other peer. Our delay cannot exceed
	// the rtt of the packet. If it does, clamp it.
	// this is done in apply_ledbat_ccontrol()
	int64 min_rtt = std::numeric_limits<int64_t>::max();

	for (int i = 0; i < acks; ++i) {
		uint32 seq = (conn->seq_nr - conn->cur_window_packets + i) & ACK_NR_MASK;
		OutgoingPacket *pkt = (OutgoingPacket*)conn->outbuf.get(seq);
		if (pkt == 0 || pkt->transmissions == 0) continue;
		assert((int)(pkt->payload) >= 0);
		newly_acked = true;
		acked_bytes += pkt->payload;

		// Only a packet sent once gives a round trip: a resent packet's time_sent is its
		// last resend, and the ACK may answer an earlier copy (Karn's rule). The delay
		// estimate is capped at this round trip, so a short one would shift the delay base.
		if (pkt->transmissions == 1) {
			// in case our clock is not monotonic
			if (pkt->time_sent < time)
				min_rtt = std::min<int64>(min_rtt, time - pkt->time_sent);
			else
				min_rtt = std::min<int64>(min_rtt, 50000);
		}
	}

	const bool oldest_acked = newly_acked;
	const bool sack_empty = selack_ptr != NULL && sack_is_empty(selack_ptr, selack_ptr[-1]);
	uint64 max_sacked_send_nr = 0;
	if (selack_ptr != NULL) {
		conn->peer_sent_sack = true;
		if (!sack_empty) {
			acked_bytes += conn->selective_ack_bytes((pk_ack_nr + 2) & ACK_NR_MASK,
				selack_ptr, selack_ptr[-1], min_rtt, time, pf1->tv_usec, pf1->reply_micro, newly_acked, max_sacked_send_nr);
		}
	}

	// if we get the same ack_nr as in the last packet
	// increase the duplicate_ack counter, otherwise reset
	// it to 0.
	// It's important to only count ACKs in ST_STATE packets. Any other
	// packet (primarily ST_DATA) is likely to have been sent because of the
	// other end having new outgoing data, not in response to incoming data.
	// For instance, if we're receiving a steady stream of payload with no
	// outgoing data, and we suddently have a few bytes of payload to send (say,
	// a bittorrent HAVE message), we're very likely to see 3 duplicate ACKs
	// immediately after sending our payload packet. This effectively disables
	// the fast-resend on duplicate-ack logic for bi-directional connections
	// (except in the case of a selective ACK). This is in line with BSD4.4 TCP
	// implementation.
	// An ACK that changes the window is a window update (RFC 5681, section 2),
	// and one before the oldest packet went out is not about it. Nor is one that
	// answers a copy of a packet the peer already had, one of our resends: its
	// timestamps echo a packet sent before the oldest (the timestamp heuristic of
	// RFC 6582, section 4.2), or it carries no selective ACK from a peer that adds
	// one whenever it holds packets past a hole, as a peer does until it closes:
	// until its FIN arrives, its ACKs say whether it does (see reported_end below).
	// An ACK with a selective ACK counts only if it acks a packet not acked before
	// (RFC 6675, section 2): the peer also sends one, unchanged, for a copy of a
	// packet it already acked. Once the oldest was resent, that packet must have
	// gone out after the resend, or the ACK says nothing of the resend. One with
	// no bit set counts while more packets sent after the oldest packet's last
	// send sit past the mask's reported bits (an older libutp's reports on 30)
	// than duplicate ACKs were counted. If the oldest was resent and there are no
	// timestamps, it must also come a round trip after the resend.
	if (conn->cur_window_packets > 0 && !overtaken) {
		// in outbuf while cur_window_packets > 0, but maybe not sent yet
		const OutgoingPacket *oldest_pkt = (OutgoingPacket*)conn->outbuf.get(conn->seq_nr - conn->cur_window_packets);
		const uint32 peer_time = pf1->tv_usec;
		const uint32 reply_micro = pf1->reply_micro;
		if (pk_ack_nr == ((conn->seq_nr - conn->cur_window_packets - 1) & ACK_NR_MASK)
			&& pk_flags == ST_STATE
			&& pf1->windowsize == conn->max_window_user
			&& oldest_pkt->transmissions > 0
			&& (!has_timestamps(peer_time, reply_micro)
				|| echoes_send_since(oldest_pkt->time_sent, peer_time, reply_micro))
			&& (selack_ptr != NULL
				? (sack_empty
					? conn->answers_last_send(oldest_pkt, time, peer_time, reply_micro)
						&& conn->sent_after_past_sack(oldest_pkt->send_nr, sack_reported_bits(selack_ptr[-1])) > conn->duplicate_ack
					: (oldest_pkt->transmissions == 1 ? newly_acked : max_sacked_send_nr > oldest_pkt->send_nr))
				: !conn->peer_sent_sack || conn->got_fin)) {
			++conn->duplicate_ack;
			// It's likely that the probe was rejected due to its size, but we haven't got an
			// ICMP report back yet. Duplicate ACKs of an older packet say nothing about the
			// probe: its own ACK, duplicate ACKs or timeout settle it
			if (conn->duplicate_ack == DUPLICATE_ACKS_BEFORE_RESEND)
				conn->mtu_packet_lost(oldest_pkt, "DUPACK");
		} else {
			conn->duplicate_ack = 0;
		}
	}

	// Judge the timeout only once the peer ACKs a new packet, while the oldest
	// outgoing packet and its retransmission time are still available.
	if (conn->timeout_undo_pending && newly_acked)
		conn->undo_spurious_timeout(oldest_acked, pf1->tv_usec, pf1->reply_micro);

	#if UTP_DEBUG_LOGGING
	conn->log(UTP_LOG_DEBUG, "acks:%d acked_bytes:%u seq_nr:%d cur_window:%u cur_window_packets:%u relative_seqnr:%u max_window:%u min_rtt:%u rtt:%u",
		acks, (uint)acked_bytes, conn->seq_nr, (uint)conn->cur_window, conn->cur_window_packets,
		seqnr, (uint)conn->max_window, (uint)(min_rtt / 1000), conn->rtt_ms());
	#endif

	uint64 p = pf1->tv_usec;

	conn->last_measured_delay = conn->ctx->current_ms;

	// get delay in both directions
	// record the delay to report back
	const uint32 their_delay = (uint32)(p == 0 ? 0 : time - p);
	conn->reply_micro = their_delay;
	uint32 prev_delay_base = conn->their_hist.delay_base;
	if (their_delay != 0) conn->their_hist.add_sample(their_delay, conn->ctx->current_ms);

	// if their new delay base is less than their previous one
	// we should shift our delay base in the other direction in order
	// to take the clock skew into account
	if (prev_delay_base != 0 &&
		wrapping_compare_less(conn->their_hist.delay_base, prev_delay_base, TIMESTAMP_MASK)) {
		// never adjust more than 10 milliseconds
		if (prev_delay_base - conn->their_hist.delay_base <= 10000) {
			conn->our_hist.shift(prev_delay_base - conn->their_hist.delay_base);
		}
	}

	const uint32 actual_delay = (uint32(pf1->reply_micro)==INT_MAX?0:uint32(pf1->reply_micro));

	// if the actual delay is 0, it means the other end
	// hasn't received a sample from us yet, and doesn't
	// know what it is. We can't update out history unless
	// we have a true measured sample
	if (actual_delay != 0) {
		conn->our_hist.add_sample(actual_delay, conn->ctx->current_ms);

		// this is keeping an average of the delay samples
		// we've recevied within the last 5 seconds. We sum
		// all the samples and increase the count in order to
		// calculate the average every 5 seconds. The samples
		// are based off of the average_delay_base to deal with
		// wrapping counters.
		if (conn->average_delay_base == 0) conn->average_delay_base = actual_delay;
		int64 average_delay_sample = 0;
		// distance walking from lhs to rhs, downwards
		const uint32 dist_down = conn->average_delay_base - actual_delay;
		// distance walking from lhs to rhs, upwards
		const uint32 dist_up = actual_delay - conn->average_delay_base;

		if (dist_down > dist_up) {
//			assert(dist_up < INT_MAX / 4);
			// average_delay_base < actual_delay, we should end up
			// with a positive sample
			average_delay_sample = dist_up;
		} else {
//			assert(-int64(dist_down) < INT_MAX / 4);
			// average_delay_base >= actual_delay, we should end up
			// with a negative sample
			average_delay_sample = -int64(dist_down);
		}
		conn->current_delay_sum += average_delay_sample;
		++conn->current_delay_samples;

		if (conn->ctx->current_ms > conn->average_sample_time) {

			int32 prev_average_delay = conn->average_delay;

			assert(conn->current_delay_sum / conn->current_delay_samples < INT_MAX);
			assert(conn->current_delay_sum / conn->current_delay_samples > -INT_MAX);
			// write the new average
			conn->average_delay = (int32)(conn->current_delay_sum / conn->current_delay_samples);
			// each slot represents 5 seconds
			conn->average_sample_time += 5000;

			conn->current_delay_sum = 0;
			conn->current_delay_samples = 0;

			// this makes things very confusing when logging the average delay
//#if !g_log_utp
			// normalize the average samples
			// since we're only interested in the slope
			// of the curve formed by the average delay samples,
			// we can cancel out the actual offset to make sure
			// we won't have problems with wrapping.
			int min_sample = std::min<int32>(prev_average_delay, conn->average_delay);
			int max_sample = std::max<int32>(prev_average_delay, conn->average_delay);

			// normalize around zero. Try to keep the min <= 0 and max >= 0
			int adjust = 0;
			if (min_sample > 0) {
				// adjust all samples (and the baseline) down by min_sample
				adjust = -min_sample;
			} else if (max_sample < 0) {
				// adjust all samples (and the baseline) up by -max_sample
				adjust = -max_sample;
			}
			if (adjust) {
				conn->average_delay_base -= adjust;
				conn->average_delay += adjust;
				prev_average_delay += adjust;
			}
//#endif

			// update the clock drift estimate
			// the unit is microseconds per 5 seconds
			// what we're doing is just calculating the average of the
			// difference between each slot. Since each slot is 5 seconds
			// and the timestamps unit are microseconds, we'll end up with
			// the average slope across our history. If there is a consistent
			// trend, it will show up in this value

			//int64 slope = 0;
			int32 drift = conn->average_delay - prev_average_delay;

			// clock_drift is a rolling average
			conn->clock_drift = (int64(conn->clock_drift) * 7 + drift) / 8;
			conn->clock_drift_raw = drift;
		}
	}

	// if our new delay base is less than our previous one
	// we should shift the other end's delay base in the other
	// direction in order to take the clock skew into account
	// This is commented out because it creates bad interactions
	// with our adjustment in the other direction. We don't really
	// need our estimates of the other peer to be very accurate
	// anyway. The problem with shifting here is that we're more
	// likely shift it back later because of a low latency. This
	// second shift back would cause us to shift our delay base
	// which then get's into a death spiral of shifting delay bases
/*	if (prev_delay_base != 0 &&
		wrapping_compare_less(conn->our_hist.delay_base, prev_delay_base)) {
		// never adjust more than 10 milliseconds
		if (prev_delay_base - conn->our_hist.delay_base <= 10000) {
			conn->their_hist.Shift(prev_delay_base - conn->our_hist.delay_base);
		}
	}
*/

	// if the delay estimate exceeds the RTT, adjust the base_delay to
	// compensate
	assert(min_rtt >= 0);
	if (int64(conn->our_hist.get_value()) > min_rtt) {
		conn->our_hist.shift((uint32)(conn->our_hist.get_value() - min_rtt));
	}

	// UTP_ON_DELAY_SAMPLE and UTP_ON_CONNECT wait for ack_packet() and
	// selective_ack(): utp_get_rtt() in them reads this ACK's sample
	int delay_sample_ms = -1;
	bool connected = false;

	// Snapshot the transmission boundary before any resend in response to this packet increments
	// next_send_nr, so every resend sent here sits above a cut triggered later in the same packet.
	const uint64 cut_send_nr = conn->next_send_nr;
	UTPSocket::DelayCredit credit;
	const size_t prev_peer_window = conn->max_window_user;

	// sanity check, the other end should never ack packets
	// past the point we've sent
	if (acks <= conn->cur_window_packets) {
		// Take the window only from a packet no older than the one it last came from, as TCP
		// does (RFC 9293, SND.WL1 and SND.WL2). A resent packet can carry the window from when
		// it was first sent: filling that much overflows the peer's receive buffer, and a peer
		// whose buffer is full of out-of-order data then has no room for the packet that fills
		// the hole, so neither side moves until the connection times out.
		//
		// An ACK-only packet is never resent, so its window is current whatever its seq_nr; only
		// its ack_nr tells it from an older one the network reordered. Taking it also moves
		// window_seq_nr back if a bogus data packet far ahead of the stream had pushed it there.
		const bool newer_ack = !wrapping_compare_less(pk_ack_nr, conn->window_ack_nr, ACK_NR_MASK);
		// A keepalive acks one packet less than the peer has (send_keep_alive()). Once the peer
		// has acked all we sent, it may be the only packet that tells us a window too small for
		// one packet has opened, and an older ACK one behind it can be larger only by the last
		// packet we sent. Take its window, but keep window_ack_nr.
		const bool keepalive = pk_flags == ST_STATE && !newer_ack
			&& conn->cur_window_packets == 0
			&& pk_ack_nr == ((conn->seq_nr - 2) & ACK_NR_MASK);
		// ACKs with the same ack_nr are not ordered by it: while the peer waits for a hole to
		// fill, its SACKs share one ack_nr and its window shrinks, and the network can swap two
		// of them. A packet's timestamp is when it was last sent, so skip an ACK-only packet a
		// little older than the packet the window came from (WINDOW_REORDER_USEC).
		const uint32 pk_usec = pf1->tv_usec;
		const bool reordered = pk_ack_nr == conn->window_ack_nr && pk_usec != conn->window_usec
			&& (uint32)(conn->window_usec - pk_usec) <= WINDOW_REORDER_USEC;
		const bool current = pk_flags == ST_STATE
			? (newer_ack && !reordered) || keepalive
			: !overtaken && !wrapping_compare_less(pk_seq_nr, conn->window_seq_nr, SEQ_NR_MASK)
				&& (pk_seq_nr != conn->window_seq_nr || newer_ack);
		if (current) {
			// The window probe is due this long after the window falls below a full packet. An ACK
			// of a packet puts it off whatever the window: ack_packet() below may raise the packet
			// size above it. A small window that repeats does not: a peer that sends it with data
			// of its own would hold ours for good.
			if (acks > 0 || pf1->windowsize == 0 || conn->max_window_user >= conn->get_packet_size())
				conn->zerowindow_time = conn->ctx->current_ms + WINDOW_PROBE_DELAY;
			conn->window_probes = 0;
			conn->max_window_user = pf1->windowsize;
			conn->window_seq_nr = pk_seq_nr;
			if (!keepalive)
				conn->window_ack_nr = pk_ack_nr;
			conn->window_usec = pk_usec;
		}

		// Respond to connect message
		// Switch to CONNECTED state.
		// If this is an ack and we're in still handshaking
		// transition over to the connected state.

		// Incoming connection completion: the peer's first DATA, or its FIN if it
		// closes before sending any. The SYN's source address may be spoofed, so the
		// FIN must ack our SYN-ACK; the check above lets through a few older ack_nr.
		if (conn->state == CS_SYN_RECV && (pk_flags == ST_DATA
			|| (pk_flags == ST_FIN && pk_ack_nr == ((conn->seq_nr - 1) & ACK_NR_MASK)))) {
			conn->state = CS_CONNECTED;
			conn->max_window = conn->initial_window();
			// it counted the SYN-ACKs resent
			conn->retransmit_count = 0;
			conn->timeout_resent = false;
			// clear the half-open timeout: the first packet written starts the retransmit timeout
			conn->rto_timeout = 0;
		}

		// Outgoing connection completion
		if (pk_flags == ST_STATE && conn->state == CS_SYN_SENT)	{
			conn->state = CS_CONNECTED;
			conn->max_window = conn->initial_window();
			connected = true;
		}

		// Update fast resend counter
		conn->skip_fast_resend_past(pk_ack_nr);

		#if UTP_DEBUG_LOGGING
		conn->log(UTP_LOG_DEBUG, "fast_resend_seq_nr:%u", conn->fast_resend_seq_nr);
		#endif

		for (int i = 0; i < acks; ++i) {
			int ack_status = conn->ack_packet(conn->seq_nr - conn->cur_window_packets, time, pf1->tv_usec, pf1->reply_micro, credit);
			// if ack_status is 0, the packet was acked.
			// if acl_stauts is 1, it means that the packet had already been acked
			// if it's 2, the packet has not been sent yet
			// We need to break this loop in the latter case. This could potentially
			// happen if we get an ack_nr that does not exceed what we have stuffed
			// into the outgoing buffer, but does exceed what we have sent
			if (ack_status == 2) {
				#ifdef _DEBUG
				OutgoingPacket* pkt = (OutgoingPacket*)conn->outbuf.get(conn->seq_nr - conn->cur_window_packets);
				assert(pkt->transmissions == 0);
				#endif

				break;
			}
			conn->cur_window_packets--;

			#if UTP_DEBUG_LOGGING
			conn->log(UTP_LOG_DEBUG, "decementing cur_window_packets:%u", conn->cur_window_packets);
			#endif

		}

		#ifdef _DEBUG
		if (conn->cur_window_packets == 0)
			assert(conn->cur_window == 0);
		#endif

		// packets in front of this may have been acked by a
		// selective ack (EACK). Keep decreasing the window packet size
		// until we hit a packet that is still waiting to be acked
		// in the send queue
		// this is especially likely to happen when the other end
		// has the EACK send bug older versions of uTP had
		while (conn->cur_window_packets > 0 && !conn->outbuf.get(conn->seq_nr - conn->cur_window_packets)) {
			conn->cur_window_packets--;

			#if UTP_DEBUG_LOGGING
			conn->log(UTP_LOG_DEBUG, "decementing cur_window_packets:%u", conn->cur_window_packets);
			#endif

		}

		#ifdef _DEBUG
		if (conn->cur_window_packets == 0)
			assert(conn->cur_window == 0);
		#endif

		// this invariant should always be true
		assert(conn->cur_window_packets == 0 || conn->outbuf.get(conn->seq_nr - conn->cur_window_packets));

		// flush Nagle
		if (conn->cur_window_packets == 1) {
			OutgoingPacket *pkt = (OutgoingPacket*)conn->outbuf.get(conn->seq_nr - 1);
			// do we still have quota?
			if (pkt->transmissions == 0) {
				conn->send_packet(pkt);
			}
		}

		// Fast timeout-retry. Only an ACK of a packet of the timed-out flight moves it on. A
		// duplicate ACK changes nothing here; let through, it would end the mode whenever
		// fast_resend_seq_nr has moved past the oldest packet.
		if (conn->fast_timeout && acks > 0) {

			#if UTP_DEBUG_LOGGING
			conn->log(UTP_LOG_DEBUG, "Fast timeout %u,%u,%u?", (uint)conn->cur_window, conn->seq_nr - conn->timeout_seq_nr, conn->timeout_seq_nr);
			#endif

			const uint16 oldest = (conn->seq_nr - conn->cur_window_packets) & ACK_NR_MASK;
			// Resend the oldest packet while it is the next one this mode resends. Once the
			// timeout's flight is acked, the mode ends.
			if (oldest == conn->fast_resend_seq_nr
				&& wrapping_compare_less(oldest, conn->timeout_seq_nr, ACK_NR_MASK)) {
				// Resend the oldest packet if the timeout marked it and nothing has resent it
				// since: the timeout itself resent the oldest, and flush_packets() resends the
				// rest of the flight as the window opens. A resend clears need_resend.
				// Only check_timeouts() marks packets, so new data sent after the timeout is
				// never resent here.
				// This moves fast_resend_seq_nr only past a packet it resends. If a resend by
				// flush_packets() is lost, three duplicate ACKs without a selective ACK must
				// still be able to resend the packet.
				OutgoingPacket *pkt = (OutgoingPacket*)conn->outbuf.get(oldest);
				if (pkt && pkt->transmissions > 0 && pkt->need_resend) {

					#if UTP_DEBUG_LOGGING
					conn->log(UTP_LOG_DEBUG, "Packet %u fast timeout-retry.", oldest);
					#endif

					++conn->_stats.fastrexmit;

					conn->fast_resend_seq_nr++;
					conn->send_packet(pkt);
				}
			} else {
				conn->fast_timeout = false;
			}
		}
	}

	// Process selective acknowledgent
	if (selack_ptr != NULL) {
		conn->selective_ack(pk_ack_nr + 2, selack_ptr, selack_ptr[-1], time, pf1->tv_usec, pf1->reply_micro, cut_send_nr, credit);
	}

	// Three duplicate ACKs: the oldest packet in flight is lost. It goes out
	// after selective_ack() (which clears duplicate_ack via send_packet() when
	// it resends oldest) and with the delay this ACK reported. Without a
	// selective ACK, fast_resend_seq_nr prevents resending oldest twice.
	// A lost MTU probe was counted as lost above; it is resent without
	// UTP_UDP_DONTFRAG, as every resend is, and the window is kept.
	if (conn->cur_window_packets > 0 && conn->duplicate_ack == DUPLICATE_ACKS_BEFORE_RESEND) {
		const uint oldest = (conn->seq_nr - conn->cur_window_packets) & ACK_NR_MASK;
		// counted above only once sent
		OutgoingPacket *pkt = (OutgoingPacket*)conn->outbuf.get(oldest);
		if (selack_ptr != NULL || ((oldest - conn->fast_resend_seq_nr) & ACK_NR_MASK) <= OUTGOING_BUFFER_MAX_SIZE) {
			conn->resend_lost(oldest, pkt, cut_send_nr);
		}
	}

	// The ACK reports on the packet after pk_ack_nr, and a selective ACK on as many more as
	// its mask has bits for (sack_reported_bits()). The peer adds a selective ACK to an ST_STATE
	// whenever it holds packets out of order; an older libutp stops once it has sent its FIN
	// (its send_ack() tests state < CS_GOT_FIN). So an ST_STATE without one, before the peer's FIN, reports
	// on every packet sent: none past pk_ack_nr has arrived. Other packets say nothing past
	// pk_ack_nr + 1. A FIN still on its way is missed: until it arrives, which takes the peer's
	// timeout if it was lost, RACK may resend the packets the peer holds, up to the halved window
	// at once. A reordered ST_STATE, older than an ACK already handled, tells nothing of what the
	// peer holds now.
	const bool current_ack = ((pk_ack_nr + 1) & ACK_NR_MASK)
		== ((conn->seq_nr - conn->cur_window_packets) & ACK_NR_MASK);
	const uint16 reported_end = selack_ptr != NULL ? pk_ack_nr + 2 + sack_reported_bits(selack_ptr[-1])
		: pk_flags == ST_STATE && !conn->got_fin && current_ack ? conn->seq_nr : pk_ack_nr + 2;
	conn->resend_lost_packets(reported_end, cut_send_nr);
	// A loss that this ACK showed halved the window for every packet the ACK covers.
	if (conn->loss_cut_send_nr >= cut_send_nr)
		credit = {};

	// only apply the congestion controller on acks
	// if we don't have a delay measurement, there's
	// no point in invoking the congestion control.
	// An ACK of only resent packets gives no round trip: cap the delay at the smoothed one,
	// or skip the update if there is no round trip yet.
	// After the loss checks above: an ACK that shows a loss cuts the window, not grows it.
	if (actual_delay != 0 && acked_bytes >= 1
		&& (min_rtt != std::numeric_limits<int64_t>::max() || conn->got_rtt))
		delay_sample_ms = conn->apply_ccontrol(acked_bytes, credit, prev_peer_window, actual_delay,
			min_rtt != std::numeric_limits<int64_t>::max() ? min_rtt : int64(conn->rtt_us));

	if (delay_sample_ms >= 0)
		utp_call_on_delay_sample(conn->ctx, conn, delay_sample_ms);
	// If the user has defined the ON_CONNECT callback, use that to
	// notify the user that the socket is now connected.  If ON_CONNECT
	// has not been defined, notify the user via ON_STATE_CHANGE.
	if (connected) {
		if (conn->ctx->callbacks[UTP_ON_CONNECT])
			utp_call_on_connect(conn->ctx, conn);
		else
			utp_call_on_state_change(conn->ctx, conn, UTP_STATE_CONNECT);
	}

	// this invariant should always be true
	assert(conn->cur_window_packets == 0 || conn->outbuf.get(conn->seq_nr - conn->cur_window_packets));

	#if UTP_DEBUG_LOGGING
	conn->log(UTP_LOG_DEBUG, "acks:%d acked_bytes:%u seq_nr:%u cur_window:%u cur_window_packets:%u ",
		acks, (uint)acked_bytes, conn->seq_nr, (uint)conn->cur_window, conn->cur_window_packets);
	#endif

	// The callbacks so far may have handed us other packets of this connection, or a copy of
	// this one, and so moved ack_nr.
	seqnr = conn->past_expected(pk_seq_nr);

	// An ACK or a window update can make room for queued packets or
	// retransmissions. flush_packets() skips packets already in flight.
	// The packets carry ack_nr: an in-order DATA or FIN packet moves it
	// below, so for one, flush once it has.
	// The writable callback comes after that flush: a write in it goes behind the resends.
	bool const moves_ack_nr = pk_flags != ST_STATE && seqnr == 0 && (conn->state == CS_CONNECTED
		|| conn->state == CS_CONNECTED_FULL || conn->state == CS_FIN_SENT);
	if (!moves_ack_nr) {
		if (conn->state != CS_DESTROY) conn->flush_packets();
		// In case the ack dropped the current window below the max_window size
		conn->notify_writable();
		// as above: both call back
		seqnr = conn->past_expected(pk_seq_nr);
	}

	if (pk_flags == ST_STATE) {
		// This is a state packet only.
		return 0;
	}

	// The connection is not in a state that can accept data?
	if (conn->state != CS_CONNECTED &&
		conn->state != CS_CONNECTED_FULL &&
		conn->state != CS_FIN_SENT) {
		return 0;
	}

	// A callback above handed us a copy of this packet.
	if (seqnr >= REORDER_BUFFER_MAX_SIZE) {
		++conn->_stats.nduprecv;
		conn->schedule_ack();
		return 0;
	}

	// Is this a finalize packet?
	if (pk_flags == ST_FIN && !conn->got_fin) {

		#if UTP_DEBUG_LOGGING
		conn->log(UTP_LOG_DEBUG, "Got FIN eof_pkt:%u", pk_seq_nr);
		#endif

		conn->got_fin = true;
		conn->eof_pkt = pk_seq_nr;
		// Discard any packets already buffered past eof_pkt so they neither
		// occupy reorder_bytes nor appear in selective ACKs before ack_nr
		// reaches eof_pkt.
		conn->drop_reorder_past_eof();
	}

	// Getting an in-order packet?
	if (seqnr == 0) {
		size_t count = packet_end - data;
		if (count > 0 && conn->state != CS_FIN_SENT) {

			#if UTP_DEBUG_LOGGING
			conn->log(UTP_LOG_DEBUG, "Got Data len:%u (rb:%u)", (uint)count, (uint)utp_call_get_read_buffer_size(conn->ctx, conn));
			#endif

			// Post bytes to the upper layer
			conn->deliver_payload(data, count);
		}
		conn->ack_nr++;

		// Check if the next packet has been received too, but waiting
		// in the reorder buffer.
		for (;;) {

			if (conn->got_fin && conn->eof_pkt == conn->ack_nr) {
				// Nothing past eof_pkt is delivered. The FIN dropped what was held past
				// it, and later out-of-order packets are rejected, so only a callback
				// that re-entered utp_process_udp() can have left an entry.
				conn->clear_reorder_buffer();

				// on_read may have closed or aborted the connection: then no EOF follows
				if (conn->state == CS_CONNECTED || conn->state == CS_CONNECTED_FULL) {
					conn->state = CS_GOT_FIN;
					conn->rto_timeout = conn->ctx->current_ms + std::min<uint>(conn->rto * 3, 60);


					#if UTP_DEBUG_LOGGING
					conn->log(UTP_LOG_DEBUG, "Posting EOF");
					#endif

					utp_call_on_state_change(conn->ctx, conn, UTP_STATE_EOF);
				}

				// if the other end wants to close, ack, at the time after
				// the callbacks above (delay sample, read, EOF)
				utp_update_clock(conn->ctx, conn);
				conn->send_ack();
			}

			// Quick get-out in case there is nothing to reorder
			if (conn->reorder_count == 0)
				break;

			// Check if there are additional buffers in the reorder buffers
			// that need delivery.
			byte *const pp = (byte*)conn->take_reorder_entry(conn->ack_nr + 1);
			if (pp == NULL)
				break;
			count = *(uint*)pp;
			if (count > 0 && conn->state != CS_FIN_SENT) {
				// Pass the bytes to the upper layer
				conn->deliver_payload(pp + sizeof(uint), count);
			}
			conn->ack_nr++;

			// Free the element from the reorder buffer
			free_inbuf_entry(pp);
		}

		// a packet flush_packets() sends carries the ACK (send_packet())
		conn->schedule_ack();
		// on_read and on_state_change above may have closed the socket
		if (conn->state != CS_DESTROY) conn->flush_packets();
		conn->notify_writable();
	} else {
		// Getting an out of order packet.
		// The packet needs to be remembered and rearranged later.

		// if we have received a FIN packet, and the EOF-sequence number
		// is lower than the sequence number of the packet we just received
		// something is wrong.
		if (conn->got_fin && wrapping_compare_less(conn->eof_pkt, pk_seq_nr, SEQ_NR_MASK)) {

			#if UTP_DEBUG_LOGGING
			conn->log(UTP_LOG_DEBUG, "Got an invalid packet sequence number, past EOF "
				"reorder_count:%u len:%u (rb:%u)",
				conn->reorder_count, (uint)(packet_end - data), (uint)utp_call_get_read_buffer_size(conn->ctx, conn));
			#endif
			return 0;
		}

		// we need to grow the circle buffer before we
		// check if the packet is already in here, so that
		// we don't end up looking at an older packet (since
		// the indices wraps around).
		// The peer sets seqnr: the REORDER_BUFFER_MAX_SIZE check above limits the growth.
		conn->inbuf.ensure_size(pk_seq_nr + 1, seqnr + 1);

		// Has this packet already been received? (i.e. a duplicate)
		// If that is the case, just discard it.
		if (conn->inbuf.get(pk_seq_nr) != NULL) {
			++conn->_stats.nduprecv;

			return 0;
		}

		// In CS_FIN_SENT nothing more is read, so track only the sequence number.
		const size_t held = conn->state == CS_FIN_SENT ? 0 : (size_t)(packet_end - data);

		// Drop a payload past the cap without SACKing it, so the peer resends it.
		if (held > 0 && conn->reorder_bytes + held > conn->reorder_cap()) {

			#if UTP_DEBUG_LOGGING
			conn->log(UTP_LOG_DEBUG, "Got out of order data past reorder buffer cap "
				"reorder_count:%u reorder_bytes:%u len:%u", conn->reorder_count,
				(uint)conn->reorder_bytes, (uint)held);
			#endif
			conn->schedule_ack();
			return 0;
		}

		// Allocate memory to fit the packet that needs to re-ordered, or store
		// the empty sentinel when no payload bytes need to be kept.
		void *mem = &reorder_empty_marker;
		if (held > 0) {
			byte *const buf = (byte*)malloc(held + sizeof(uint));
			if (buf == NULL) {
				conn->schedule_ack();
				return 0;
			}
			*(uint*)buf = (uint)held;
			memcpy(buf + sizeof(uint), data, held);
			mem = buf;
		}

		// Insert into reorder buffer and increment the count
		// of # of packets to be reordered.
		// we add one to seqnr in order to leave the last
		// entry empty, that way the assert in send_state
		// is valid. we have to add one to seqnr too, in order
		// to make the circular buffer grow around the correct
		// point (which is conn->ack_nr + 1).
		assert(conn->inbuf.get(pk_seq_nr) == NULL);
		assert((pk_seq_nr & conn->inbuf.mask) != ((conn->ack_nr+1) & conn->inbuf.mask));
		conn->inbuf.put(pk_seq_nr, mem);
		conn->reorder_count++;
		conn->reorder_bytes += held;

		#if UTP_DEBUG_LOGGING
		conn->log(UTP_LOG_DEBUG, "Got out of order data reorder_count:%u len:%u (rb:%u)",
			conn->reorder_count, (uint)held, (uint)utp_call_get_read_buffer_size(conn->ctx, conn));
		#endif

		conn->schedule_ack();
	}

	return (size_t)(packet_end - data);
}

inline byte UTP_Version(PacketFormatV1 const* pf)
{
	// Any extension type is valid: BEP 29 lets receivers skip the ones they do not know.
	return (pf->type() < ST_NUM_STATES ? pf->version() : 0);
}

void *UTPSocket::take_reorder_entry(const size_t seq) noexcept
{
	void *const entry = inbuf.get(seq);
	if (entry == NULL)
		return NULL;
	inbuf.put(seq, NULL);
	assert(reorder_count > 0);
	reorder_count--;
	const uint count = *(const uint*)entry;
	assert(reorder_bytes >= count);
	reorder_bytes -= count;
	return entry;
}

void UTPSocket::drop_reorder_payload() noexcept
{
	for (size_t i = 0; i <= inbuf.mask && reorder_bytes > 0; i++) {
		void *const entry = inbuf.elements[i];
		if (entry == NULL)
			continue;
		const uint count = *(const uint*)entry;
		assert(reorder_bytes >= count);
		reorder_bytes -= count;
		inbuf.elements[i] = &reorder_empty_marker;
		free_inbuf_entry(entry);
	}
	assert(reorder_bytes == 0);
}

void UTPSocket::clear_reorder_buffer() noexcept
{
	drop_reorder_payload();
	zeromem(inbuf.elements, inbuf.size());
	reorder_count = 0;
}

void UTPSocket::drop_reorder_past_eof() noexcept
{
	// Entries are held less than inbuf.mask past ack_nr + 1. Measured from ack_nr now, not
	// from when the FIN was parsed: callbacks since then may have moved it.
	for (size_t i = (eof_pkt - ack_nr) & SEQ_NR_MASK; i < inbuf.mask && reorder_count > 0; i++)
		free_inbuf_entry(take_reorder_entry(ack_nr + 1 + i));
}

void UTPSocket::deliver_payload(const byte *const data, const size_t len)
{
	reading = true;
	utp_call_on_read(ctx, this, data, len);
	reading = false;
}

UTPSocket::~UTPSocket()
{
	#if UTP_DEBUG_LOGGING
	log(UTP_LOG_DEBUG, "Killing socket");
	#endif

	utp_call_on_state_change(ctx, this, UTP_STATE_DESTROYING);

	if (ctx->last_utp_socket == this) {
		ctx->last_utp_socket = NULL;
	}

	// remove the socket from ack_sockets if it was there also
	removeSocketFromAckList(this);

	// Free all memory occupied by the socket object.
	drop_reorder_payload();
	for (size_t i = 0; i <= outbuf.mask; i++) {
		free_packet(ctx, (OutgoingPacket*)outbuf.elements[i]);
	}
	// TODO: The circular buffer should have a destructor
	free(inbuf.elements);
	free(outbuf.elements);
}

void utp_socket_delete(UTPSocket* sock) {
	delete sock;
}

void utp_initialize_socket(	utp_socket *conn,
							const struct sockaddr *addr,
							socklen_t addrlen,
							bool need_seed_gen,
							uint16 conn_seed,
							uint16 conn_id_recv,
							uint16 conn_id_send)
{
	const auto psaddr = PackedSockAddr((const SOCKADDR_STORAGE*)addr, addrlen);

	if (need_seed_gen) {
		do {
			conn_seed = utp_call_get_random(conn->ctx, conn);
		} while (conn->ctx->utp_sockets.contains(UTPSocketKey{ psaddr, conn_seed }));

		conn_id_recv += conn_seed;
		conn_id_send += conn_seed;
	}

	conn->state					= CS_IDLE;
	conn->conn_seed				= conn_seed;
	conn->conn_id_recv			= conn_id_recv;
	conn->conn_id_send			= conn_id_send;
	conn->peer_sockaddr_len		= psaddr.to_sockaddr(&conn->peer_sockaddr);
	conn->addr					= psaddr;

	// BEP 29 starts an outgoing connection at seq_nr 1. if you need compatibility with 1.8.1,
	// draw 1 here when connecting, so the two cursors below start there too. it increases
	// attackability though.
	conn->seq_nr				= utp_call_get_random(conn->ctx, conn);
	conn->fast_resend_seq_nr	= conn->seq_nr;
	conn->flush_from			= conn->seq_nr;

	utp_update_clock(conn->ctx, NULL);
	conn->last_got_packet		= conn->ctx->current_ms;
	conn->last_sent_packet		= conn->ctx->current_ms;
	conn->last_measured_delay	= conn->ctx->current_ms + 0x70000000;
	conn->average_sample_time	= conn->ctx->current_ms + 5000;
	conn->last_rwin_decay		= conn->ctx->current_ms - MAX_WINDOW_DECAY;

	conn->our_hist.clear(conn->ctx->current_ms);
	conn->their_hist.clear(conn->ctx->current_ms);
	conn->rtt_hist.clear(conn->ctx->current_ms);

	// Packets start at the family's floor, the search closed. The first
	// packet send_packet() sends starts it (mtu_discover_time 0), and only
	// then asks UTP_GET_UDP_MTU: at our SYN, or at the first data an accepted
	// connection sends. utp_route_udp_mtu() opens a socket; a connection that
	// never sends, a spoofed SYN among them, need not pay for one.
	conn->mtu_floor = conn->mtu_ceiling = conn->mtu_last = conn->mtu_family_floor();
	conn->mtu_discover_time = 0;

	conn->ctx->utp_sockets.add(UTPSocketKey{ psaddr, conn->conn_id_recv }, conn);

	// we need to fit one packet in the window when we start the connection
	conn->max_window = conn->get_packet_size();

	#if UTP_DEBUG_LOGGING
	conn->log(UTP_LOG_DEBUG, "UTP socket initialized");
	#endif
}

utp_socket*	utp_create_socket(utp_context *ctx)
{
	assert(ctx);
	if (!ctx) return NULL;

	UTPSocket *conn = new UTPSocket; // TODO: UTPSocket should have a constructor

	conn->state					= CS_UNINITIALIZED;
	conn->ctx					= ctx;
	conn->userdata				= NULL;
	conn->reorder_count			= 0;
	conn->reorder_bytes			= 0;
	conn->duplicate_ack			= 0;
	conn->timeout_seq_nr		= 0;
	// Not 0: utp_read_drained() takes that for a closed window, and sends an ACK at once.
	conn->last_rcv_win			= ctx->opt_rcvbuf;
	conn->got_fin				= false;
	conn->icmp_soft				= false;
	conn->icmp_error			= -1;
	conn->fast_timeout			= false;
	conn->probe_sent			= false;
	conn->timeout_resent		= false;
	conn->timeout_undo_pending	= false;
	conn->peer_sent_sack		= false;
	conn->last_acked			= 0;
	conn->latest_acked_send_time	= 0;
	conn->next_send_nr			= 0;
	conn->loss_cut_send_nr		= 0;
	conn->loss_halving_send_nr	= 0;
	conn->loss_keep_ratio		= 1;
	conn->probe_lost_send_nr	= 0;
	conn->probe_lost_window		= 0;
	conn->undo_max_window		= 0;
	conn->undo_slow_start		= false;
	conn->undo_ssthresh			= 0;
	conn->undo_loss_cuts		= 0;
	conn->undo_loss_cut_bytes	= 0;
	conn->undo_loss_cut_send_nr	= 0;
	conn->undo_first_resend		= 0;
	conn->rtt_us				= 0;
	conn->rtt_var_us			= 0;
	conn->got_rtt				= false;
	conn->retransmit_timeout	= 0;
	conn->rto_timeout			= 0;
	conn->zerowindow_time		= 0;
	conn->window_probes			= 0;
	conn->average_delay			= 0;
	conn->current_delay_samples	= 0;
	conn->cur_window			= 0;
	conn->delay_decrease_fraction = 0;
	conn->delay_increase_fraction = 0;
	conn->eof_pkt				= 0;
	conn->last_maxed_out_window	= 0;
	conn->mtu_probe				= NULL;
	conn->mtu_probe_losses		= 0;
	conn->mtu_probe_losses_size	= 0;
	conn->mtu_lost_seq			= 0;
	conn->mtu_ceiling_probed	= false;
	conn->mtu_ceiling_reported	= false;
	conn->mtu_grid_search		= false;
	conn->mtu_last				= 0;
	conn->mtu_floor				= 0;
	conn->mtu_ceiling			= 0;
	conn->current_delay_sum		= 0;
	conn->average_delay_base	= 0;
	conn->retransmit_count		= 0;
	conn->rto					= 3000;
	conn->seq_nr				= 1;
	conn->ack_nr				= 0;
	conn->reading				= false;
	conn->max_window_user		= 255 * PACKET_SIZE;
	conn->window_seq_nr			= 0;
	conn->window_ack_nr			= 0;
	conn->window_usec			= 0;
	conn->cur_window_packets	= 0;
	conn->flush_from			= conn->seq_nr;
	conn->write_offset			= 0;
	conn->write_ref				= false;
	conn->fast_resend_seq_nr	= conn->seq_nr;
	conn->target_delay			= ctx->target_delay;
	conn->reply_micro			= 0;
	conn->opt_sndbuf			= ctx->opt_sndbuf;
	conn->opt_rcvbuf			= ctx->opt_rcvbuf;
	conn->slow_start			= true;
	conn->ssthresh				= conn->opt_sndbuf;
	conn->inflight_peak			= 0;
	conn->inflight_peak_ms		= 0;
	conn->clock_drift			= 0;
	conn->clock_drift_raw		= 0;
	conn->outbuf.mask			= 15;
	conn->inbuf.mask			= 15;
	conn->outbuf.elements		= (void**)calloc(16, sizeof(void*));
	conn->inbuf.elements		= (void**)calloc(16, sizeof(void*));
	conn->ida					= -1;	// set the index of every new socket in ack_sockets to
										// -1, which also means it is not in ack_sockets yet

	memset(conn->extensions, 0, sizeof(conn->extensions));

	memset(&conn->_stats, 0, sizeof(utp_socket_stats));
	conn->send_limit			= UTPSocket::SEND_LIMIT_NONE;
	conn->send_limit_ms			= 0;

	return conn;
}

int utp_context_set_option(utp_context *ctx, int opt, int val)
{
	assert(ctx);
	if (!ctx) return -1;

	switch (opt) {
    	case UTP_LOG_NORMAL:
			ctx->log_normal = val ? true : false;
			return 0;

    	case UTP_LOG_MTU:
			ctx->log_mtu = val ? true : false;
			return 0;

    	case UTP_LOG_DEBUG:
			ctx->log_debug = val ? true : false;
			return 0;

    	case UTP_TARGET_DELAY:
			ctx->target_delay = val;
			return 0;

		case UTP_SNDBUF:
			assert(val >= 1);
			ctx->opt_sndbuf = val;
			return 0;

		case UTP_RCVBUF:
			assert(val >= 1);
			ctx->opt_rcvbuf = val;
			return 0;
	}
	return -1;
}

int utp_context_get_option(utp_context *ctx, int opt)
{
	assert(ctx);
	if (!ctx) return -1;

	switch (opt) {
    	case UTP_LOG_NORMAL:	return ctx->log_normal ? 1 : 0;
    	case UTP_LOG_MTU:		return ctx->log_mtu    ? 1 : 0;
    	case UTP_LOG_DEBUG:		return ctx->log_debug  ? 1 : 0;
    	case UTP_TARGET_DELAY:	return ctx->target_delay;
		case UTP_SNDBUF:		return ctx->opt_sndbuf;
		case UTP_RCVBUF:		return ctx->opt_rcvbuf;
	}
	return -1;
}


int utp_setsockopt(UTPSocket* conn, int opt, int val)
{
	assert(conn);
	if (!conn) return -1;

	switch (opt) {

	case UTP_SNDBUF:
		assert(val >= 1);
		conn->opt_sndbuf = val;
		return 0;

	case UTP_RCVBUF:
		assert(val >= 1);
		conn->opt_rcvbuf = val;
		return 0;

	case UTP_TARGET_DELAY:
		conn->target_delay = val;
		return 0;

	case UTP_ICMP_SOFT:
		conn->icmp_soft = val ? true : false;
		return 0;

	case UTP_WRITE_REF:
		// every byte of the stream is written the same way
		if (conn->write_offset != 0) return -1;
		conn->write_ref = val != 0;
		return 0;
	}

	return -1;
}

int utp_getsockopt(UTPSocket* conn, int opt)
{
	assert(conn);
	if (!conn) return -1;

	switch (opt) {
		case UTP_SNDBUF:		return conn->opt_sndbuf;
		case UTP_RCVBUF:		return conn->opt_rcvbuf;
		case UTP_TARGET_DELAY:	return conn->target_delay;
		case UTP_ICMP_SOFT:		return conn->icmp_soft ? 1 : 0;
		case UTP_WRITE_REF:		return conn->write_ref;
	}

	return -1;
}

// Try to connect to a specified host.
int utp_connect(utp_socket *conn, const struct sockaddr *to, socklen_t tolen)
{
	assert(conn);
	if (!conn) return -1;

	assert(conn->state == CS_UNINITIALIZED);
	if (conn->state != CS_UNINITIALIZED) {
		conn->state = CS_DESTROY;
		return -1;
	}

	utp_initialize_socket(conn, to, tolen, true, 0, 0, 1);

	assert(conn->cur_window_packets == 0);
	assert(conn->outbuf.get(conn->seq_nr) == NULL);
	assert(sizeof(PacketFormatV1) == 20);

	conn->state = CS_SYN_SENT;

	// Create and send a connect message

	// used in parse_log.py
	conn->log(UTP_LOG_NORMAL, "UTP_Connect conn_seed:%u packet_size:%u (B) "
			"target_delay:%u (ms) delay_history:%u "
			"delay_base_history:%u (minutes)",
			conn->conn_seed, PACKET_SIZE, (uint)(conn->target_delay / 1000),
			CUR_DELAY_SIZE, DELAY_BASE_HISTORY);

	// Setup initial timeout timer.
	conn->retransmit_timeout = 3000;
	conn->ctx->current_ms = utp_socket_milliseconds(conn->ctx, conn);
	conn->rto_timeout = conn->ctx->current_ms + conn->retransmit_timeout;
	conn->last_rcv_win = conn->get_rcv_window();

	// Create the connect packet.
	const size_t header_size = sizeof(PacketFormatV1);

	OutgoingPacket *pkt = alloc_packet(conn->ctx, header_size);
	PacketFormatV1* p1 = (PacketFormatV1*)pkt->data;

	memset(p1, 0, header_size);
	// SYN packets are special, and have the receive ID in the connid field,
	// instead of conn_id_send.
	p1->set_version_and_type(1, ST_SYN);
	p1->ext = 0;
	p1->connid = conn->conn_id_recv;
	p1->windowsize = (uint32)conn->last_rcv_win;
	p1->seq_nr = conn->seq_nr;
	pkt->send_nr = 0;
	pkt->sent_window = 0;
	pkt->transmissions = 0;
	pkt->sacked_after = 0;
	pkt->missing_reported = false;
	pkt->last_send_reported_missing = false;
	pkt->lost_for_size = false;
	pkt->timed_out = false;
	pkt->probe_size = 0;
	pkt->length = header_size;
	pkt->payload = 0;
	pkt->padding = 0;
	pkt->by_ref = false;
	pkt->offset = 0;

	/*
	#if UTP_DEBUG_LOGGING
	conn->log(UTP_LOG_DEBUG, "Sending connect %s [%u].",
			addrfmt(conn->addr, addrbuf), conn_seed);
	#endif
	*/

	// Remember the message in the outgoing queue.
	conn->outbuf.ensure_size(conn->seq_nr, conn->cur_window_packets);
	conn->outbuf.put(conn->seq_nr, pkt);
	conn->seq_nr++;
	conn->cur_window_packets++;

	#if UTP_DEBUG_LOGGING
	conn->log(UTP_LOG_DEBUG, "incrementing cur_window_packets:%u", conn->cur_window_packets);
	#endif

	conn->send_packet(pkt);
	return 0;
}

// id is either our recv id or our send id
// if it's our send id, and we initiated the connection, our recv id is id + 1
// if it's our send id, and we did not initiate the connection, our recv id is id - 1
// we have to check every case
UTPSocket* LookupAdjacent(utp_context *ctx, PackedSockAddr const& addr, uint32 const id) {
	auto key = UTPSocketKey{ addr, id };
	if (auto* conn = ctx->utp_sockets.lookup(key); conn != nullptr)
		return conn;

	key.recv_id = id + 1;
	if (auto* conn = ctx->utp_sockets.lookup(key); conn != nullptr && conn->conn_id_send == id)
		return conn;

	key.recv_id = id - 1;
	if (auto* conn = ctx->utp_sockets.lookup(key); conn != nullptr && conn->conn_id_send == id)
		return conn;

	return nullptr;
}


// Returns 1 if the UDP payload was recognized as a UTP packet, or 0 if it was not
int utp_process_udp(utp_context *ctx, const byte *buffer, size_t len, const struct sockaddr *to, socklen_t tolen)
{
	return utp_process_udp_received(ctx, buffer, len, to, tolen, 0);
}

int utp_process_udp_received(utp_context *ctx, const byte *buffer, size_t len, const struct sockaddr *to, socklen_t tolen, uint64 received_us)
{
	assert(ctx);
	if (!ctx) return 0;

	assert(buffer);
	if (!buffer) return 0;

	assert(to);
	if (!to) return 0;

	const PackedSockAddr addr((const SOCKADDR_STORAGE*)to, tolen);

	if (len < sizeof(PacketFormatV1)) {
		#if UTP_DEBUG_LOGGING
		ctx->log(UTP_LOG_DEBUG, NULL, "recv %s len:%u too small", addrfmt(addr, addrbuf), (uint)len);
		#endif
		return 0;
	}

	const PacketFormatV1 *pf1 = (PacketFormatV1*)buffer;
	const byte version = UTP_Version(pf1);
	const uint32 id = uint32(pf1->connid);

	if (version != 1) {
		#if UTP_DEBUG_LOGGING
		ctx->log(UTP_LOG_DEBUG, NULL, "recv %s len:%u version:%u unsupported version", addrfmt(addr, addrbuf), (uint)len, version);
		#endif

		return 0;
	}

	if (parse_extensions(buffer, len) == nullptr) {
		#if UTP_DEBUG_LOGGING
		ctx->log(UTP_LOG_DEBUG, NULL, "recv %s len:%u invalid extension chain", addrfmt(addr, addrbuf), (uint)len);
		#endif

		return 0;
	}

	#if UTP_DEBUG_LOGGING
	ctx->log(UTP_LOG_DEBUG, NULL, "recv %s len:%u id:%u", addrfmt(addr, addrbuf), (uint)len, id);
	ctx->log(UTP_LOG_DEBUG, NULL, "recv id:%u seq_nr:%u ack_nr:%u", id, (uint)pf1->seq_nr, (uint)pf1->ack_nr);
	#endif

	const byte flags = pf1->type();

	if (flags == ST_RESET) {
		if (auto* conn = LookupAdjacent(ctx, addr, id); conn != nullptr) {
			#if UTP_DEBUG_LOGGING
			ctx->log(UTP_LOG_DEBUG, NULL, "recv RST for existing connection");
			#endif

			utp_call_on_overhead_statistics(conn->ctx, conn, false, len + conn->get_udp_overhead(), close_overhead);
			conn->abort_connection((conn->state == CS_SYN_SENT) ? UTP_ECONNREFUSED : UTP_ECONNRESET);
		}
		else {
			#if UTP_DEBUG_LOGGING
			ctx->log(UTP_LOG_DEBUG, NULL, "recv RST for unknown connection");
			#endif
		}
		return 1;
	}
	else if (flags != ST_SYN) {
		UTPSocket* conn = NULL;

		if (ctx->last_utp_socket && ctx->last_utp_socket->addr == addr && ctx->last_utp_socket->conn_id_recv == id) {
			conn = ctx->last_utp_socket;
		} else if (auto* lookup = ctx->utp_sockets.lookup(UTPSocketKey{ addr, id }); lookup != nullptr) {
			conn = ctx->last_utp_socket = lookup;
		}

		if (conn) {

			#if UTP_DEBUG_LOGGING
			ctx->log(UTP_LOG_DEBUG, NULL, "recv processing");
			#endif

			const size_t read = utp_process_incoming(conn, buffer, len, false, received_us);
			utp_call_on_overhead_statistics(conn->ctx, conn, false, (len - read) + conn->get_udp_overhead(), header_overhead);
			return 1;
		}
	}

	// We have not found a matching utp_socket, and this isn't a SYN.  Reject it.
	const uint32 seq_nr = pf1->seq_nr;
	if (flags != ST_SYN) {
		utp_update_clock(ctx, NULL);

		for (auto& info : ctx->rst_info) {
			if ((info.connid == id) && (info.addr == addr) && (info.ack_nr == seq_nr)) {
				info.timestamp = ctx->current_ms;

				#if UTP_DEBUG_LOGGING
				ctx->log(UTP_LOG_DEBUG, NULL, "recv not sending RST to non-SYN (stored)");
				#endif

				return 1;
			}
		}

		if (ctx->rst_info.size() > RST_INFO_LIMIT) {

			#if UTP_DEBUG_LOGGING
			ctx->log(UTP_LOG_DEBUG, NULL, "recv not sending RST to non-SYN (limit at %tu stored)", std::size(ctx->rst_info));
			#endif

			return 1;
		}

		#if UTP_DEBUG_LOGGING
		ctx->log(UTP_LOG_DEBUG, NULL, "recv send RST to non-SYN (%tu stored)", std::size(ctx->rst_info));
		#endif

		ctx->rst_info.emplace_back(addr, id, seq_nr, ctx->current_ms);

		UTPSocket::send_rst(ctx, addr, id, seq_nr, utp_call_get_random(ctx, NULL));
		return 1;
	}

	// Like a SYN of another version or type, one whose extension chain is broken is not uTP:
	// it opens no connection and gets no answer.
	if (parse_extensions(buffer, len) == nullptr) {
		#if UTP_DEBUG_LOGGING
		ctx->log(UTP_LOG_DEBUG, NULL, "recv %s SYN with an invalid extension chain", addrfmt(addr, addrbuf));
		#endif
		return 0;
	}

	if (auto* const conn = ctx->utp_sockets.lookup(UTPSocketKey{ addr, id + 1 }); conn != nullptr) {
		// The SYN we accepted, resent: our SYN-ACK was lost. The accept below
		// set ack_nr to its seq_nr, and only the peer's DATA or FIN, which moves us
		// to CS_CONNECTED, advances it. Answer it at most 4 times, the limit
		// check_timeouts() puts on consecutive sends of a packet.
		if (conn->state == CS_SYN_RECV && conn->ack_nr == seq_nr && conn->retransmit_count < 4) {

			#if UTP_DEBUG_LOGGING
			ctx->log(UTP_LOG_DEBUG, NULL, "recv repeated SYN, resend connect ACK");
			#endif

			const size_t read = utp_process_incoming(conn, buffer, len, true, received_us);
			utp_call_on_overhead_statistics(conn->ctx, conn, false, (len - read) + conn->get_udp_overhead(), header_overhead);
			++conn->retransmit_count;
			conn->rto_timeout = ctx->current_ms + SYN_RECV_TIMEOUT;
			conn->send_ack();
			return 1;
		}

		#if UTP_DEBUG_LOGGING
		ctx->log(UTP_LOG_DEBUG, NULL, "rejected incoming connection, connection already exists");
		#endif

		return 1;
	}

	if (ctx->callbacks[UTP_ON_ACCEPT]) {

		#if UTP_DEBUG_LOGGING
		ctx->log(UTP_LOG_DEBUG, NULL, "Incoming connection from %s", addrfmt(addr, addrbuf));
		#endif

		if (ctx->utp_sockets.size() > 3000) {

			#if UTP_DEBUG_LOGGING
			ctx->log(UTP_LOG_DEBUG, NULL, "rejected incoming connection, too many uTP sockets %tu", std::size(ctx->utp_sockets));
			#endif

			return 1;
		}
		// true means yes, block connection.  false means no, don't block.
		if (utp_call_on_firewall(ctx, to, tolen)) {

			#if UTP_DEBUG_LOGGING
			ctx->log(UTP_LOG_DEBUG, NULL, "rejected incoming connection, firewall callback returned true");
			#endif

			return 1;
		}

		// Create a new UTP socket to handle this new connection
		UTPSocket *conn = utp_create_socket(ctx);
		utp_initialize_socket(conn, to, tolen, false, id, id+1, id);
		conn->ack_nr = seq_nr;
		conn->window_seq_nr = seq_nr;
		conn->window_ack_nr = (conn->seq_nr - 1) & ACK_NR_MASK;
		conn->window_usec = pf1->tv_usec;
		conn->state = CS_SYN_RECV;

		const size_t read = utp_process_incoming(conn, buffer, len, true, received_us);
		conn->rto_timeout = ctx->current_ms + SYN_RECV_TIMEOUT;

		// Before the SYN-ACK: the application may report an ICMP error, or hand us the peer's
		// answer, from UTP_SENDTO. The callbacks for those need a socket it was given.
		utp_call_on_accept(ctx, conn, to, tolen);

		// we report overhead after on_accept(), because the callbacks are setup now
		utp_call_on_overhead_statistics(conn->ctx, conn, false, (len - read) + conn->get_udp_overhead(), header_overhead); // SYN

		#if UTP_DEBUG_LOGGING
		ctx->log(UTP_LOG_DEBUG, NULL, "recv send connect ACK");
		#endif

		// stamp it with the time after the callbacks above
		utp_update_clock(ctx, conn);
		conn->send_ack();
	}
	else {

		#if UTP_DEBUG_LOGGING
		ctx->log(UTP_LOG_DEBUG, NULL, "rejected incoming connection, UTP_ON_ACCEPT callback not set");
		#endif

	}

	return 1;
}

// Called by the utp_process_icmp*() functions below
static UTPSocket* parse_icmp_payload(utp_context *ctx, const byte *buffer, size_t len, const struct sockaddr *to, socklen_t tolen)
{
	assert(ctx);
	if (!ctx) return NULL;

	assert(buffer);
	if (!buffer) return NULL;

	assert(to);
	if (!to) return NULL;

	const PackedSockAddr addr((const SOCKADDR_STORAGE*)to, tolen);

	// ICMP packets are only required to quote the first 8 bytes of the layer4
	// payload.  The UDP payload is 8 bytes, and the UTP header is another 20
	// bytes.  So, in order to find the entire UTP header, we need the ICMP
	// packet to quote 28 bytes.
	if (len < sizeof(PacketFormatV1)) {
		#if UTP_DEBUG_LOGGING
		ctx->log(UTP_LOG_DEBUG, NULL, "Ignoring ICMP from %s: runt length %u",
			addrfmt(addr, addrbuf), (uint)len);
		#endif
		return NULL;
	}

	const PacketFormatV1 *pf = (PacketFormatV1*)buffer;
	const byte version = UTP_Version(pf);
	const uint32 id = uint32(pf->connid);

	// ICMP quotes a packet we sent, and libutp never sends an extension type above UTP_EXT_BITS.
	if (version != 1 || pf->ext > UTP_EXT_BITS) {
		#if UTP_DEBUG_LOGGING
		ctx->log(UTP_LOG_DEBUG, NULL, "Ignoring ICMP from %s: not UTP version 1", addrfmt(addr, addrbuf));
		#endif
		return NULL;
	}

	if (auto* const conn = LookupAdjacent(ctx, addr, id); conn != nullptr)
		return conn;

	#if UTP_DEBUG_LOGGING
	ctx->log(UTP_LOG_DEBUG, NULL, "Ignoring ICMP from %s: No matching connection found for id %u", addrfmt(addr, addrbuf), id);
	#endif
	return NULL;
}

// Should be called when an ICMP Type 3, Code 4 packet (fragmentation needed) is received, to adjust the MTU
//
// Returns 1 if the UDP payload (delivered in the ICMP packet) was recognized as a UTP packet, or 0 if it was not
//
// @ctx: utp_context
// @buf: Contents of the original UDP payload, which the ICMP packet quoted.  *Not* the ICMP packet itself.
// @len: buffer length
// @to: destination address of the original UDP pakcet
// @tolen: address length
// @next_hop_mtu: the next hop's MTU as the ICMP or ICMPv6 message reports it: an IP datagram size,
//                 headers included (sock_extended_err.ee_info on Linux), not a UDP payload size
static int icmp_too_big(UTPSocket *conn, const byte *buffer, uint32 next_hop_mtu);

int utp_process_icmp_fragmentation(utp_context *ctx, const byte* buffer, size_t len, const struct sockaddr *to, socklen_t tolen, uint16 next_hop_mtu)
{
	UTPSocket* conn = parse_icmp_payload(ctx, buffer, len, to, tolen);
	if (!conn) return 0;
	return icmp_too_big(conn, buffer, next_hop_mtu);
}

// utp_process_icmp_fragmentation() on the connection `buffer` quotes; an
// ICMPv6 next-hop MTU has 32 bits
static int icmp_too_big(UTPSocket *conn, const byte *buffer, uint32 next_hop_mtu)
{
	utp_update_clock(conn->ctx, conn);
	++conn->_stats.icmp_too_big;
	// No packet of ours has started the search yet (utp_initialize_socket()),
	// so none was too big. Acting on the report would end the search at the
	// family's floor, for 30 minutes
	if (conn->mtu_discover_time == 0) return 1;

	// Constrain the next_hop_mtu to sane values.  It might not be initialized or sent properly,
	// and every IPv6 link carries at least 1280 bytes (RFC 8200). A jumbo one
	// at or above the ceiling changes nothing (mtu_too_big()).
	// next_hop_mtu is an IP datagram size; mtu_ceiling is a UDP payload size
	uint32 const min_mtu = conn->addr.get_family() == AF_INET6 ? IPV6_MIN_MTU : IPV4_MIN_DATAGRAM;
	uint32 const reported = next_hop_mtu >= min_mtu ? next_hop_mtu - conn->ip_overhead() : 0;
	// parse_icmp_payload() checked that `buffer` holds a whole header
	conn->mtu_too_big(((const PacketFormatV1*)buffer)->seq_nr, reported);
	return 1;
}

// The report quotes a packet the peer has not acked, so it is about the
// connection as it is now (RFC 5927 4.1): a SYN, DATA or FIN in the send
// window, or an ACK that still carries the next seq_nr and a recent ack_nr.
// A receiving connection sends only ACKs, all with the same seq_nr.
static bool icmp_in_flight(const UTPSocket *conn, const PacketFormatV1 *pf)
{
	uint16 const seq = pf->seq_nr;
	switch (pf->type()) {
		case ST_SYN:
		case ST_DATA:
		case ST_FIN:
			return uint16(conn->seq_nr - 1 - seq) < conn->cur_window_packets;
		case ST_STATE:
			return conn->state != CS_SYN_SENT && uint16(conn->seq_nr - seq) <= conn->cur_window_packets
				&& uint16(conn->ack_nr - pf->ack_nr) <= 1;
		default:
			return false;
	}
}

// A hard ICMP error on `conn` about the packet `pf` ends the connection,
// unless the peer has acked the packet.
static void icmp_reset(UTPSocket *conn, const PacketFormatV1 *pf)
{
	if (!icmp_in_flight(conn, pf)) return;
	// The peer closed, and nothing of ours is in flight: the report is on
	// our last ACK. End as at the close delay, without an error.
	if (conn->state == CS_GOT_FIN && conn->cur_window_packets == 0) {
		conn->state = CS_RESET;
		return;
	}
	conn->abort_connection((conn->state == CS_SYN_SENT) ? UTP_ECONNREFUSED : UTP_ECONNRESET);
}

// Should be called when an ICMP message is received that should tear down the connection.
//
// Returns 1 if the UDP payload (delivered in the ICMP packet) was recognized as a UTP packet, or 0 if it was not
//
// @ctx: utp_context
// @buf: Contents of the original UDP payload, which the ICMP packet quoted.  *Not* the ICMP packet itself.
// @len: buffer length
// @to: destination address of the original UDP pakcet
// @tolen: address length
int utp_process_icmp_error(utp_context *ctx, const byte *buffer, size_t len, const struct sockaddr *to, socklen_t tolen)
{
	UTPSocket* conn = parse_icmp_payload(ctx, buffer, len, to, tolen);
	if (!conn) return 0;

	icmp_reset(conn, (const PacketFormatV1*)buffer);
	return 1;
}

// ICMPv4 (RFC 792) and ICMPv6 (RFC 4443) numbers utp_process_icmp() acts on
static const uint8 UTP_ICMP4_DEST_UNREACH = 3;
static const uint8 UTP_ICMP4_NET_UNREACH = 0;	// code of UTP_ICMP4_DEST_UNREACH
static const uint8 UTP_ICMP4_NET_UNKNOWN = 6;	// code of UTP_ICMP4_DEST_UNREACH
static const uint8 UTP_ICMP4_NET_PROHIBITED = 9;	// code of UTP_ICMP4_DEST_UNREACH
static const uint8 UTP_ICMP4_NET_TOS = 11;	// code of UTP_ICMP4_DEST_UNREACH
static const uint8 UTP_ICMP4_PROT_UNREACH = 2;	// code of UTP_ICMP4_DEST_UNREACH
static const uint8 UTP_ICMP4_PORT_UNREACH = 3;	// code of UTP_ICMP4_DEST_UNREACH
static const uint8 UTP_ICMP4_FRAG_NEEDED = 4;	// code of UTP_ICMP4_DEST_UNREACH
static const uint8 UTP_ICMP6_DEST_UNREACH = 1;
static const uint8 UTP_ICMP6_NO_ROUTE = 0;	// code of UTP_ICMP6_DEST_UNREACH
static const uint8 UTP_ICMP6_PORT_UNREACH = 4;	// code of UTP_ICMP6_DEST_UNREACH
static const uint8 UTP_ICMP6_TOO_BIG = 2;
static const uint8 UTP_ICMP6_PARAM_PROB = 4;
static const uint8 UTP_ICMP6_UNKNOWN_NEXT = 1;	// code of UTP_ICMP6_PARAM_PROB: IPv6's protocol unreachable

enum IcmpKind { ICMP_SOFT, ICMP_HARD, ICMP_TOO_BIG };

// Only a report that nothing listens on the peer's port (or for UDP at all)
// ends a connection, as for TCP (RFC 1122 4.2.3.9). Other reports, such as
// host unreachable during a route change, are left to the timeouts.
static IcmpKind icmp_kind(bool v6, uint8 type, uint8 code)
{
	if (!v6) {
		if (type != UTP_ICMP4_DEST_UNREACH) return ICMP_SOFT;
		if (code == UTP_ICMP4_FRAG_NEEDED) return ICMP_TOO_BIG;
		if (code == UTP_ICMP4_PORT_UNREACH || code == UTP_ICMP4_PROT_UNREACH) return ICMP_HARD;
		return ICMP_SOFT;
	}
	if (type == UTP_ICMP6_TOO_BIG) return ICMP_TOO_BIG;
	if (type == UTP_ICMP6_DEST_UNREACH && code == UTP_ICMP6_PORT_UNREACH) return ICMP_HARD;
	if (type == UTP_ICMP6_PARAM_PROB && code == UTP_ICMP6_UNKNOWN_NEXT) return ICMP_HARD;
	return ICMP_SOFT;
}

// The UTP_ON_ERROR code for a report that leaves the connection open, for a
// timeout to give: the peer's port closed (`refused`, a hard report from the
// peer), no route to the peer's net, or any other reason the peer cannot be
// reached.
static int icmp_error_code(bool v6, uint8 type, uint8 code, bool refused)
{
	if (refused) return UTP_ECONNREFUSED;
	if (v6) return (type == UTP_ICMP6_DEST_UNREACH && code == UTP_ICMP6_NO_ROUTE) ? UTP_ENETUNREACH : UTP_EHOSTUNREACH;
	if (type != UTP_ICMP4_DEST_UNREACH) return UTP_EHOSTUNREACH;
	switch (code) {
		case UTP_ICMP4_NET_UNREACH:
		case UTP_ICMP4_NET_UNKNOWN:
		case UTP_ICMP4_NET_PROHIBITED:
		case UTP_ICMP4_NET_TOS:
			return UTP_ENETUNREACH;
		default:
			return UTP_EHOSTUNREACH;
	}
}

// Port or protocol unreachable comes from the peer's host, or from the NAT
// in front of it, which has the peer's address. From another node, it is
// not about the peer. With no AF_INET or AF_INET6 address, the sender is
// not known.
static bool icmp_from_peer(const UTPSocket *conn, const utp_icmp_report *r)
{
	const struct sockaddr *o = r->offender;
	if (!o || r->offenderlen < (socklen_t)sizeof(sockaddr_in))
		return true;
	if (o->sa_family == AF_INET6) {
		if (r->offenderlen < (socklen_t)sizeof(sockaddr_in6))
			return true;
	} else if (o->sa_family != AF_INET)
		return true;
	const PackedSockAddr offender((const SOCKADDR_STORAGE*)r->offender, r->offenderlen);
	return memcmp(&offender._in, &conn->addr._in, sizeof offender._in) == 0;
}

// Should be called for every ICMP or ICMPv6 error report on the UDP socket.
// libutp decides what it means: "too big" goes to the MTU search; port or
// protocol unreachable for a packet still in flight ends the connection,
// unless it comes from another node than the peer, or UTP_ICMP_SOFT is
// set while connecting; other reports change nothing, also while
// connecting, so that a brief route change cannot fail a connect.
//
// Returns 1 if the UDP payload (delivered in the ICMP packet) was recognized as a UTP packet, or 0 if it was not
int utp_process_icmp(utp_context *ctx, const utp_icmp_report *r)
{
	UTPSocket* conn = parse_icmp_payload(ctx, r->buffer, r->len, r->to, r->tolen);
	if (!conn) return 0;

	// A late report on a packet the peer has acked is soft (RFC 5927 4.1).
	// So is a late "too big", which would otherwise lower the MTU ceiling
	// on a stale or forged report (RFC 8899 4.6.1).
	const PacketFormatV1 *pf = (const PacketFormatV1*)r->buffer;
	const IcmpKind kind = icmp_kind((r->flags & UTP_ICMP_V6) != 0, r->type, r->code);
	const bool in_flight = icmp_in_flight(conn, pf);
	const bool from_peer = icmp_from_peer(conn, r);
	// UTP_ICMP_SOFT is for a hole-punch connect: once open, the peer is there
	const bool soft = !from_peer || (conn->icmp_soft && conn->state == CS_SYN_SENT);
	// The peer may be gone, its host rate-limiting reports on later ACKs
	const bool ask = !in_flight && kind == ICMP_HARD && !soft && pf->type() == ST_STATE
		&& conn->state >= CS_CONNECTED && conn->state < CS_GOT_FIN;
	const char *what = ask ? "on an older ACK, asks again"
		: !in_flight ? "not in flight, ignored"
		: kind == ICMP_TOO_BIG ? "too big"
		: kind == ICMP_SOFT ? "soft, ignored"
		: !from_peer ? "hard, not from the peer, ignored"
		: soft ? "hard, ignored (UTP_ICMP_SOFT)"
		: "hard, ends the connection";
	conn->log(UTP_LOG_NORMAL, "ICMP %s%u/%u about seq_nr:%u: %s", (r->flags & UTP_ICMP_V6) ? "v6 " : "", r->type,
		r->code, (uint)(uint16)pf->seq_nr, what);

	if (ask) {
		utp_update_clock(ctx, conn);
		conn->send_keep_alive();
	}
	if (!in_flight) return 1;
	if (kind == ICMP_TOO_BIG)
		return icmp_too_big(conn, r->buffer, r->next_hop_mtu);
	if (kind == ICMP_HARD && !soft)
		icmp_reset(conn, pf);
	else
		conn->icmp_error = icmp_error_code((r->flags & UTP_ICMP_V6) != 0, r->type, r->code,
			kind == ICMP_HARD && from_peer);
	return 1;
}

static ssize_t write_bytes(utp_socket *conn, struct utp_iovec *iovec, size_t num_iovecs, size_t bytes);

// Write bytes to the UTP socket.  Returns the number of bytes written.
// 0 indicates the socket is no longer writable, -1 indicates an error
// A run of full packets is written before it is flushed. When a UTP_SENDTO callback lowers
// UTP_SNDBUF during that flush, or the clock passes the 30-minute MTU reset (a
// UTP_GET_MILLISECONDS callback, or an API call from UTP_SENDTO that reads the clock), the
// whole run is still accepted; the packets the flush does not send wait for an ACK.
ssize_t utp_writev(utp_socket *conn, struct utp_iovec *iovec_input, size_t num_iovecs)
{
	// One copy for each call: UTP_SENDTO may write again while this call sends, and contexts may
	// run on different threads.
	utp_iovec iovec[UTP_IOV_MAX];

	assert(conn);
	if (!conn) return -1;

	assert(iovec_input);
	if (!iovec_input) return -1;

	assert(num_iovecs);
	if (!num_iovecs) return -1;

	if (conn->write_ref) return -1;

	if (num_iovecs > UTP_IOV_MAX)
		num_iovecs = UTP_IOV_MAX;

	memcpy(iovec, iovec_input, sizeof(struct utp_iovec)*num_iovecs);

	size_t bytes = 0;
	for (size_t i = 0; i < num_iovecs; i++)
		bytes += iovec[i].iov_len;

	return write_bytes(conn, iovec, num_iovecs, bytes);
}

ssize_t utp_write_ref(utp_socket *conn, size_t count)
{
	assert(conn);
	if (!conn) return -1;
	if (!conn->write_ref) return -1;
	if (!count) return 0;
	return write_bytes(conn, NULL, 0, count);
}

uint64 utp_write_ref_acked(utp_socket *conn)
{
	assert(conn);
	if (!conn) return 0;
	if (conn->cur_window_packets == 0) return conn->write_offset;
	// The first packet in the window carries the first unacked byte, and the ones after it later
	// bytes. While libutp handles an ACK (in a UTP_LOG callback, say), the window can still start
	// with packets the ACK freed: their bytes are acked.
	for (uint16 i = conn->cur_window_packets; i > 0; i--) {
		const OutgoingPacket *pkt = (OutgoingPacket*)conn->outbuf.get(conn->seq_nr - i);
		if (pkt != NULL) return pkt->offset;
	}
	return conn->write_offset;
}

// Copies n bytes, starting skip bytes into the iovecs, to dst.
static void copy_from_iovecs(byte *dst, const struct utp_iovec *iovec, size_t num_iovecs, size_t skip, size_t n)
{
	for (size_t i = 0; i < num_iovecs && n > 0; i++) {
		if (skip >= iovec[i].iov_len) {
			skip -= iovec[i].iov_len;
			continue;
		}
		const size_t len = std::min(iovec[i].iov_len - skip, n);
		memcpy(dst, (const byte*)iovec[i].iov_base + skip, len);
		dst += len;
		n -= len;
		skip = 0;
	}
}

int utp_write_ref_copy(utp_socket *conn, const struct utp_iovec *iovec, size_t num_iovecs)
{
	assert(conn);
	if (!conn) return -1;
	if (!conn->write_ref) return -1;

	const uint64 base = utp_write_ref_acked(conn);
	size_t total = 0;
	for (size_t i = 0; i < num_iovecs; i++) total += iovec[i].iov_len;
	if (total != conn->write_offset - base) return -1;

	// Every packet from the oldest in the window to the newest written; ACKed ones are NULL.
	for (uint16 i = 0; i < conn->cur_window_packets; i++) {
		const uint16 seq = (conn->seq_nr - conn->cur_window_packets + i) & ACK_NR_MASK;
		OutgoingPacket *pkt = (OutgoingPacket*)conn->outbuf.get(seq);
		if (pkt == NULL || !pkt->by_ref) continue;

		const size_t header_size = pkt->length - pkt->payload;
		const size_t needed = header_size + pkt->payload;
		if (needed > pkt->capacity) {
			OutgoingPacket *bigger = alloc_packet(conn->ctx, needed);
			const size_t capacity = bigger->capacity;
			memcpy(bigger, pkt, offsetof(OutgoingPacket, data) + header_size);
			bigger->capacity = capacity;
			if (pkt == conn->mtu_probe) conn->mtu_probe = bigger;
			free_packet(conn->ctx, pkt);
			pkt = bigger;
			conn->outbuf.put(seq, pkt);
		}
		copy_from_iovecs(pkt->data + header_size, iovec, num_iovecs, (size_t)(pkt->offset - base), pkt->payload);
		pkt->by_ref = false;
	}
	// libutp holds every unacked byte now, as on a socket that copies
	conn->write_ref = false;
	return 0;
}

// @iovec: the bytes to copy, or NULL for bytes written with utp_write_ref()
static ssize_t write_bytes(utp_socket *conn, struct utp_iovec *iovec, size_t num_iovecs, size_t bytes)
{
	size_t sent = 0;

	#if UTP_DEBUG_LOGGING
	size_t param = bytes;
	#endif

	if (conn->state != CS_CONNECTED) {
		#if UTP_DEBUG_LOGGING
		conn->log(UTP_LOG_DEBUG, "UTP_Write %u bytes = false (not CS_CONNECTED)", (uint)bytes);
		#endif
		return 0;
	}

	utp_update_clock(conn->ctx, conn);

	// don't send unless it will all fit in the window
	size_t packet_size = conn->new_packet_size();
	size_t num_to_send = std::min(bytes, packet_size);
	// Behind a peer window below a full packet, count the bytes that wait too: is_write_full() does
	// not, and the packet they are in would outgrow the window.
	while (!conn->is_write_full(num_to_send)
		&& (conn->max_window_user >= packet_size
			|| conn->cur_window + conn->unsent_payload() + num_to_send <= conn->max_window_user)) {
		// Send an outgoing packet.
		// Also add it to the outgoing of packets that have been sent but not ACKed.

		// When flush_packets() sends each full packet as soon as it is written, every pass of
		// this loop adds packet_size bytes and one packet to the window, until is_write_full().
		// Count those passes, write their packets, and send them with one flush.
		size_t packets = 1;
		if (num_to_send == packet_size && bytes >= 2 * packet_size && conn->sends_each_new_packet()) {
			// is_write_full() just returned false: the window has room for a packet, and fewer
			// than MAX_FLIGHT_PACKETS are queued
			const size_t room = (conn->max_send() - conn->cur_window) / packet_size;
			const size_t slots = MAX_FLIGHT_PACKETS - conn->cur_window_packets;
			// NOLINTNEXTLINE(modernize-min-max-use-initializer-list): see max_send()
			packets = std::min(std::min(bytes / packet_size, room), slots);
		}
		for (size_t i = 1; i <= packets; ++i) {
			bytes -= num_to_send;
			sent  += num_to_send;

			#if UTP_DEBUG_LOGGING
			conn->log(UTP_LOG_DEBUG, "Writing packet %u of %u. seq_nr:%u ack_nr:%u wnd:%u/%u/%u rcv_win:%u size:%u cur_window_packets:%u",
				(uint)i, (uint)packets, conn->seq_nr, conn->ack_nr,
				(uint)conn->cur_window,
				(uint)conn->max_window, (uint)conn->max_window_user,
				(uint)conn->last_rcv_win, (uint)num_to_send,
				conn->cur_window_packets);
			#endif
			conn->write_outgoing_packet(num_to_send, ST_DATA, iovec, num_iovecs, i == packets);
		}
		// The sendto callback may have closed or aborted the connection, or filled the window.
		// After a close, the next packet written would take the place of the queued FIN.
		if (conn->state != CS_CONNECTED) return sent;
		// sending them may have lowered the floor (mtu_reset())
		packet_size = conn->new_packet_size();
		num_to_send = std::min(bytes, packet_size);

		if (num_to_send == 0) {
			#if UTP_DEBUG_LOGGING
			conn->log(UTP_LOG_DEBUG, "UTP_Write %u bytes = true", (uint)param);
			#endif
			return sent;
		}
	}

	bool full = conn->is_write_full(packet_size);
	if (full) {
		// mark the socket as not being writable.
		conn->state = CS_CONNECTED_FULL;
	}

	#if UTP_DEBUG_LOGGING
	conn->log(UTP_LOG_DEBUG, "UTP_Write %u bytes = %s", (uint)bytes, full ? "false" : "true");
	#endif

	// returns whether or not the socket is still writable
	// if the congestion window is not full, we can still write to it
	//return !full;
	return sent;
}

void utp_read_drained(utp_socket *conn)
{
	assert(conn);
	if (!conn) return;

	assert(conn->state != CS_UNINITIALIZED);
	if (conn->state == CS_UNINITIALIZED) return;

	const size_t rcvwin = conn->get_rcv_window();

	if (rcvwin > conn->last_rcv_win) {
		// If last window was 0 send ACK immediately, otherwise should set timer
		if (conn->last_rcv_win == 0) {
			utp_update_clock(conn->ctx, conn);
			conn->send_ack();
		} else {
			conn->schedule_ack();
		}
	}
}

// Should be called each time the UDP socket is drained
void utp_issue_deferred_acks(utp_context *ctx)
{
	assert(ctx);
	if (!ctx) return;

	// One default clock sample stamps the batch. A custom clock is read per send.
	if (!ctx->ack_sockets.empty() && ctx->callbacks[UTP_GET_MICROSECONDS] == &utp_default_get_microseconds)
		utp_update_clock(ctx, NULL);
	for (size_t i = 0; i < ctx->ack_sockets.size(); i++) {
		UTPSocket *conn = ctx->ack_sockets[i];
		conn->send_ack();
		i--;
	}
}

// Should be called every 100ms
void utp_check_timeouts(utp_context *ctx)
{
	assert(ctx);
	if (!ctx) return;

	utp_update_clock(ctx, NULL);

	if (ctx->current_ms - ctx->last_check < TIMEOUT_CHECK_INTERVAL)
		return;

	ctx->last_check = ctx->current_ms;

	auto& infos = ctx->rst_info;
	for (size_t i = 0; i < infos.size(); i++) {
		if ((int)(ctx->current_ms - infos[i].timestamp) >= RST_INFO_TIMEOUT) {
			// fast-remove from `infos` by swapping w/last and resizing
			std::swap(infos[i], infos.back());
			infos.resize(infos.size() - 1U);
			i--;
		}
	}
	infos.shrink_to_fit();

	ctx->utp_sockets.erase_if(
		[](auto& item){
			auto& conn = item->second;
			conn->check_timeouts();
			return conn->state == CS_DESTROY;
		}
	);
}

int utp_context_hold_time(utp_context *ctx)
{
	assert(ctx);
	if (!ctx || ctx->time_held) return 0;
	utp_update_clock(ctx, NULL);
	return utp_context_set_time(ctx, ctx->current_ms, utp_socket_microseconds(ctx, NULL));
}

int utp_getpeername(utp_socket *conn, struct sockaddr *addr, socklen_t *addrlen)
{
	assert(addr);
	if (!addr) return -1;

	assert(addrlen);
	if (!addrlen) return -1;

	assert(conn);
	if (!conn) return -1;

	assert(conn->state != CS_UNINITIALIZED);
	if (conn->state == CS_UNINITIALIZED) return -1;

	*addrlen = std::min(conn->peer_sockaddr_len, *addrlen);
	memcpy(addr, &conn->peer_sockaddr, *addrlen);
	return 0;
}

int utp_get_delays(UTPSocket *conn, uint32 *ours, uint32 *theirs, uint32 *age)
{
	assert(conn);
	if (!conn) return -1;

	assert(conn->state != CS_UNINITIALIZED);
	if (conn->state == CS_UNINITIALIZED) {
		if (ours)   *ours   = 0;
		if (theirs) *theirs = 0;
		if (age)    *age    = 0;
		return -1;
	}

	if (ours)   *ours   = conn->our_hist.get_value();
	if (theirs) *theirs = conn->their_hist.get_value();
	if (age)    *age    = (uint32)(conn->ctx->current_ms - conn->last_measured_delay);
	return 0;
}

int utp_get_rtt(UTPSocket *conn, uint32 *rtt_us)
{
	assert(conn);
	if (!conn || !conn->got_rtt) return -1;
	if (rtt_us) *rtt_us = (uint32)std::min<uint64>(conn->rtt_us, std::numeric_limits<uint32>::max());
	return 0;
}

// Close the UTP socket.
// It is not valid for the upper layer to refer to socket after it is closed.
// Data will keep to try being delivered after the close.
void utp_close(UTPSocket *conn)
{
	assert(conn);
	if (!conn) return;

	assert(conn->state != CS_UNINITIALIZED
		&& conn->state != CS_DESTROY_DELAY
		&& conn->state != CS_FIN_SENT
		&& conn->state != CS_DESTROY);

	#if UTP_DEBUG_LOGGING
	conn->log(UTP_LOG_DEBUG, "UTP_Close in state:%s", statenames[conn->state]);
	#endif

	switch(conn->state) {
	case CS_CONNECTED:
	case CS_CONNECTED_FULL:
		utp_update_clock(conn->ctx, conn);
		conn->state = CS_FIN_SENT;
		conn->drop_reorder_payload();
		conn->write_outgoing_packet(0, ST_FIN, NULL, 0);
		break;

	case CS_SYN_SENT:
		utp_update_clock(conn->ctx, conn);
		conn->rto_timeout = conn->ctx->current_ms + std::min(conn->rto * 2U, 60U);
		// fall through
	case CS_GOT_FIN:
		conn->state = CS_DESTROY_DELAY;
		break;
	case CS_SYN_RECV:
		// fall through
	default:
		conn->state = CS_DESTROY;
		break;
	}
}

utp_context* utp_get_context(utp_socket *socket) {
	assert(socket);
	return socket ? socket->ctx : NULL;
}

void* utp_set_userdata(utp_socket *socket, void *userdata) {
	assert(socket);
	if (socket) socket->userdata = userdata;
	return socket ? socket->userdata : NULL;
}

void* utp_get_userdata(utp_socket *socket) {
	assert(socket);
	return socket ? socket->userdata : NULL;
}

void struct_utp_context::log(int level, utp_socket *socket, char const *fmt, ...)
{
	if (!would_log(level)) {
		return;
	}

	va_list va;
	va_start(va, fmt);
	log_impl(socket, fmt, va);
	va_end(va);
}

void struct_utp_context::log_unchecked(utp_socket *socket, char const *fmt, ...)
{
	va_list va;
	va_start(va, fmt);
	log_impl(socket, fmt, va);
	va_end(va);
}

void struct_utp_context::log_impl(utp_socket *socket, char const *fmt, va_list va)
{
	char buf[4096];

	vsnprintf(buf, 4096, fmt, va);
	buf[4095] = '\0';

	utp_call_log(this, socket, reinterpret_cast<const byte *>(buf));
}

inline bool struct_utp_context::would_log(int level)
{
	if (level == UTP_LOG_NORMAL) return log_normal;
	if (level == UTP_LOG_MTU) return log_mtu;
	if (level == UTP_LOG_DEBUG) return log_debug;
	return true;
}

utp_socket_stats* utp_get_stats(utp_socket *socket)
{
	assert(socket);
	if (!socket) return NULL;
	socket->_stats.mtu_guess = socket->mtu_floor;
	socket->_stats.mtu_ceiling = socket->mtu_ceiling;
	socket->set_send_limit(socket->send_limit);
	return &socket->_stats;
}
