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

#ifndef __UTP_PACKET_H__
#define __UTP_PACKET_H__

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include <algorithm>

#include "utp_internal.h"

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

#define SEQ_NR_MASK 0xFFFF
#define ACK_NR_MASK 0xFFFF
#define TIMESTAMP_MASK 0xFFFFFFFF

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

// The _nraw_recv and _nraw_send bucket of a datagram of len bytes.
static inline int size_bucket(size_t len)
{
	if (len <= PACKET_SIZE_EMPTY) return PACKET_SIZE_EMPTY_BUCKET;
	if (len <= PACKET_SIZE_SMALL) return PACKET_SIZE_SMALL_BUCKET;
	if (len <= PACKET_SIZE_MID) return PACKET_SIZE_MID_BUCKET;
	if (len <= PACKET_SIZE_BIG) return PACKET_SIZE_BIG_BUCKET;
	return PACKET_SIZE_HUGE_BUCKET;
}

struct PacketFormatV1 {
	// packet_type (4 high bits)
	// protocol version (4 low bits)
	uint8_t ver_type;
	uint8_t version() const { return ver_type & 0xf; }
	uint8_t type() const { return ver_type >> 4; }
	void set_version_and_type(uint8_t v, uint8_t t) { ver_type = (v & 0xf) | (t << 4); }
	void set_version(uint8_t v) { ver_type = (ver_type & 0xf0) | (v & 0xf); }
	void set_type(uint8_t t) { ver_type = (ver_type & 0xf) | (t << 4); }

	// Type of the first extension header
	uint8_t ext;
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
static const uint8_t UTP_EXT_BITS = 2;
static const uint8_t UTP_EXT_PADDING = 255;

// A selective ACK has one bit per packet, the first for ack_nr + 2. Its mask is as long as the
// packets held need, in multiples of 4 bytes (BEP 29), up to 252, the longest that fits the
// length byte. Packets held further along are reported once ack_nr moves.
// Upstream libutp built with UTP_DEBUG_LOGGING writes one character per bit into a 1024-byte
// log buffer. With at most 1023 packets in flight it gets 128 bytes at most, which leave no
// room for the NUL: its log line reads past the buffer.
static constexpr size_t SACK_MAX_BYTES = 252;
static_assert(SACK_MAX_BYTES % 4 == 0 && SACK_MAX_BYTES <= 255, "a multiple of 4 that fits the length byte");

struct PacketFormatAckV1 {
	PacketFormatV1 pf;
	uint8_t ext_next;
	uint8_t ext_len;
	uint8_t acks[SACK_MAX_BYTES];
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
static const char *const flagnames[] = {
	"ST_DATA","ST_FIN","ST_STATE","ST_RESET","ST_SYN"
};
#endif

// The payload of a packet held in the reorder buffer.
struct HeldPacket {
	unsigned len;
	uint8_t data[1];
};

struct OutgoingPacket {
	size_t length;
	size_t payload;
	size_t padding; // an MTU probe's, while cur_window counts it
	uint64_t time_sent; // microseconds
	uint64_t send_nr; // per-socket transmission ordinal, updated in send_packet()
	// max_window when this copy went out, less any loss cut for the same ACK, and scaled if
	// send_buffer() has clamped max_window since. The copy's loss halves the window, but does not
	// take it below half of this.
	uint32_t sent_window;
	unsigned transmissions:22;
	// How many packets sent after this one's last send selective ACKs have newly acked since,
	// capped at DUPLICATE_ACKS_BEFORE_RESEND. For a resend, sacked_send_nr() says which count;
	// on a duplicate SACK, an echoed unreported resend also counts at most once for oldest.
	unsigned sacked_after:2;
	// An ACK or selective ACK covered this packet and reported it missing since its last send.
	bool missing_reported:1;
	// missing_reported held when send_packet() last transmitted this packet.
	bool last_send_reported_missing:1;
	bool need_resend:1;
	// The last send was a resend for three packets acked past it, or three duplicate ACKs.
	bool fast_resent:1;
	// sent as an MTU probe and counted lost for its size: resending it is
	// not a response to congestion
	bool lost_for_size:1;
	bool timed_out:1; // the oldest packet at an RTO; that RTO already set ssthresh
	// written with utp_write_ref(): data holds only the header, and the payload is the
	// caller's stream bytes at offset
	bool by_ref:1;
	// resent within a round trip after a loss halving began: its loss is part of that overload
	bool resent_after_halving:1;
	// with by_ref: stream offset of the payload's first byte
	uint64_t offset;
	// the padded size it went out at as an MTU probe, or 0
	uint32_t probe_size;
	// Bytes that data can hold.
	size_t capacity;
	uint8_t data[1];

	// How many sends come before the first resend for congestion. An MTU probe lost for its size
	// goes out once more, unpadded.
	[[nodiscard]] unsigned first_sends() const noexcept { return lost_for_size ? 2U : 1U; }
	// Whether this copy is a resend for congestion (past first_sends()).
	[[nodiscard]] bool is_congestion_resend() const noexcept
	{
		return transmissions > first_sends();
	}
};

// A pooled packet holds a header and payload up to the largest UDP payload of a 1500-byte
// Ethernet MTU, so every packet at libutp's default MTU fits. Bigger ones are allocated to size.
static const size_t POOLED_PACKET_DATA = 1500 - 20 - 8;
static constexpr size_t POOLED_PACKET_SIZE = offsetof(OutgoingPacket, data) + POOLED_PACKET_DATA;

// Returns a packet whose data holds at least data_size bytes. The data is unset, capacity
// is what data holds, and every other field is 0.
static inline OutgoingPacket *alloc_packet(utp_context *ctx, size_t data_size)
{
	OutgoingPacket *pkt;
	size_t capacity;
	if (data_size <= POOLED_PACKET_DATA) {
		if (!ctx->packet_pool.empty()) {
			pkt = (OutgoingPacket*)ctx->packet_pool.back();
			ctx->packet_pool.pop_back();
			ASAN_UNPOISON_MEMORY_REGION(pkt, POOLED_PACKET_SIZE);
		} else {
			pkt = (OutgoingPacket*)malloc(POOLED_PACKET_SIZE);
		}
		capacity = POOLED_PACKET_DATA;
	} else {
		pkt = (OutgoingPacket*)malloc(offsetof(OutgoingPacket, data) + data_size);
		capacity = data_size;
	}
	memset(pkt, 0, offsetof(OutgoingPacket, data));
	pkt->capacity = capacity;
	return pkt;
}

static inline void free_packet(utp_context *ctx, OutgoingPacket *pkt)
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

// Moves pkt, with its fields and the first keep bytes of its data, to a buffer whose data
// holds at least data_size bytes.
static inline OutgoingPacket *grow_packet(utp_context *ctx, OutgoingPacket *pkt,
	size_t data_size, size_t keep)
{
	OutgoingPacket *bigger = alloc_packet(ctx, data_size);
	const size_t capacity = bigger->capacity;
	memcpy(bigger, pkt, offsetof(OutgoingPacket, data) + keep);
	bigger->capacity = capacity;
	free_packet(ctx, pkt);
	return bigger;
}

// compare if lhs is less than rhs, taking wrapping
// into account. if lhs is close to UINT_MAX and rhs
// is close to 0, lhs is assumed to have wrapped and
// considered smaller
static inline bool wrapping_compare_less(uint32_t lhs, uint32_t rhs, uint32_t mask)
{
	// distance walking from lhs to rhs, downwards
	const uint32_t dist_down = (lhs - rhs) & mask;
	// distance walking from lhs to rhs, upwards
	const uint32_t dist_up = (rhs - lhs) & mask;

	// if the distance walking up is shorter, lhs
	// is less than rhs. If the distance walking down
	// is shorter, then rhs is less than lhs
	return dist_up < dist_down;
}

enum { MAX_EACK = 128 };

// How many bits of a selective ACK of `len` bytes report on a packet. Older versions of libutp
// send 4 bytes and fill only 30 of the 32 bits, so the last two bits of a 4-byte mask say
// nothing. They send no other length: a longer mask reports with every bit, and so does a
// shorter one (BEP 29 asks for multiples of 4 bytes; libtorrent sends any length).
[[nodiscard]] static constexpr int sack_reported_bits(const uint8_t len) noexcept
{
	return len == 4 ? 30 : len * 8;
}

[[nodiscard]] static inline bool sack_is_empty(const uint8_t *const mask,
	const uint8_t len) noexcept
{
	return std::all_of(mask, mask + len, [](const uint8_t b) noexcept { return b == 0; });
}

inline uint8_t UTP_Version(PacketFormatV1 const* pf)
{
	// Any extension type is valid: BEP 29 lets receivers skip the ones they do not know.
	return (pf->type() < ST_NUM_STATES ? pf->version() : 0);
}

// Walks the extension chain of a packet of `len` bytes, at least a header. Returns where the
// payload starts, or nullptr if an extension runs past the end of the packet or extension bits
// are not 8 bytes long. Points `*sack` and `*bits`, if given, at the selective ACK and the
// extension bits the chain has.
[[nodiscard]] static inline const uint8_t *parse_extensions(const uint8_t *const packet,
	size_t const len, const uint8_t **const sack = nullptr,
	const uint8_t **const bits = nullptr) noexcept
{
	const uint8_t *const end = packet + len;
	const uint8_t *p = packet + sizeof(PacketFormatV1);
	unsigned type = ((const PacketFormatV1*)packet)->ext;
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

#endif //__UTP_PACKET_H__
