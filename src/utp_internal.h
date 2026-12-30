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

#ifndef __UTP_INTERNAL_H__
#define __UTP_INTERNAL_H__

#include <stdarg.h>
#include <string.h>
#include <stdio.h>

#include <algorithm>
#include <memory>
#include <unordered_map>
#include <vector>

#include "utp.h"
#include "utp_callbacks.h"
#include "utp_hash.h"
#include "utp_templates.h"
#include "utp_packedsockaddr.h"

// Check the arguments of a printf-like function. `format` and `first` are the positions of the
// format string and of its first argument; `this` is argument 1 of a member function.
#if defined(__MINGW_PRINTF_FORMAT)
	#define UTP_PRINTF_FORMAT(format, first) \
		__attribute__((__format__(__MINGW_PRINTF_FORMAT, format, first)))
#elif defined(__GNUC__)
	#define UTP_PRINTF_FORMAT(format, first) \
		__attribute__((__format__(__printf__, format, first)))
#else
	#define UTP_PRINTF_FORMAT(format, first)
#endif

/* These originally lived in utp_config.h */
#define CCONTROL_TARGET (100 * 1000) // us

enum bandwidth_type_t {
	payload_bandwidth, connect_overhead,
	close_overhead, ack_overhead,
	header_overhead, retransmit_overhead
};

struct RST_Info {
	RST_Info() = default;

	RST_Info(PackedSockAddr _addr, uint32_t _connid, uint16_t _ack_nr, uint64_t _timestamp)
		: addr{ _addr }
		, connid{ _connid }
		, ack_nr{ _ack_nr }
		, timestamp{ _timestamp }
	{
	}

	PackedSockAddr addr;
	uint32_t connid;
	uint16_t ack_nr;
	uint64_t timestamp;
};

struct UTPSocketKey {
	PackedSockAddr addr;
	// 16 bits, as on the wire: a key made from id + 1 or id - 1 wraps
	uint16_t recv_id;		 // "conn_seed", "conn_id"

	UTPSocketKey(const PackedSockAddr& _addr, uint32_t _recv_id)
		: addr(_addr), recv_id(uint16_t(_recv_id)) {}

	bool operator == (const UTPSocketKey &other) const {
		return recv_id == other.recv_id && addr == other.addr;
	}
};

struct UTPSocketKeyHash {
	HashSecret secret;

	std::size_t operator()(const UTPSocketKey& key) const {
		uint64_t ip[2];
		memcpy(ip, &key.addr._in, sizeof(ip));
		return std::size_t(utp_siphash(secret, ip[0], ip[1],
			uint64_t(key.addr._scope_id) << 32 | uint32_t(key.addr._port) << 16 | key.recv_id));
	}
};

extern void utp_socket_delete(UTPSocket*);

// Container that owns a set of UTPSockets.
// The sockets are destroyed when removed from the container.
class UTPSocketHT {
	using Key = UTPSocketKey;
	using Value = UTPSocket;

	// UTPSocket is an opaque type, so we can't use it for V.
	// Instead, use a unique_ptr<> which deletes via `utp_socket_delete()`.
	struct SocketDeleter {
		void operator()(UTPSocket* conn) const noexcept {
			utp_socket_delete(conn);
		}
	};
	using V = std::unique_ptr<Value, SocketDeleter>;
	using Map = std::unordered_map<Key, V, UTPSocketKeyHash>;

public:
	explicit UTPSocketHT(const HashSecret& secret)
		: map_(0, UTPSocketKeyHash{ secret }) {}

	~UTPSocketHT() {
		clear();
	}

	[[nodiscard]] auto size() const {
		return map_.size();
	}

	[[nodiscard]] Value* lookup(Key const& key) const {
		const auto iter = map_.find(key);
		return iter != map_.end() ? iter->second.get() : nullptr;
	}

	// Caller must ensure the key is not already present (conn_ids_in_use()).
	void add(Key const& key, Value* value) {
		const bool added = map_.try_emplace(key, value).second;
		assert(added);
		(void)added;
	}

	// Each deletion calls UTP_STATE_DESTROYING, which may add another socket.
	// Extracting from map_.begin() keeps the map whole during the callback and avoids
	// erase_if()'s vector allocation inside ~struct_utp_context().
	void clear() {
		while (!map_.empty()) {
			auto const node = map_.extract(map_.begin());
		}
	}

	// pred, and the deletion of a socket, call into the application, which may add a socket.
	// A rehash then invalidates iterators, but not pointers to the elements.
	template <typename Pred>
	void erase_if(Pred pred) {
		std::vector<Map::value_type*> items;
		items.reserve(map_.size());
		for (auto& item : map_) items.push_back(&item);
		for (auto* const item : items) {
			if (pred(item->second.get())) {
				// out of the map first: the socket is deleted when `node` goes out of scope
				auto const node = map_.extract(item->first);
			}
		}
	}

private:
	Map map_;
};

// Pooled packet buffers kept per context while no packet uses them: about 1.5 MB.
#define MAX_POOLED_PACKETS 1024

struct struct_utp_context {
	void *userdata;
	utp_callback_t* callbacks[UTP_ARRAY_SIZE];

	// The clock on entry to the current API call (or to a nested one made from a callback): one read
	// serves the packets the call handles. Refreshed by utp_update_clock().
	uint64_t current_ms;
	uint64_t current_us;
	// While time_held, clock helpers use the held time without calling the clock callbacks;
	// see utp_context_set_time().
	bool time_held;
	// The latest time handed out, in milliseconds and microseconds (also the held time while time_held).
	// The two clocks may count from different points, so each has its own latest value.
	uint64_t last_time_ms;
	uint64_t last_time_us;
	// Set by utp_context_set_time(), and floor_us also by a received_us ahead of the clock
	// (utp_process_incoming()): until each clock catches up with its last_time_*, a read returns
	// last_time_*; see utp_clock_floor().
	bool floor_ms;
	bool floor_us;
	// Incremented each time utp_set_callback() replaces UTP_GET_MICROSECONDS, so snapshots
	// taken before a callback (such as UTP_ON_ACCEPT) detect even same-pointer clock resets.
	uint64_t us_clock_gen;
	utp_context_stats context_stats;
	UTPSocket *last_utp_socket;
	std::vector<UTPSocket*> ack_sockets;
	std::vector<RST_Info> rst_info;
	UTPSocketHT utp_sockets;
	size_t target_delay;
	size_t opt_sndbuf;
	size_t opt_rcvbuf;
	uint64_t last_check;
	// Freed outgoing packet buffers of the pooled size, reused before allocating new ones.
	std::vector<void*> packet_pool;

	struct_utp_context();
	~struct_utp_context();

	// Max formatted log line, including the NUL terminator
	static constexpr size_t LOG_BUF_SIZE = 4096;

	UTP_PRINTF_FORMAT(4, 5)
	void log(int level, utp_socket *socket, char const *fmt, ...);
	UTP_PRINTF_FORMAT(4, 5)
	void log_unchecked(int level, utp_socket *socket, char const *fmt, ...);
	bool would_log(int level);

	bool log_normal:1;	// log normal events?
	bool log_mtu:1;		// log MTU related events?
	bool log_debug:1;	// log debugging events? (Must also compile with UTP_DEBUG_LOGGING defined)

private:
	void log_impl(int level, utp_socket *socket, char const *fmt, va_list va);
};

// UTP_DEBUG_LOG(conn->log, fmt, ...) logs at UTP_LOG_DEBUG. Without UTP_DEBUG_LOGGING the call
// and its arguments compile to nothing.
#if UTP_DEBUG_LOGGING
#define UTP_DEBUG_LOG(logger, ...) logger(UTP_LOG_DEBUG, __VA_ARGS__)
#else
#define UTP_DEBUG_LOG(logger, ...) ((void)0)
#endif

inline bool struct_utp_context::would_log(int level)
{
	if (level == UTP_LOG_NORMAL) return log_normal;
	if (level == UTP_LOG_MTU) return log_mtu;
	if (level == UTP_LOG_DEBUG) return log_debug;
	return true;
}

template <typename Fill>
static inline uint64_t utp_call_callback(utp_context *ctx, utp_socket *socket, int type, Fill fill)
{
	utp_callback_t *const cb = ctx->callbacks[type];
	if (!cb) return 0;
	utp_callback_arguments args;
	args.callback_type = type;
	args.context = ctx;
	args.socket = socket;
	fill(args);
	return cb(&args);
}

static inline uint64_t utp_call_callback(utp_context *ctx, utp_socket *socket, int type)
{
	return utp_call_callback(ctx, socket, type, [](utp_callback_arguments &) {});
}

// Called for every packet sent or received: defined here, after struct_utp_context, so that
// their callers can inline them.
static inline size_t utp_call_get_read_buffer_size(utp_context *ctx, utp_socket *socket)
{
	return (size_t)utp_call_callback(ctx, socket, UTP_GET_READ_BUFFER_SIZE);
}

static inline void utp_call_sendto_impl(utp_context *ctx, utp_socket *socket, const uint8_t *buf,
	size_t len, uint64_t ref_offset, size_t ref_len, const struct sockaddr *address,
	socklen_t address_len, uint32_t flags)
{
	utp_call_callback(ctx, socket, UTP_SENDTO, [&](utp_callback_arguments &args) {
		args.buf = buf;
		args.len = len;
		args.address = address;
		args.address_len = address_len;
		args.flags = flags;
		args.ref_offset = ref_offset;
		args.ref_len = ref_len;
	});
}

static inline void utp_call_sendto(utp_context *ctx, utp_socket *socket, const uint8_t *buf,
	size_t len, const struct sockaddr *address, socklen_t address_len, uint32_t flags)
{
	utp_call_sendto_impl(ctx, socket, buf, len, 0, 0, address, address_len, flags);
}

// UTP_SENDTO for a packet written with utp_write_ref(): buf is only the header
static inline void utp_call_sendto_ref(utp_context *ctx, utp_socket *socket, const uint8_t *buf,
	size_t len, uint64_t ref_offset, size_t ref_len, const struct sockaddr *address,
	socklen_t address_len, uint32_t flags)
{
	utp_call_sendto_impl(ctx, socket, buf, len, ref_offset, ref_len, address, address_len,
		flags | UTP_UDP_BY_REFERENCE);
}

#endif //__UTP_INTERNAL_H__
