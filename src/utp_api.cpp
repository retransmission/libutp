// vim:set ts=4 sw=4 ai:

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
#include "utp_internal.h"
#include "utp_clock.h"
#include "utp_utils.h"

extern "C" {

const char * utp_callback_names[] = {
	"UTP_ON_FIREWALL",
	"UTP_ON_ACCEPT",
	"UTP_ON_CONNECT",
	"UTP_ON_ERROR",
	"UTP_ON_READ",
	"UTP_ON_OVERHEAD_STATISTICS",
	"UTP_ON_STATE_CHANGE",
	"UTP_GET_READ_BUFFER_SIZE",
	"UTP_ON_DELAY_SAMPLE",
	"UTP_GET_UDP_MTU",
	"UTP_GET_UDP_OVERHEAD",
	"UTP_GET_MILLISECONDS",
	"UTP_GET_MICROSECONDS",
	"UTP_GET_RANDOM",
	"UTP_LOG",
	"UTP_SENDTO",
};

const char * utp_error_code_names[] = {
	"UTP_ECONNREFUSED",
	"UTP_ECONNRESET",
	"UTP_ETIMEDOUT",
	"UTP_EHOSTUNREACH",
	"UTP_ENETUNREACH",
};

const char *utp_state_names[] = {
	NULL,
	"UTP_STATE_CONNECT",
	"UTP_STATE_WRITABLE",
	"UTP_STATE_EOF",
	"UTP_STATE_DESTROYING",
};

// From the OS, not from UTP_GET_RANDOM: the application sets that callback later, and may make it
// predictable.
static HashSecret random_hash_secret()
{
	const auto random64 = [] {
		const uint64_t high = utp_default_get_random(NULL);
		return high << 32 | utp_default_get_random(NULL);
	};
	return HashSecret{ random64(), random64() };
}

struct_utp_context::struct_utp_context()
	: userdata(NULL)
	, current_ms(0)
	, current_us(0)
	, time_held(false)
	, last_time_ms(0)
	, last_time_us(0)
	, floor_ms(false)
	, floor_us(false)
	, us_clock_gen(0)
	, last_utp_socket(NULL)
	, utp_sockets(random_hash_secret())
	, log_normal(false)
	, log_mtu(false)
	, log_debug(false)
{
	memset(&context_stats, 0, sizeof(context_stats));
	memset(callbacks, 0, sizeof(callbacks));
	target_delay = CCONTROL_TARGET;

	callbacks[UTP_GET_UDP_MTU]      = &utp_default_get_udp_mtu;
	callbacks[UTP_GET_UDP_OVERHEAD] = &utp_default_get_udp_overhead;
	callbacks[UTP_GET_MILLISECONDS] = &utp_default_get_milliseconds;
	callbacks[UTP_GET_MICROSECONDS] = &utp_default_get_microseconds;
	callbacks[UTP_GET_RANDOM]       = &utp_default_get_random;

	// 1 MB of receive buffer (i.e. max bandwidth delay product)
	// means that from  a peer with 200 ms RTT, we cannot receive
	// faster than 5 MB/s
	// from a peer with 10 ms RTT, we cannot receive faster than
	// 100 MB/s. This is assumed to be good enough, since bandwidth
	// often is proportional to RTT anyway
	// when setting a download rate limit, all sockets should have
	// their receive buffer set much lower, to say 60 kiB or so
	opt_rcvbuf = opt_sndbuf = 1024 * 1024;
	last_check = 0;
	packet_pool.reserve(MAX_POOLED_PACKETS);
}

struct_utp_context::~struct_utp_context()
{
	// Deleting a socket returns its packets to packet_pool, so the sockets go first.
	utp_sockets.clear();
	for (void *pkt : packet_pool) free(pkt);
}

utp_context* utp_init (int version)
{
	// 2 is the only version of the API
	if (version != 2)
		return NULL;
	utp_context *ctx = new utp_context;
	return ctx;
}

void utp_destroy(utp_context *ctx) {
	if (ctx) delete ctx;
}

void utp_set_callback(utp_context *ctx, int callback_name, utp_callback_t *proc) {
	if (!ctx) return;
	ctx->callbacks[callback_name] = proc;
	// A new clock counts from its own point: held and handed-out times of the old one do not apply.
	if (callback_name == UTP_GET_MILLISECONDS || callback_name == UTP_GET_MICROSECONDS) {
		ctx->time_held = false;
		if (callback_name == UTP_GET_MILLISECONDS) {
			ctx->last_time_ms = 0;
			ctx->floor_ms = false;
		} else {
			ctx->last_time_us = 0;
			ctx->floor_us = false;
			++ctx->us_clock_gen;
		}
	}
}

void* utp_context_set_userdata(utp_context *ctx, void *userdata) {
	if (ctx) ctx->userdata = userdata;
	return ctx ? ctx->userdata : NULL;
}

void* utp_context_get_userdata(utp_context *ctx) {
	return ctx ? ctx->userdata : NULL;
}

int utp_context_set_time(utp_context *ctx, uint64_t now_ms, uint64_t now_us) {
	if (!ctx || ctx->time_held) return 0;
	bool floor = true;
	// The rest of a libutp call in progress uses the new time too.
	ctx->current_ms = utp_clock_floor(now_ms, &ctx->last_time_ms, &floor);
	floor = true;
	ctx->current_us = utp_clock_floor(now_us, &ctx->last_time_us, &floor);
	ctx->floor_ms = ctx->floor_us = true;
	ctx->time_held = true;
	return 1;
}

void utp_context_clear_time(utp_context *ctx) {
	if (ctx) ctx->time_held = false;
}

utp_context_stats* utp_get_context_stats(utp_context *ctx) {
	return ctx ? &ctx->context_stats : NULL;
}

ssize_t utp_write(utp_socket *socket, void *buf, size_t len) {
	struct utp_iovec iovec = { buf, len };
	return utp_writev(socket, &iovec, 1);
}

}

int utp_context_set_option(utp_context *ctx, int opt, int val)
{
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
			if (val < 1) return -1;
			ctx->target_delay = val;
			return 0;

		case UTP_SNDBUF:
			if (val < 1) return -1;
			ctx->opt_sndbuf = val;
			return 0;

		case UTP_RCVBUF:
			if (val < 1) return -1;
			ctx->opt_rcvbuf = val;
			return 0;
	}
	return -1;
}

int utp_context_get_option(utp_context *ctx, int opt)
{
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

void struct_utp_context::log(int level, utp_socket *socket, char const *fmt, ...)
{
	if (!would_log(level)) {
		return;
	}

	va_list va;
	va_start(va, fmt);
	log_impl(level, socket, fmt, va);
	va_end(va);
}

void struct_utp_context::log_unchecked(int level, utp_socket *socket, char const *fmt, ...)
{
	va_list va;
	va_start(va, fmt);
	log_impl(level, socket, fmt, va);
	va_end(va);
}

void struct_utp_context::log_impl(int level, utp_socket *socket, char const *fmt, va_list va)
{
	char buf[LOG_BUF_SIZE];

	if (vsnprintf(buf, sizeof(buf), fmt, va) < 0) return;

	utp_call_log(this, socket, level, reinterpret_cast<const uint8_t *>(buf));
}
