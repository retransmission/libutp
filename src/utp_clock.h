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

#ifndef __UTP_CLOCK_H__
#define __UTP_CLOCK_H__

#include <optional>
#include "utp_internal.h"

uint64_t utp_default_get_milliseconds(utp_callback_arguments *args);
uint64_t utp_default_get_microseconds(utp_callback_arguments *args);

static inline bool utp_uses_default_microseconds(const utp_context *ctx) noexcept
{
	return ctx->callbacks[UTP_GET_MICROSECONDS] == &utp_default_get_microseconds;
}

// Cached or held microsecond time when available without calling a custom clock callback.
static inline std::optional<uint64_t> utp_cached_microseconds(const utp_context *ctx) noexcept
{
	if (ctx->time_held) return ctx->last_time_us;
	if (utp_uses_default_microseconds(ctx)) return ctx->current_us;
	return std::nullopt;
}

// Cache the time for the whole API call. A callback may call into another socket, and every socket
// shares current_ms: it holds the context's time, so the clocks get no socket here.
// Only the default microsecond clock is cached; a custom one is read where it is used.
static inline void utp_update_clock(utp_context *ctx)
{
	// A held time is in current_ms and last_time_us already.
	if (ctx->time_held) return;
	if (utp_uses_default_microseconds(ctx)) {
		ctx->current_us = utp_call_get_microseconds(ctx, NULL);
		// The default millisecond clock is the microsecond clock / 1000.
		if (ctx->callbacks[UTP_GET_MILLISECONDS] == &utp_default_get_milliseconds) {
			// utp_context_set_time() may have set a millisecond time ahead of it.
			ctx->current_ms = utp_clock_floor(ctx->current_us / 1000, &ctx->last_time_ms,
				&ctx->floor_ms);
			return;
		}
	}
	ctx->current_ms = utp_call_get_milliseconds(ctx, NULL);
}

static inline uint64_t utp_socket_microseconds(utp_context *ctx, utp_socket *socket)
{
	if (const auto cached = utp_cached_microseconds(ctx)) return *cached;
	return utp_call_get_microseconds(ctx, socket);
}

#endif //__UTP_CLOCK_H__
