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

#include "utp_internal.h"

uint64 utp_default_get_milliseconds(utp_callback_arguments *args);
uint64 utp_default_get_microseconds(utp_callback_arguments *args);

// Cache the time for the whole API call. A callback may call into another socket, and every socket
// shares current_ms: it holds the context's time, so the millisecond clock gets no socket here.
// Only the default microsecond clock is cached; a custom one is read where it is used.
static inline void utp_update_clock(utp_context *ctx, utp_socket *socket)
{
	if (ctx->callbacks[UTP_GET_MICROSECONDS] == &utp_default_get_microseconds) {
		ctx->current_us = utp_call_get_microseconds(ctx, socket);
		// The default millisecond clock is the microsecond clock / 1000.
		if (ctx->callbacks[UTP_GET_MILLISECONDS] == &utp_default_get_milliseconds) {
			ctx->current_ms = ctx->current_us / 1000;
			return;
		}
	}
	ctx->current_ms = utp_call_get_milliseconds(ctx, NULL);
}

static inline uint64 utp_socket_microseconds(utp_context *ctx, utp_socket *socket)
{
	return ctx->callbacks[UTP_GET_MICROSECONDS] == &utp_default_get_microseconds
		? ctx->current_us : utp_call_get_microseconds(ctx, socket);
}

static inline uint64 utp_socket_milliseconds(utp_context *ctx, utp_socket *socket)
{
	return ctx->callbacks[UTP_GET_MILLISECONDS] == &utp_default_get_milliseconds
		? ctx->current_ms : utp_call_get_milliseconds(ctx, socket);
}

#endif //__UTP_CLOCK_H__
