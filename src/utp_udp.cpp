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

#include <optional>
#include <utility>

#include "utp_socket.h"

// RSTs remembered, to send each only once. A bound on what spoofed packets make us store.
#define RST_INFO_LIMIT 1000
// How long an RST stays remembered after the last packet it answers, in ms
#define RST_INFO_TIMEOUT 10000
// Cap incoming connections accepted from SYNs so a SYN flood cannot exhaust memory.
#define MAX_INCOMING_SOCKETS 3000

static UTPSocket* lookup_by_send_id(utp_context *ctx, PackedSockAddr const& addr,
	uint16_t const recv_id, uint16_t const send_id)
{
	auto* const conn = ctx->utp_sockets.lookup(UTPSocketKey{ addr, recv_id });
	return conn != nullptr && conn->conn_id_send == send_id ? conn : nullptr;
}

// `id` is either our recv id or our send id.
// If it is our send id and we accepted the connection, our recv id is id + 1.
// If it is our send id and we initiated the connection, our recv id is id - 1.
UTPSocket* LookupAdjacent(utp_context *ctx, PackedSockAddr const& addr, uint16_t const id) {
	if (auto* conn = ctx->utp_sockets.lookup(UTPSocketKey{ addr, id }); conn != nullptr)
		return conn;
	if (auto* conn = lookup_by_send_id(ctx, addr, uint16_t(id + 1), id); conn != nullptr)
		return conn;
	return lookup_by_send_id(ctx, addr, uint16_t(id - 1), id);
}

// Whether a socket to `addr` uses `conn_seed` or conn_seed + 1, the two ids of a new connection.
// An id has one socket at most, so a RESET or an ICMP report on it is about that socket.
bool conn_ids_in_use(utp_context *ctx, PackedSockAddr const& addr, uint16_t const conn_seed)
{
	const uint16_t next = uint16_t(conn_seed + 1);
	return ctx->utp_sockets.lookup(UTPSocketKey{ addr, conn_seed }) != nullptr
		|| ctx->utp_sockets.lookup(UTPSocketKey{ addr, next }) != nullptr
		|| lookup_by_send_id(ctx, addr, uint16_t(conn_seed - 1), conn_seed) != nullptr
		|| lookup_by_send_id(ctx, addr, uint16_t(conn_seed + 2), next) != nullptr;
}

// Reports a received packet's overhead: `len` bytes of uTP, and the headers below it.
static void report_received_overhead(UTPSocket *conn, size_t len, bandwidth_type_t type)
{
	// only the statistics callback wants UTP_GET_UDP_OVERHEAD, which costs a call for each packet
	if (conn->ctx->callbacks[UTP_ON_OVERHEAD_STATISTICS])
		utp_call_on_overhead_statistics(conn->ctx, conn, false, len + conn->get_udp_overhead(), type);
}

static bool can_accept_incoming(utp_context *ctx, PackedSockAddr const& addr, uint16_t const id)
{
	if (!ctx->callbacks[UTP_ON_ACCEPT]) {
		UTP_DEBUG_LOG(ctx->log, NULL,
			"rejected incoming connection, UTP_ON_ACCEPT callback not set");
		return false;
	}
	if (ctx->utp_sockets.size() > MAX_INCOMING_SOCKETS) {
		UTP_DEBUG_LOG(ctx->log, NULL,
			"rejected incoming connection, too many uTP sockets %zu",
			std::size(ctx->utp_sockets));
		return false;
	}
	// No RESET: the peer would end the connection that has the id
	if (conn_ids_in_use(ctx, addr, id)) {
		UTP_DEBUG_LOG(ctx->log, NULL,
			"rejected incoming connection, connection id in use");
		return false;
	}
	return true;
}

// Returns 1 if the UDP payload was recognized as a UTP packet, or 0 if it was not
int utp_process_udp(utp_context *ctx, const uint8_t *buffer, size_t len, const struct sockaddr *to, socklen_t tolen)
{
	return utp_process_udp_received(ctx, buffer, len, to, tolen, 0);
}

int utp_process_udp_received(utp_context *ctx, const uint8_t *buffer, size_t len, const struct sockaddr *to, socklen_t tolen, uint64_t received_us)
{
	if (!ctx) return 0;

	if (!buffer) return 0;

	if (!to) return 0;

	const PackedSockAddr addr((const sockaddr_storage*)to, tolen);

	if (len < sizeof(PacketFormatV1)) {
		UTP_DEBUG_LOG(ctx->log, NULL, "recv %s len:%u too small", addrfmt(addr, addrbuf), (unsigned)len);
		return 0;
	}

	const PacketFormatV1 *pf1 = (PacketFormatV1*)buffer;
	const uint8_t version = UTP_Version(pf1);
	const uint16_t id = pf1->connid;

	if (version != 1) {
		UTP_DEBUG_LOG(ctx->log, NULL, "recv %s len:%u version:%u unsupported version", addrfmt(addr, addrbuf), (unsigned)len, version);

		return 0;
	}

	if (parse_extensions(buffer, len) == nullptr) {
		UTP_DEBUG_LOG(ctx->log, NULL, "recv %s len:%u invalid extension chain", addrfmt(addr, addrbuf), (unsigned)len);

		return 0;
	}

	UTP_DEBUG_LOG(ctx->log, NULL, "recv %s len:%u id:%u", addrfmt(addr, addrbuf), (unsigned)len, id);
	UTP_DEBUG_LOG(ctx->log, NULL, "recv id:%u seq_nr:%u ack_nr:%u", id, (unsigned)pf1->seq_nr, (unsigned)pf1->ack_nr);

	const uint8_t flags = pf1->type();

	if (flags == ST_RESET) {
		if (auto* conn = LookupAdjacent(ctx, addr, id); conn != nullptr) {
			UTP_DEBUG_LOG(ctx->log, NULL, "recv RST for existing connection");

			report_received_overhead(conn, len, close_overhead);
			conn->abort_connection((conn->state == CS_SYN_SENT) ? UTP_ECONNREFUSED : UTP_ECONNRESET);
		}
		else {
			UTP_DEBUG_LOG(ctx->log, NULL, "recv RST for unknown connection");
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
			UTP_DEBUG_LOG(ctx->log, NULL, "recv processing");

			const size_t read = utp_process_incoming(conn, buffer, len, false, received_us);
			report_received_overhead(conn, len - read, header_overhead);
			return 1;
		}
	}

	// We have not found a matching socket. Reject a packet that is not a SYN.
	const uint32_t seq_nr = pf1->seq_nr;
	if (flags != ST_SYN) {
		utp_update_clock(ctx);

		for (auto& info : ctx->rst_info) {
			if ((info.connid == id) && (info.addr == addr) && (info.ack_nr == seq_nr)) {
				info.timestamp = ctx->current_ms;

				UTP_DEBUG_LOG(ctx->log, NULL, "recv not sending RST to non-SYN (stored)");

				return 1;
			}
		}

		if (ctx->rst_info.size() > RST_INFO_LIMIT) {
			UTP_DEBUG_LOG(ctx->log, NULL, "recv not sending RST to non-SYN (limit at %tu stored)", std::size(ctx->rst_info));

			return 1;
		}

		UTP_DEBUG_LOG(ctx->log, NULL, "recv send RST to non-SYN (%tu stored)", std::size(ctx->rst_info));

		ctx->rst_info.emplace_back(addr, id, seq_nr, ctx->current_ms);

		UTPSocket::send_rst(ctx, addr, id, seq_nr, utp_call_get_random(ctx, NULL));
		return 1;
	}

	const uint16_t recv_id = uint16_t(id + 1);
	auto const key = UTPSocketKey{ addr, recv_id };
	if (auto* const conn = ctx->utp_sockets.lookup(key); conn != nullptr) {
		// The SYN we accepted, resent: our SYN-ACK was lost. The accept below
		// set ack_nr to its seq_nr, and only the peer's DATA or FIN, which moves us
		// to CS_CONNECTED, advances it. Answer it at most 4 times, the
		// resends that gives_up() asks for.
		if (conn->state == CS_SYN_RECV && conn->ack_nr == seq_nr && conn->retransmit_count < 4) {
			UTP_DEBUG_LOG(ctx->log, NULL, "recv repeated SYN, resend connect ACK");

			const uint32_t syn_usec = pf1->tv_usec;
			const size_t read = utp_process_incoming(conn, buffer, len, true, received_us);
			set_reply_micro(conn, syn_usec, syn_usec == 0 ? 0
				: (received_us ? received_us : utp_socket_microseconds(ctx, conn)));
			report_received_overhead(conn, len - read, header_overhead);
			++conn->retransmit_count;
			conn->rto_timeout = ctx->current_ms + SYN_RECV_TIMEOUT;
			conn->send_ack();
			return 1;
		}

		// No RESET: the peer would end the connection that has the id
		UTP_DEBUG_LOG(ctx->log, NULL, "rejected incoming connection, connection id in use");
		return 1;
	}

	if (!can_accept_incoming(ctx, addr, id))
		return 1;

	UTP_DEBUG_LOG(ctx->log, NULL, "Incoming connection from %s", addrfmt(addr, addrbuf));

	// true means yes, block connection.  false means no, don't block.
	if (utp_call_on_firewall(ctx, to, tolen)) {
		UTP_DEBUG_LOG(ctx->log, NULL,
			"rejected incoming connection, firewall callback returned true");
		return 1;
	}

	const uint16_t init_seq_nr = uint16_t(utp_call_get_random(ctx, NULL));
	utp_update_clock(ctx);

	// Pre-accept callbacks (UTP_ON_FIREWALL, UTP_GET_RANDOM, clock, UTP_LOG) may have
	// changed callbacks or connected a socket that drew either of this connection's ids.
	if (!can_accept_incoming(ctx, addr, id))
		return 1;

	// Create a new UTP socket to handle this new connection
	const uint32_t syn_usec = pf1->tv_usec;
	UTPSocket *conn = utp_create_socket(ctx);
	utp_initialize_socket(conn, addr, id, recv_id, id, init_seq_nr);
	conn->ack_nr = seq_nr;
	conn->window_seq_nr = seq_nr;
	conn->window_ack_nr = (conn->seq_nr - 1) & ACK_NR_MASK;
	conn->window_usec = syn_usec;
	conn->state = CS_SYN_RECV;
	ctx->utp_sockets.add(key, conn);
	UTP_DEBUG_LOG(conn->log, "UTP socket initialized");

	const size_t read = utp_process_incoming(conn, buffer, len, true, received_us);
	conn->rto_timeout = ctx->current_ms + SYN_RECV_TIMEOUT;
	// Snapshot arrival time when no custom clock callback runs before accept (so a slow
	// UTP_ON_ACCEPT does not inflate reply_micro); custom clocks wait until after accept so
	// UTP_ON_ACCEPT can attach socket userdata or install a clock callback first.
	const uint64_t clock_gen = ctx->us_clock_gen;
	const std::optional<uint64_t> arrival_us = received_us
		? std::optional<uint64_t>(received_us) : utp_cached_microseconds(ctx);
	const uint64_t init_delay_ms = conn->last_measured_delay;

	// Before the SYN-ACK: the application may report an ICMP error, or hand us the peer's
	// answer, from UTP_SENDTO. The callbacks for those need a socket it was given.
	utp_call_on_accept(ctx, conn, to, tolen);

	// we report overhead after on_accept(), because the callbacks are setup now
	report_received_overhead(conn, len - read, header_overhead); // SYN

	// Ended in a callback: a SYN-ACK would connect the peer to a dead socket.
	if (conn->state >= CS_RESET) {
		UTP_DEBUG_LOG(ctx->log, NULL, "recv send RST, the accepted socket ended");
		UTPSocket::send_rst(ctx, addr, id, conn->ack_nr, conn->seq_nr);
		return 1;
	}

	UTP_DEBUG_LOG(ctx->log, NULL, "recv send connect ACK");

	// stamp it with the time after the callbacks above
	utp_update_clock(ctx);
	// Skip if a re-entrant packet already updated reply_micro during the callbacks
	// (update_delays() replaces last_measured_delay; a repeated SYN increments retransmit_count).
	if (syn_usec != 0 && conn->last_measured_delay == init_delay_ms
		&& conn->retransmit_count == 0) {
		set_reply_micro(conn, syn_usec, arrival_us && ctx->us_clock_gen == clock_gen
			? *arrival_us : utp_socket_microseconds(ctx, conn));
	}
	conn->send_ack();

	return 1;
}

void expire_rst_info(utp_context *ctx)
{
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
}
