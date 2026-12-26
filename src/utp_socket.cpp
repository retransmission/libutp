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

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include <algorithm>
#include <limits>

#include "utp_socket.h"

char addrbuf[65];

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
	// the log of a socket that is closed before utp_connect() prints it
	conn->conn_id_recv			= 0;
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
	conn->peer_sent_data		= false;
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
	conn->window_probe_backoff	= 0;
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

int utp_setsockopt(UTPSocket* conn, int opt, int val)
{
	assert(conn);
	if (!conn) return -1;

	switch (opt) {

	case UTP_SNDBUF:
		if (val < 1) return -1;
		conn->opt_sndbuf = val;
		return 0;

	case UTP_RCVBUF:
		if (val < 1) return -1;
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

	assert(conn->state != CS_DESTROY_DELAY
		&& conn->state != CS_FIN_SENT
		&& conn->state != CS_DESTROY);

	#if UTP_DEBUG_LOGGING
	conn->log(UTP_LOG_DEBUG, "UTP_Close in state:%s", statenames[conn->state]);
	#endif

	switch(conn->state) {
	case CS_UNINITIALIZED:
		// not in utp_sockets, so utp_check_timeouts() cannot free it
		delete conn;
		break;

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

utp_socket_stats* utp_get_stats(utp_socket *socket)
{
	assert(socket);
	if (!socket) return NULL;
	socket->_stats.mtu_guess = socket->mtu_floor;
	socket->_stats.mtu_ceiling = socket->mtu_ceiling;
	socket->set_send_limit(socket->send_limit);
	return &socket->_stats;
}
