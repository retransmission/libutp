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
#include <string.h>

#include <algorithm>

#include "utp_socket.h"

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
	if (!bytes) return 0;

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
