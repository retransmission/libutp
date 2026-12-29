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

// @payload: number of bytes to send; at most packet_size - unsent when extending an unsent packet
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

	assert(cur_window_packets < OUTGOING_BUFFER_MAX_SIZE);
	assert(flags == ST_DATA || flags == ST_FIN);

	const size_t packet_size = get_packet_size();
	const size_t header_size = get_header_size();
	const bool by_ref = iovec == NULL;
	OutgoingPacket *pkt = cur_window_packets > 0 ? outbuf.get(seq_nr - 1) : NULL;
	bool append = true;

	// if there's any room left in the last packet in the window
	// and it hasn't been sent yet, fill that frame first
	// Every unsent packet was written the same way as these bytes (UTP_WRITE_REF; and
	// utp_write_ref_copy() leaves the socket copying), so they extend it.
	if (payload && pkt && !pkt->transmissions && pkt->payload < packet_size) {
		assert(pkt->by_ref == by_ref);
		// write_bytes() caps payload to the room left in the unsent packet
		assert(payload <= packet_size - pkt->payload);
		const size_t needed = header_size + (by_ref ? 0 : pkt->payload + payload);
		if (needed > pkt->capacity) {
			// The packet outgrows its buffer: the MTU is above POOLED_PACKET_DATA (from a
			// caller's MTU callback) and a pooled first packet is appended to, or the MTU
			// has grown since the packet was allocated.
			pkt = grow_packet(ctx, pkt, needed, header_size + (by_ref ? 0 : pkt->payload));
			outbuf.put(seq_nr - 1, pkt);
		}
		append = false;
		assert(!pkt->need_resend);
	} else {
		// Create the packet to send.
		pkt = alloc_packet(ctx, header_size + (by_ref ? 0 : payload));
		pkt->by_ref = by_ref && payload > 0;
		pkt->offset = write_offset;
	}

	if (payload && !by_ref) {
		assert(flags == ST_DATA);

		// Fill it with data from the upper layer.
		unsigned char *p = pkt->data + header_size + pkt->payload;
		size_t needed = payload;

		for (size_t i = 0; i < num_iovecs && needed; i++) {
			if (iovec[i].iov_len == 0)
				continue;

			size_t num = std::min(needed, iovec[i].iov_len);
			memcpy(p, iovec[i].iov_base, num);

			p += num;

			iovec[i].iov_len -= num;
			// iovec[i].iov_base += num, without void* arithmetic
			iovec[i].iov_base = (byte*)iovec[i].iov_base + num;
			needed -= num;
		}

		assert(needed == 0);
	}
	pkt->payload += payload;
	pkt->length = header_size + pkt->payload;
	write_offset += payload;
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

	if (flush) flush_packets();
}

static ssize_t write_bytes(utp_socket *conn, struct utp_iovec *iovec, size_t num_iovecs, size_t bytes);

// Write bytes to the UTP socket.  Returns the number of bytes written.
// 0 indicates the socket is no longer writable, -1 indicates an error
// A run of full packets is written before it is flushed. When a UTP_SENDTO callback lowers
// UTP_SNDBUF during that flush, or an API call from UTP_SENDTO reads a clock past the 30-minute
// MTU reset, the whole run is still accepted; the packets the flush does not send wait for an ACK.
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
		const OutgoingPacket *pkt = conn->outbuf.get(conn->seq_nr - i);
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
		const uint16 seq = (conn->oldest_seq() + i) & ACK_NR_MASK;
		OutgoingPacket *pkt = conn->outbuf.get(seq);
		if (pkt == NULL || !pkt->by_ref) continue;

		const size_t header_size = pkt->length - pkt->payload;
		const size_t needed = header_size + pkt->payload;
		if (needed > pkt->capacity) {
			const bool probe = pkt == conn->mtu.probe;
			pkt = grow_packet(conn->ctx, pkt, needed, header_size);
			if (probe) conn->mtu.probe = pkt;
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
	if (!bytes) return 0;

	size_t sent = 0;

	#if UTP_DEBUG_LOGGING
	size_t param = bytes;
	#endif

	if (conn->state != CS_CONNECTED) {
		UTP_DEBUG_LOG(conn->log, "UTP_Write %u bytes = false (not CS_CONNECTED)", (uint)bytes);
		return 0;
	}

	utp_update_clock(conn->ctx);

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

		// Fill an unsent partial packet first without spilling into a new partial one that
		// UTP_NODELAY would send mid-write.
		const size_t unsent = conn->unsent_payload();
		const size_t chunk = unsent > 0 && unsent < packet_size
			? std::min(bytes, packet_size - unsent) : num_to_send;

		// When flush_packets() sends each full packet as soon as it is written, every pass of
		// this loop adds packet_size bytes and one packet to the window, until is_write_full().
		// Count those passes, write their packets, and send them with one flush.
		size_t const packets = chunk == packet_size
			? conn->packets_per_flush(bytes, packet_size) : 1;
		for (size_t i = 1; i <= packets; ++i) {
			bytes -= chunk;
			sent  += chunk;

			UTP_DEBUG_LOG(conn->log, "Writing packet %u of %u. seq_nr:%u ack_nr:%u wnd:%u/%u/%u rcv_win:%u size:%u cur_window_packets:%u",
				(uint)i, (uint)packets, conn->seq_nr, conn->ack_nr,
				(uint)conn->cur_window,
				(uint)conn->max_window, (uint)conn->max_window_user,
				(uint)conn->last_rcv_win, (uint)chunk,
				conn->cur_window_packets);
			conn->write_outgoing_packet(chunk, ST_DATA, iovec, num_iovecs, i == packets);
		}
		// The sendto callback may have closed or aborted the connection, or filled the window.
		// After a close, the next packet written would take the place of the queued FIN.
		if (conn->state != CS_CONNECTED) return sent;
		// sending them may have lowered the floor (mtu_reset())
		packet_size = conn->new_packet_size();
		num_to_send = std::min(bytes, packet_size);

		if (num_to_send == 0) {
			UTP_DEBUG_LOG(conn->log, "UTP_Write %u bytes = true", (uint)param);
			return sent;
		}
	}

	bool full = conn->is_write_full(packet_size);
	if (full) {
		// mark the socket as not being writable.
		conn->state = CS_CONNECTED_FULL;
	}

	UTP_DEBUG_LOG(conn->log, "UTP_Write %u bytes = %s", (uint)bytes, full ? "false" : "true");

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
		// If the last window was 0, send the ACK now; else schedule it
		if (conn->last_rcv_win == 0) {
			utp_update_clock(conn->ctx);
			conn->send_ack();
		} else {
			conn->schedule_ack();
		}
	}
}
