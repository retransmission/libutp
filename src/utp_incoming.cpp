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
#include <inttypes.h>
#include <stddef.h>
#include <assert.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <time.h>

#include <algorithm>
#include <limits>

#include "utp_ack.h"

// How many packets a packet's ack_nr may be behind the last one acked. A packet further behind is
// dropped: a sender with a spoofed address has to guess ack_nr. An ACK-only packet that late has
// no news: newer ACKs overtook it.
#define ACK_NR_ALLOWED_WINDOW DUPLICATE_ACKS_BEFORE_RESEND
// The same for DATA and FIN once connected. Newer ACKs can overtake them too, but they do have
// news, and the peer takes a drop for a loss. This is one full flight, the limit of RFC 5961,
// section 5.2.
#define DATA_ACK_NR_ALLOWED_WINDOW OUTGOING_BUFFER_MAX_SIZE

// How much older (µs) a peer's ACK may be and still count as one the network reordered. Far
// longer than two ACKs sent close together get swapped by; far shorter than the 71.6 minutes
// after which the 32-bit timestamp wraps and a newer one looks older.
#define WINDOW_REORDER_USEC 1000000


static void utp_register_recv_packet(UTPSocket *conn, size_t len)
{
	++conn->_stats.nrecv;
	conn->_stats.nbytes_recv += len;
	conn->ctx->context_stats._nraw_recv[size_bucket(len)]++;
}


enum class ProbeTimer : uint8_t { KEEP, RELEASE, ARM };

// Returns how the caller should update zerowindow_time once ACK processing has updated rto:
// RELEASE an unsent packet that the new window now fits, ARM a new probe deadline, or KEEP it.
static ProbeTimer update_peer_window(UTPSocket *conn, const PacketFormatV1 *pf1,
	const uint16_t pk_seq_nr, const uint16_t pk_ack_nr, const uint8_t pk_flags,
	const bool overtaken, const bool oldest_acked)
{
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
	// one packet has opened. Take its window, but keep window_ack_nr.
	const bool keepalive = pk_flags == ST_STATE && !newer_ack
		&& conn->cur_window_packets == 0
		&& pk_ack_nr == ((conn->seq_nr - 2) & ACK_NR_MASK);
	// ACKs with the same ack_nr are not ordered by it: while the peer waits for a hole to
	// fill, its SACKs share one ack_nr and its window shrinks, and the network can swap two
	// of them. Nor does ack_nr tell a keepalive from an older ACK that the network reordered.
	// A packet's timestamp is when it was last sent, so skip such an ACK-only packet a little
	// older than the packet the window came from (WINDOW_REORDER_USEC). A keepalive comes long
	// after that packet, so one with the same timestamp is reordered too. 0 is no timestamp.
	const uint32_t pk_usec = pf1->tv_usec;
	const bool reordered = (keepalive ? pk_usec != 0
			: pk_ack_nr == conn->window_ack_nr && pk_usec != conn->window_usec)
		&& (uint32_t)(conn->window_usec - pk_usec) <= WINDOW_REORDER_USEC;
	const bool current = pk_flags == ST_STATE
		? (newer_ack || keepalive) && !reordered
		: !overtaken && !wrapping_compare_less(pk_seq_nr, conn->window_seq_nr, SEQ_NR_MASK)
			&& (pk_seq_nr != conn->window_seq_nr || newer_ack);
	ProbeTimer probe_timer = ProbeTimer::KEEP;
	if (current) {
		const bool held = conn->window_holds_oldest();
		const size_t prev_window = conn->max_window_user;
		conn->max_window_user = pf1->windowsize;
		const bool holds = conn->window_holds_oldest();
		// A resent window probe bypasses outbuf and ack_packet(): raise the fallback RTO here
		// once the peer answers it before the first RTT sample. Also raise an unbacked-off
		// retransmit timeout (e.g. an ST_FIN sent immediately over a zero window) to match.
		if (!conn->got_rtt && conn->window_probes > 1) {
			raise_fallback_rto(conn, conn->rto << (conn->window_probes - 1U));
			if (conn->retransmit_timeout < conn->rto) {
				const unsigned delta = conn->rto - conn->retransmit_timeout;
				conn->retransmit_timeout = conn->rto;
				if (!conn->in_close_wait() && conn->rto_timeout > 0)
					conn->rto_timeout += delta;
			}
		}
		// A peer that takes data again gets the next probe soon. One that answers a probe with
		// a window still too small gets it later each time.
		if (oldest_acked || (!holds && pf1->windowsize >= conn->get_packet_size()))
			conn->window_probe_backoff = 0;
		else if (conn->window_probes > 0
			&& (conn->window_probe_backoff == 0 || conn->window_probe_delay() < MAX_WINDOW_PROBE_DELAY))
			++conn->window_probe_backoff;
		// Releasing a held packet takes precedence: it goes out now, also into a window below a
		// full packet (flush_packets()), and its RTO starts here, not at the last timeout check.
		// Otherwise the window probe is due one window_probe_delay() after the window falls below
		// a full packet. An ACK of a packet puts it off whatever the window: ack_packet() in
		// ack_sent_packets() may raise the packet size above it. So does a probe's answer that
		// still leaves the window too small. A repeated small window does not, nor a repeated 0
		// while a packet is held: a peer that sends it with data of its own would hold ours for
		// good.
		if (held && !holds) {
			probe_timer = ProbeTimer::RELEASE;
		} else if (oldest_acked
			|| (!held && (pf1->windowsize == 0 || prev_window >= conn->get_packet_size()))
			|| (conn->window_probes > 0
				&& (holds || pf1->windowsize < conn->get_packet_size()))) {
			probe_timer = ProbeTimer::ARM;
		}
		conn->window_probes = 0;
		conn->window_seq_nr = pk_seq_nr;
		if (!keepalive)
			conn->window_ack_nr = pk_ack_nr;
		conn->window_usec = pk_usec;
	}
	return probe_timer;
}

// Returns true if this packet completes a connection we opened.
static bool complete_connect(UTPSocket *conn, const uint16_t pk_ack_nr, const uint8_t pk_flags)
{
	bool connected = false;

	// Respond to connect message
	// Switch to CONNECTED state.
	// If this is an ack and we're in still handshaking
	// transition over to the connected state.

	// Incoming connection completion: the peer's first DATA, or its FIN if it
	// closes before sending any. The SYN's source address may be spoofed, so the
	// FIN must ack our SYN-ACK; the ack_nr check in utp_process_incoming() lets through a few older ones.
	if (conn->state == CS_SYN_RECV && (pk_flags == ST_DATA
		|| (pk_flags == ST_FIN && pk_ack_nr == ((conn->seq_nr - 1) & ACK_NR_MASK)))) {
		conn->state = CS_CONNECTED;
		conn->max_window = conn->initial_window();
		// A repeated SYN means our SYN-ACK was lost or the round trip exceeds the initial
		// timeout: raise the fallback RTO as for a resent SYN (RFC 6298, 5.7).
		if (conn->retransmit_count > 0)
			raise_fallback_rto(conn, conn->rto << conn->retransmit_count);
		// it counted the SYN-ACKs resent
		conn->retransmit_count = 0;
		conn->timeout_resent = false;
		// clear the half-open timeout: the first packet written starts the retransmit timeout
		conn->rto_timeout = 0;
	}

	// Outgoing connection completion: utp_process_incoming() lets only the SYN-ACK get here
	if (conn->state == CS_SYN_SENT) {
		conn->state = CS_CONNECTED;
		conn->max_window = conn->initial_window();
		connected = true;
	}

	return connected;
}

// Delivers an in-order packet, and what waited for it in the reorder buffer.
static void deliver_in_order(UTPSocket *conn, const uint8_t *data, const size_t len)
{
	if (len > 0 && conn->state != CS_FIN_SENT) {
		UTP_DEBUG_LOG(conn->log, "Got Data len:%u (rb:%u)", (unsigned)len, (unsigned)utp_call_get_read_buffer_size(conn->ctx, conn));

		// Post bytes to the upper layer
		conn->deliver_payload(data, len);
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

			unsigned wait = 0;
			// on_read may have closed or aborted the connection: then no EOF follows
			if (conn->state == CS_CONNECTED || conn->state == CS_CONNECTED_FULL) {
				conn->state = CS_GOT_FIN;
				wait = (unsigned)clamp<uint64_t>(uint64_t(conn->rto) * 3,
					MIN_CLOSE_WAIT, MAX_CLOSE_WAIT);
				conn->rto_timeout = conn->ctx->current_ms + wait;

				UTP_DEBUG_LOG(conn->log, "Posting EOF");

				utp_call_on_state_change(conn->ctx, conn, UTP_STATE_EOF);
			}

			// if the other end wants to close, ack, at the time after
			// the callbacks so far (delay sample, read, EOF)
			utp_update_clock(conn->ctx);
			if (wait != 0 && conn->in_close_wait())
				conn->extend_close_wait(wait);
			conn->send_ack();
			if (wait != 0 && conn->in_close_wait())
				resend_deferred_losses(conn);
		}

		// Quick get-out in case there is nothing to reorder
		if (conn->reorder_count == 0 || !conn->deliver_held_packet())
			break;
		conn->ack_nr++;
	}

	conn->schedule_ack();
}

// Whether `conn` can still accept incoming DATA or FIN packets and `pk_seq_nr` has not been
// delivered, passed EOF, or already held in the reorder buffer. Sets `seqnr` to its offset past
// the next expected packet.
[[nodiscard]] static bool should_accept_payload(UTPSocket *const conn, const uint16_t pk_seq_nr,
	unsigned &seqnr)
{
	if (conn->state != CS_CONNECTED
		&& conn->state != CS_CONNECTED_FULL
		&& conn->state != CS_FIN_SENT) {
		return false;
	}

	seqnr = conn->past_expected(pk_seq_nr);
	// A callback in utp_process_incoming() or UTP_GET_READ_BUFFER_SIZE handed us a copy of this
	// packet, or UTP_ON_READ has it now.
	if (seqnr >= REORDER_BUFFER_MAX_SIZE || (conn->reading && seqnr == 0)) {
		++conn->_stats.nduprecv;
		conn->schedule_ack();
		return false;
	}

	// Past EOF or already held in the reorder buffer: drop silently (no ACK).
	if (seqnr != 0 && conn->is_reorder_ignored(pk_seq_nr, seqnr)) {
		return false;
	}

	return true;
}

static size_t receive_payload(UTPSocket *conn, const uint16_t pk_seq_nr, const uint8_t pk_flags,
	const uint8_t *data, const uint8_t *packet_end)
{
	if (pk_flags == ST_STATE) {
		// This is a state packet only.
		return 0;
	}

	unsigned seqnr;
	if (!should_accept_payload(conn, pk_seq_nr, seqnr)) {
		return 0;
	}

	const size_t len = (size_t)(packet_end - data);

	// Drop payloads larger than the receive window so a peer ignoring wnd_size cannot grow the
	// application's read buffer without bound. Empty payloads (e.g. a payloadless ST_FIN) and
	// CS_FIN_SENT deliver no bytes to the application.
	if (len > 0 && conn->state != CS_FIN_SENT) {
		const bool fits = conn->get_rcv_window() >= len;
		// UTP_GET_READ_BUFFER_SIZE may have closed, aborted, or re-entered delivery on this socket.
		if (!should_accept_payload(conn, pk_seq_nr, seqnr)) {
			return 0;
		}
		if (!fits && conn->state != CS_FIN_SENT) {
			// Tell the sender our current receive window without acknowledging this packet.
			conn->schedule_ack();
			return 0;
		}
	}

	// Is this a finalize packet?
	if (pk_flags == ST_FIN && !conn->got_fin) {
		UTP_DEBUG_LOG(conn->log, "Got FIN eof_pkt:%u", pk_seq_nr);

		conn->got_fin = true;
		conn->eof_pkt = pk_seq_nr;
		// Discard any packets already buffered past eof_pkt so they neither
		// occupy reorder_bytes nor appear in selective ACKs before ack_nr
		// reaches eof_pkt.
		conn->drop_reorder_past_eof();
	}

	if (seqnr != 0) {
		const UTPSocket::HoldResult held = conn->hold_out_of_order(pk_seq_nr, seqnr, data, len);
		conn->schedule_ack();
		return held == UTPSocket::HoldResult::HELD ? len : 0;
	}
	deliver_in_order(conn, data, len);
	return len;
}

// Process an incoming packet
// syn is true if this is the first packet received. It will cut off parsing
// as soon as the header is done
size_t utp_process_incoming(UTPSocket *conn, const uint8_t *packet, size_t len, bool syn, uint64_t received_us)
{
	utp_register_recv_packet(conn, len);

	utp_update_clock(conn->ctx);

	const PacketFormatV1 *pf1 = (PacketFormatV1*)packet;
	const uint8_t *packet_end = packet + len;

	uint16_t pk_seq_nr = pf1->seq_nr;
	uint16_t pk_ack_nr = pf1->ack_nr;
	uint8_t pk_flags   = pf1->type();

	UTP_DEBUG_LOG(conn->log,
		"Got %s. seq_nr:%u ack_nr:%u state:%s timestamp:%" PRIu64 " reply_micro:%u"
		, flagnames[pk_flags], pk_seq_nr, pk_ack_nr, statenames[conn->state]
		, uint64_t(pf1->tv_usec), (uint32_t)(pf1->reply_micro));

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
	const uint16_t curr_window = conn->cur_window_packets + allowed_window;

	// ignore packets whose ack_nr is invalid. This would imply a spoofed address
	// or a malicious attempt to attach the uTP implementation.
	// acking a packet that hasn't been sent yet!
	// SYN packets have an exception, since there are no previous packets
	if ((pk_flags != ST_SYN || conn->state != CS_SYN_RECV) && 
		(wrapping_compare_less(conn->seq_nr - 1, pk_ack_nr, ACK_NR_MASK)
		|| wrapping_compare_less(pk_ack_nr, conn->seq_nr - 1 - curr_window, ACK_NR_MASK))) {
		UTP_DEBUG_LOG(conn->log, "Invalid ack_nr: %u. our seq_nr: %u last unacked: %u"
			, pk_ack_nr, conn->seq_nr, conn->oldest_seq());
		return 0;
	}

	// BEP 29 connects us only on the SYN-ACK: an ST_STATE that acks the SYN.
	// An earlier DATA or FIN must not ack the SYN or connect us (its seq_nr
	// does not say where the peer's stream starts), and an ST_STATE that
	// does not ack the SYN would connect with the SYN still unacked.
	if (conn->state == CS_SYN_SENT
		&& (pk_flags != ST_STATE || pk_ack_nr != conn->oldest_seq())) {
		UTP_DEBUG_LOG(conn->log, "Ignored %s before the SYN-ACK", flagnames[pk_flags]);
		return 0;
	}

	// DATA or FIN that newer ACKs overtook: take its payload, but not its ack_nr, its selective ACK
	// or its window.
	const bool overtaken = wrapping_compare_less(pk_ack_nr,
		conn->seq_nr - 1 - conn->cur_window_packets - ACK_NR_ALLOWED_WINDOW, ACK_NR_MASK);

	// RSTs are handled earlier, since the connid matches the send id not the recv id
	assert(pk_flags != ST_RESET);

	// TODO: maybe send a ST_RESET if we're in CS_RESET?

	const uint8_t *selack_ptr = NULL;
	const uint8_t *ext_bits = NULL;

	// Unpack UTP packet options
	// Data pointer, past the extension headers
	const uint8_t *const data = parse_extensions(packet, len, overtaken ? NULL : &selack_ptr,
		&ext_bits);
	if (data == NULL) {
		UTP_DEBUG_LOG(conn->log, "Invalid extension chain");

		return 0;
	}
	if (ext_bits != NULL) {
		memcpy(conn->extensions, ext_bits, 8);

		UTP_DEBUG_LOG(conn->log, "got extension bits:%02x%02x%02x%02x%02x%02x%02x%02x",
			conn->extensions[0], conn->extensions[1], conn->extensions[2], conn->extensions[3],
			conn->extensions[4], conn->extensions[5], conn->extensions[6], conn->extensions[7]);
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

	const unsigned seqnr = conn->past_expected(pk_seq_nr);

	// Getting an invalid sequence number?
	if (seqnr >= REORDER_BUFFER_MAX_SIZE) {
		if (seqnr >= (SEQ_NR_MASK + 1) - REORDER_BUFFER_MAX_SIZE && pk_flags != ST_STATE) {
			++conn->_stats.nduprecv;
			conn->schedule_ack();
		}

		UTP_DEBUG_LOG(conn->log, "    Got old Packet/Ack (%u/%u)=%u"
			, pk_seq_nr, conn->ack_nr, seqnr);
		return 0;
	}

	// A copy of the packet that UTP_ON_READ has now
	if (conn->reading && seqnr == 0 && pk_flags != ST_STATE) {
		++conn->_stats.nduprecv;
		conn->schedule_ack();
		return 0;
	}

	// After the early returns so SYNs and dropped packets skip custom clock callbacks.
	const uint64_t time = received_us ? received_us : utp_socket_microseconds(conn->ctx, conn);

	const AckCount count = count_acked(conn, pf1, pk_ack_nr, selack_ptr, time);
	const int acks = count.acks;
	const size_t acked_bytes = count.acked_bytes;
	const int64_t min_rtt = count.min_rtt;
	const bool newly_acked = count.newly_acked;
	const bool oldest_acked = count.oldest_acked;

	if (conn->cur_window_packets > 0 && !overtaken)
		count_duplicate_ack(conn, pf1, pk_ack_nr, pk_flags, selack_ptr, count, time);

	// Judge the timeout on the first ACK of any packet, before ack_sent_packets()
	// and resend_losses() act on the timeout's window and need_resend flags.
	if (newly_acked && conn->undo.pending)
		conn->undo_spurious_timeout(oldest_acked, pf1->tv_usec, pf1->reply_micro);

	UTP_DEBUG_LOG(conn->log, "acks:%d acked_bytes:%u seq_nr:%d cur_window:%u cur_window_packets:%u relative_seqnr:%u max_window:%u min_rtt:%u rtt:%u",
		acks, (unsigned)acked_bytes, conn->seq_nr, (unsigned)conn->cur_window, conn->cur_window_packets,
		seqnr, (unsigned)conn->max_window, (unsigned)(min_rtt / 1000), conn->rtt_ms());

	const uint32_t actual_delay = update_delays(conn, pf1, time, min_rtt);

	// UTP_ON_DELAY_SAMPLE and UTP_ON_CONNECT wait for ack_packet() and
	// selective_ack(): utp_get_rtt() in them reads this ACK's sample
	int delay_sample_ms = -1;

	// Snapshot the transmission boundary before any resend in response to this packet increments
	// next_send_nr, so every resend sent here sits above a cut triggered later in the same packet.
	const uint64_t cut_send_nr = conn->next_send_nr;
	const size_t prev_peer_window = conn->max_window_user;

	// Before the window is taken: a peer that has sent data is not half open (peer_half_open()).
	if (pk_flags == ST_DATA || pk_flags == ST_FIN) conn->peer_sent_data = true;

	const ProbeTimer probe_timer = update_peer_window(conn, pf1, pk_seq_nr, pk_ack_nr, pk_flags,
		overtaken, oldest_acked);

	const bool connected = complete_connect(conn, pk_ack_nr, pk_flags);

	uint16_t sack_resends[MAX_EACK];
	const int sack_nr = ack_sent_packets(conn, pf1, pk_ack_nr, selack_ptr, time, acks,
		sack_resends);

	// Release a held packet, Nagle's tail, or an unsent FIN into even a small window
	// (flush_packets()) with a fresh RTO. Otherwise arm the window probe once every ACK has
	// updated rto, before resend_losses() can invoke UTP_SENDTO callbacks.
	if (probe_timer == ProbeTimer::RELEASE
		|| (conn->cur_window_packets == 1 && conn->oldest_packet()->transmissions == 0
			&& !conn->window_holds_oldest())) {
		conn->zerowindow_time = conn->ctx->current_ms;
		conn->retransmit_timeout = conn->rto;
		if (!conn->in_close_wait())
			conn->rto_timeout = conn->ctx->current_ms + conn->retransmit_timeout;
	} else if (probe_timer == ProbeTimer::ARM) {
		conn->zerowindow_time = conn->ctx->current_ms + conn->window_probe_delay();
	}

	resend_losses(conn, pk_ack_nr, pk_flags, selack_ptr, sack_resends, sack_nr, cut_send_nr);

	if (newly_acked && conn->in_close_wait() && conn->cur_window_packets > 0)
		conn->extend_close_wait(conn->rto);

	// only apply the congestion controller on acks
	// if we don't have a delay measurement, there's
	// no point in invoking the congestion control.
	// An ACK of only resent packets, or a clock step back, gives no round trip:
	// skip the update until we have one, or cap the delay at the smoothed one.
	// After the loss checks above: a halving for loss ends slow start, so the ACK that shows the
	// loss does not double the window.
	if (actual_delay != 0 && acked_bytes >= 1 && conn->got_rtt) {
		const int64_t rtt_cap = min_rtt != AckCount::NO_RTT_SAMPLE ? min_rtt
			: int64_t(std::min<uint64_t>(conn->rtt_us, std::numeric_limits<int64_t>::max()));
		delay_sample_ms = conn->apply_ccontrol(acked_bytes, prev_peer_window, actual_delay,
			rtt_cap, time);
	}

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
	assert(conn->cur_window_packets == 0 || conn->oldest_packet());

	UTP_DEBUG_LOG(conn->log, "acks:%d acked_bytes:%u seq_nr:%u cur_window:%u cur_window_packets:%u ",
		acks, (unsigned)acked_bytes, conn->seq_nr, (unsigned)conn->cur_window, conn->cur_window_packets);

	// The callbacks so far may have handed us other packets of this connection, or a copy of
	// this one, and so moved ack_nr.
	const size_t taken = receive_payload(conn, pk_seq_nr, pk_flags, data, packet_end);

	// An ACK or a window update can make room for queued packets or retransmissions. They go out
	// here, once ack_nr counts this packet, and carry its ACK (send_packet()). The writable
	// callback comes after them: a write in it goes behind the resends.
	conn->flush_packets();
	// utp_read_drained() sends nothing before the SYN-ACK; advertise a window that opened since
	// the SYN if no outgoing packet already carried it.
	if (connected && conn->state < CS_GOT_FIN && !conn->ack_scheduled()
		&& conn->last_rcv_win < conn->opt_rcvbuf) {
		const size_t rcvwin = conn->get_rcv_window();
		if (conn->state < CS_GOT_FIN && rcvwin > conn->last_rcv_win)
			conn->schedule_ack();
	}
	conn->notify_writable();
	return taken;
}
