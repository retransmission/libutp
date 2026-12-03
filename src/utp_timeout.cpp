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

#include <algorithm>

#include "utp_socket.h"

// How often utp_check_timeouts() checks a socket's timers, in ms: the timeout and the tail loss
// probe fire at most this late, small next to MIN_RTO.
#define	TIMEOUT_CHECK_INTERVAL	100
// An idle connection's window decays at a timeout only after this many ms without an ACK: the old
// 1 s RTO floor, so a sender that pauses between bursts keeps its window as before MIN_RTO fell.
#define MIN_IDLE_DECAY 1000

#define RST_INFO_TIMEOUT 10000

// 29 seconds determined from measuring many home NAT devices
#define KEEPALIVE_INTERVAL 29000

// End the connection on a RESET, an ICMP error or a timeout, and report
// `err`. A socket the user closed goes to CS_DESTROY to be freed. A socket
// already ended is left alone, so that its error is not repeated.
void UTPSocket::abort_connection(int err)
{
	switch(state) {
		case CS_UNINITIALIZED:
		case CS_IDLE:
		case CS_RESET:
		case CS_DESTROY:
			#if UTP_DEBUG_LOGGING
			log(UTP_LOG_DEBUG, "abort in state %s, ignoring", statenames[state]);
			#endif
			return;

		case CS_DESTROY_DELAY:
		case CS_FIN_SENT:
			state = CS_DESTROY;
			// as in check_timeouts(): with nothing of ours in flight, the
			// connection was done
			if (cur_window_packets == 0) return;
			break;

		default:
			state = CS_RESET;
			break;
	}

	clear_reorder_buffer();

	#if UTP_DEBUG_LOGGING
	log(UTP_LOG_DEBUG, "abort, state %s, error %d", statenames[state], err);
	#endif
	utp_call_on_error(ctx, this, err);
}

// No data fits a window of 0: while a write waits for it to open, ask the peer for it.
// Without an answer, ask again, and give up, when the timeouts below would for a packet.
// False when the connection was aborted.
bool UTPSocket::probe_closed_window()
{
	if (state == CS_CONNECTED_FULL && max_window_user == 0 && cur_window_packets == 0
		&& window_probe_due()) {
		if (window_probes > 0 && gives_up(window_probes - 1U, rto << (window_probes - 1U))) {
			abort_connection(icmp_error >= 0 ? icmp_error : (int)UTP_ETIMEDOUT);
			return false;
		}
		if (peer_half_open()) {
			// A half-open peer gives up after a while: one new byte goes past its window.
			max_window_user = 1;
		} else {
			send_window_probe();
			const uint answer_timeout = rto << window_probes;
			zerowindow_time = ctx->current_ms + answer_timeout;
			++window_probes;
		}
	}

	return true;
}

// Tail loss probe. The peer ACKs what arrives, so two round trips without an ACK for
// any packet, since the oldest packet in flight went out, mean the last packets, or the
// ACKs for them, were lost, and nothing later will arrive to reveal it. Packets from the
// peer that acknowledge nothing new do not count. Resending the oldest unacked packet
// makes the peer ACK either way: it fills the gap, or the peer already has it and ACKs
// again. (A newer packet the peer holds out of order is dropped without an ACK.) That
// ACK lets resend_lost_packets() resend the rest, instead of a timeout resending the
// whole window from a one-packet window. Once a timeout has resent, the timeouts' backoff
// alone paces further resends (timeout_resent is false again after the next ACK).
// The 10 ms cover an ACK the peer holds briefly, and a path under 1 ms, where rtt is 0.
// The probe goes no later than the timeout would (RFC 8985, 7.2): on a path where two
// round trips exceed the timeout, it goes in its place. Then the timeout restarts, so the
// probe's ACK has a round trip to come back (7.3).
void UTPSocket::send_tail_loss_probe()
{
	const uint probe_timeout = 2U * rtt_ms() + 10U;
	const bool rto_due = (int)(ctx->current_ms - rto_timeout) >= 0 && rto_timeout > 0;
	const uint16 oldest = (seq_nr - cur_window_packets) & ACK_NR_MASK;
	// Not while the peer's window is closed: it holds back on purpose. Not while the oldest
	// packet is the MTU probe: its ACK may only be late, and the timeout judges its size.
	if (cur_window_packets > 0 && !probe_sent && !timeout_resent && got_rtt && state != CS_FIN_SENT
		&& max_window_user > 0 && (mtu_probe == NULL || outbuf.get(oldest) != mtu_probe)
		&& (rto_due || (int)(ctx->current_ms - last_acked) >= (int)probe_timeout)) {
		OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(oldest);
		if (pkt != NULL && pkt->transmissions > 0 && !pkt->need_resend
			&& (rto_due || utp_socket_microseconds(ctx, this) - pkt->time_sent >= uint64(probe_timeout) * 1000U)) {
			const uint64 lost_send_nr = pkt->send_nr;
			const uint32 lost_window = pkt->sent_window;
			probe_sent = true;
			log(UTP_LOG_NORMAL, "Tail loss probe. Resend seq_nr:%u", oldest);
			send_packet(pkt);
			probe_lost_send_nr = lost_send_nr;
			probe_lost_window = lost_window;
			skip_fast_resend_past(oldest);
		}
	}
}

// The window cut of a timeout that is a loss of the path
void UTPSocket::cut_window_on_timeout(const int packet_size)
{
	// On Timeout
	duplicate_ack = 0;

	if ((cur_window_packets == 0) && ((int)max_window > packet_size)) {
		// we don't have any packets in-flight, even though
		// we could. This implies that the connection is just
		// idling. No need to be aggressive about resetting the
		// congestion window. Just let it decay by a 3:rd.
		// don't set it any lower than the packet size though
		if ((int)(ctx->current_ms - last_acked) >= MIN_IDLE_DECAY)
			max_window = std::max<size_t>(max_window * 2 / 3, size_t(packet_size));
	} else {
		// With packets in flight, the oldest is in outbuf (the resend below asserts
		// it). Its timed_out bit tells a repeated timeout of these packets from the
		// first. retransmit_count can't: any ACK, a selective one too, clears it, and
		// an MTU probe's timeout counts in it.
		const OutgoingPacket *oldest_pkt = cur_window_packets > 0
			? (OutgoingPacket*)outbuf.get(seq_nr - cur_window_packets) : NULL;
		const bool first_timeout = oldest_pkt != NULL && !oldest_pkt->timed_out;

		// The first timeout of these packets may be spurious: a delay spike, not a
		// loss. Keep the state it replaces, for the first ACK to judge. The timeouts
		// after it, until an ACK, are the same spike's: the first ACK still judges.
		// Not when a packet waits for a resend already: RACK or an earlier timeout
		// found a loss, which an undo would take back.
		if (first_timeout) {
			undo_max_window = max_window;
			undo_slow_start = slow_start;
			undo_ssthresh = ssthresh;
			undo_loss_cuts = _stats.loss_cuts;
			undo_loss_cut_bytes = _stats.loss_cut_bytes;
			undo_loss_cut_send_nr = loss_cut_send_nr;
			bool loss_known = false;
			for (int i = 0; i < cur_window_packets && !loss_known; ++i) {
				const OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(seq_nr - i - 1);
				loss_known = pkt != NULL && pkt->need_resend;
			}
			timeout_undo_pending = !loss_known;
			if (timeout_undo_pending) {
				// Judge only if it was resent once before (the tail loss probe, RACK, a
				// selective ACK or an earlier timeout), which restarted the timeout, and
				// measure from that resend: an ACK echoing an earlier copy answers the
				// original. A probe lost for its size went out once more, unpadded, before
				// any congestion resend. The peer echoes the last packet it took, not the one
				// that filled the gap: measured from the timeout's own resend, a packet of
				// ours reordered behind it would pass a real loss for a delay spike. Resent
				// twice, the first resend's time is gone.
				const uint first_sends = oldest_pkt->lost_for_size ? 2U : 1U;
				timeout_undo_pending = oldest_pkt->transmissions == first_sends + 1;
				undo_first_resend = oldest_pkt->time_sent;
			}
		}

		// Packets in flight timed out, or the window is one packet or less:
		// delay shrank it, or timeouts on an idle connection decayed it.
		// Restart from one packet. Slow start doubles the window, so when data
		// was lost, stop it at half of what was in flight, as TCP does (RFC
		// 5681 3.1). With nothing in flight nothing was lost, so ssthresh
		// stays, as on TCP's restart after idle (RFC 5681 4.1). A repeated
		// timeout of the same packets keeps the ssthresh of the first: the
		// window is already one packet, and halving that would end the next
		// slow start after two. cur_window > 0, so there is an oldest packet.
		if (cur_window > 0 && first_timeout) {
			ssthresh = cur_window / 2;
		}
		// In each case, keep it at two packets of the current size or more (RFC
		// 5681, equation 4): with less, the first ACK ends slow start before the
		// window doubles.
		ssthresh = std::max<size_t>(ssthresh, 2 * size_t(packet_size));
		if ((size_t)packet_size < max_window) {
			++_stats.loss_cuts;
			_stats.loss_cut_bytes += max_window - packet_size;
		}
		max_window = packet_size;
		slow_start = true;
		loss_cut_send_nr = next_send_nr;
	}
}

// The retransmit timeout expired. False when the connection was aborted.
bool UTPSocket::retransmit_on_timeout()
{
	// Half open for SYN_RECV_TIMEOUT. The application holds the socket since
	// UTP_ON_ACCEPT: tell it, and leave the socket for it to close.
	if (state == CS_SYN_RECV) {
		abort_connection(UTP_ETIMEDOUT);
		return false;
	}

	// the window cut below is at the size of the lost packets;
	// mtu_timeout() may lower it
	int const packet_size = get_packet_size();
	bool const ignore_loss = mtu_timeout();

	/*
	OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(seq_nr - cur_window_packets);

	// If there were a lot of retransmissions, force recomputation of round trip time
	if (pkt->transmissions >= 4)
		rtt = 0;
	*/

	// Increase RTO
	const uint new_timeout = ignore_loss ? retransmit_timeout : retransmit_timeout * 2;

	// A SYN gets only 2 resends.
	if (gives_up(retransmit_count, retransmit_timeout)
		|| (state == CS_SYN_SENT && retransmit_count >= 2)) {
		abort_connection(icmp_error >= 0 ? icmp_error : (int)UTP_ETIMEDOUT);
		return false;
	}

	retransmit_timeout = new_timeout;
	rto_timeout = ctx->current_ms + new_timeout;

	if (!ignore_loss) cut_window_on_timeout(packet_size);

	// every packet should be considered lost
	flush_from = seq_nr - cur_window_packets;
	for (int i = 0; i < cur_window_packets; ++i) {
		OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(seq_nr - i - 1);
		if (pkt == 0 || pkt->transmissions == 0 || pkt->need_resend) continue;
		pkt->need_resend = true;
		assert(cur_window >= pkt->payload + pkt->padding);
		cur_window -= pkt->payload + pkt->padding;
		pkt->padding = 0;
	}

	// the RTO resends the oldest packet below: a later timeout of it is a repeat. Not when
	// it sends it for the first time: no copy of it was in flight, so the RTO set no ssthresh.
	if (!ignore_loss && cur_window_packets > 0) {
		OutgoingPacket *const resent = (OutgoingPacket*)outbuf.get(seq_nr - cur_window_packets);
		if (resent->transmissions > 0)
			resent->timed_out = true;
	}

	if (cur_window_packets > 0) {
		// a probe lost for its size is no timeout of the path: no black
		// hole, no dead connection
		if (!ignore_loss) retransmit_count++;
		timeout_resent = true;
		// used in parse_log.py
		log(UTP_LOG_NORMAL, "Packet timeout. Resend. seq_nr:%u. timeout:%u "
			"max_window:%u cur_window_packets:%d"
			, seq_nr - cur_window_packets, retransmit_timeout
			, (uint)max_window, int(cur_window_packets));

		fast_timeout = true;
		timeout_seq_nr = seq_nr;

		OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(seq_nr - cur_window_packets);
		assert(pkt);

		// Re-send the packet.
		send_packet(pkt);
		skip_fast_resend_past((seq_nr - cur_window_packets) & ACK_NR_MASK);
	}

	return true;
}

void UTPSocket::check_timeouts()
{
	#ifdef _DEBUG
	check_invariant();
	#endif

	// this invariant should always be true
	assert(cur_window_packets == 0 || outbuf.get(seq_nr - cur_window_packets));

	#if UTP_DEBUG_LOGGING
	log(UTP_LOG_DEBUG, "CheckTimeouts timeout:%d max_window:%u cur_window:%u "
			 "state:%s cur_window_packets:%u",
			 (int)(rto_timeout - ctx->current_ms), (uint)max_window, (uint)cur_window,
			 statenames[state], cur_window_packets);
	#endif

	if (state != CS_DESTROY) flush_packets();

	switch (state) {
	case CS_FIN_SENT:
		// The peer acked our FIN: the connection is done. It does not end in
		// utp_process_incoming(): the packet with that ACK may be the peer's
		// FIN, which needs an ACK too.
		if (cur_window_packets == 0) {
			state = CS_DESTROY;
			break;
		}
		// fall through
	case CS_SYN_SENT:
	case CS_SYN_RECV:
	case CS_CONNECTED_FULL:
	case CS_CONNECTED: {

		if (!probe_closed_window()) return;

		send_tail_loss_probe();

		if ((int)(ctx->current_ms - rto_timeout) >= 0
			&& rto_timeout > 0) {
			if (!retransmit_on_timeout()) return;
		}

		// Mark the socket as writable. If the cwnd has grown, or if the number of
		// bytes in-flight is lower than cwnd, we need to make the socket writable again
		// in case it isn't
		notify_writable();

		if (state >= CS_CONNECTED && state < CS_GOT_FIN) {
			if ((int)(ctx->current_ms - last_sent_packet) >= KEEPALIVE_INTERVAL) {
				send_keep_alive();
			}
		}
		break;
	}

	// Close?
	case CS_GOT_FIN:
	case CS_DESTROY_DELAY:
		if ((int)(ctx->current_ms - rto_timeout) >= 0) {
			state = (state == CS_DESTROY_DELAY) ? CS_DESTROY : CS_RESET;
			if (cur_window_packets > 0) {
				utp_call_on_error(ctx, this, UTP_ECONNRESET);
			}
		}
		break;
	// prevent warning
	case CS_UNINITIALIZED:
	case CS_IDLE:
	case CS_RESET:
	case CS_DESTROY:
		break;
	}
}

size_t utp_deferred_ack_count(utp_context *ctx)
{
	assert(ctx);
	return ctx ? ctx->ack_sockets.size() : 0;
}

uint64 utp_ack_delay_budget_us(utp_context *ctx, uint64 delay_us, uint64 max_us)
{
	assert(ctx);
	if (!ctx) return 0;

	// Keep a quarter of each window free: room for the rate to grow and for the burst of
	// packets the delayed ACKs release at once.
	constexpr double MaxFill = 0.75;

	uint64 budget = max_us;
	ctx->utp_sockets.for_each([&](UTPSocket const& conn) {
		if (budget == 0) return;
		if (conn.state == CS_SYN_SENT || conn.state == CS_SYN_RECV || conn.state == CS_CONNECTED_FULL) {
			// Never slow a handshake, nor a socket is_full() holds back: it waits for these ACKs.
			budget = 0;
			return;
		}
		size_t const max_send = conn.max_send();
		if (max_send == 0) {
			// The peer's window is closed: the packet that opens it is among those to read.
			budget = 0;
			return;
		}
		if (conn.cur_window == 0) return;

		// How full the window is, by bytes and by packets, whichever is the limit (see is_full()).
		// Count the next packet too: a window with no room for it is full, however little it holds.
		double const fill = std::max(double(conn.cur_window + conn.get_packet_size()) / double(max_send),
			double(conn.cur_window_packets + 1) / double(OUTGOING_BUFFER_MAX_SIZE - 1));
		if (fill >= MaxFill) {
			budget = 0;
			return;
		}

		// The smallest recent RTT: later samples include the wait itself, since the ACK was read
		// late. rtt_hist keeps whole ms, 0 on a LAN: then only the smoothed RTT is left.
		uint64 rtt_us = conn.rtt_us;
		if (conn.shortest_rtt() != 0) rtt_us = std::min<uint64>(rtt_us, uint64(conn.shortest_rtt()) * 1000);
		if (rtt_us == 0) {
			// No RTT sample yet.
			budget = 0;
			return;
		}

		// The socket sent cur_window bytes in one cycle of rtt + delay, so it keeps its rate while
		// rate * (rtt + wait) stays within MaxFill of its window.
		double const wait_us = double(rtt_us + delay_us) * MaxFill / fill - double(rtt_us);
		budget = std::min(budget, wait_us > 0 ? uint64(wait_us) : uint64(0));
	});
	return budget;
}

// Should be called each time the UDP socket is drained
void utp_issue_deferred_acks(utp_context *ctx)
{
	assert(ctx);
	if (!ctx) return;

	// One default clock sample stamps the batch. A custom clock is read per send.
	if (!ctx->ack_sockets.empty() && ctx->callbacks[UTP_GET_MICROSECONDS] == &utp_default_get_microseconds)
		utp_update_clock(ctx, NULL);
	for (size_t i = 0; i < ctx->ack_sockets.size(); i++) {
		UTPSocket *conn = ctx->ack_sockets[i];
		conn->send_ack();
		i--;
	}
}

// Should be called every 100ms
void utp_check_timeouts(utp_context *ctx)
{
	assert(ctx);
	if (!ctx) return;

	utp_update_clock(ctx, NULL);

	if (ctx->current_ms - ctx->last_check < TIMEOUT_CHECK_INTERVAL)
		return;

	ctx->last_check = ctx->current_ms;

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

	ctx->utp_sockets.erase_if(
		[](auto& item){
			auto& conn = item->second;
			conn->check_timeouts();
			return conn->state == CS_DESTROY;
		}
	);
}

int utp_context_hold_time(utp_context *ctx)
{
	assert(ctx);
	if (!ctx || ctx->time_held) return 0;
	utp_update_clock(ctx, NULL);
	return utp_context_set_time(ctx, ctx->current_ms, utp_socket_microseconds(ctx, NULL));
}
