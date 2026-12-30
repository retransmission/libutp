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

#include "utp_socket.h"

// How often utp_check_timeouts() checks a socket's timers, in ms: the timeout and the tail loss
// probe fire at most this late, small next to MIN_RTO.
#define	TIMEOUT_CHECK_INTERVAL	100

// 29 seconds determined from measuring many home NAT devices
#define KEEPALIVE_INTERVAL 29000

// No data fits a window of 0, and a queued packet may not fit a small one: while a write
// or that packet waits for the window to open, ask the peer for it. Without an answer,
// ask again, and give up, when the timeouts below would for a packet. A closed socket
// also gives up once its probes are the longest wait apart, so that a peer that answers
// them cannot keep it for ever (TCP does the same to an orphaned socket). It waits for one
// answer first: the RTO alone may be that long.
// False when the connection left active states (ended or entered close wait).
bool UTPSocket::probe_closed_window()
{
	if ((window_holds_oldest()
		|| (state == CS_CONNECTED_FULL && max_window_user == 0 && cur_window_packets == 0))
		&& window_probe_due()) {
		if ((window_probes > 0 && gives_up(window_probes - 1U, rto << (window_probes - 1U)))
			|| (window_probes == 0 && state == CS_FIN_SENT && window_probe_backoff > 0
				&& window_probe_delay() >= MAX_WINDOW_PROBE_DELAY)) {
			abort_connection(icmp_error >= 0 ? icmp_error : (int)UTP_ETIMEDOUT);
			return false;
		}
		if (peer_half_open()) {
			// A half-open peer gives up after a while: one new byte goes past its window.
			max_window_user = 1;
		} else {
			send_window_probe();
			if (in_close_wait() || state >= CS_RESET) return false;
			const unsigned answer_timeout = rto << window_probes;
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
	const unsigned probe_timeout = 2U * rtt_ms() + 10U;
	const bool rto_due = (int)(ctx->current_ms - rto_timeout) >= 0 && rto_timeout > 0;
	const uint16_t oldest = oldest_seq();
	// Not while the peer's window is closed: it holds back on purpose. Not while the oldest
	// packet is the MTU probe: its ACK may only be late, and the timeout judges its size.
	if (cur_window_packets > 0 && !probe_sent && !timeout_resent && got_rtt && state != CS_FIN_SENT
		&& max_window_user > 0 && (mtu.probe == NULL || outbuf.get(oldest) != mtu.probe)
		&& (rto_due || (int)(ctx->current_ms - last_acked) >= (int)probe_timeout)) {
		OutgoingPacket *pkt = outbuf.get(oldest);
		if (pkt != NULL && pkt->transmissions > 0 && !pkt->need_resend
			&& (rto_due || utp_socket_microseconds(ctx, this) - pkt->time_sent >= uint64_t(probe_timeout) * 1000U)) {
			const uint64_t prev_send_nr = pkt->send_nr;
			log(UTP_LOG_NORMAL, "Tail loss probe. Resend seq_nr:%u", oldest);
			// UTP_LOG_NORMAL may re-enter and close, ACK, or resend the oldest packet.
			if (state >= CS_RESET || in_close_wait() || state == CS_FIN_SENT
				|| probe_sent || timeout_resent || max_window_user == 0)
				return;
			pkt = outbuf.get(oldest);
			if (pkt == NULL || pkt->transmissions == 0 || pkt->need_resend
				|| oldest != oldest_seq() || pkt->send_nr != prev_send_nr)
				return;
			// Arm probe state before send_packet() so a re-entrant UTP_SENDTO ACK sees the probe
			// and leaves no stale state when send_packet() returns.
			probe_sent = true;
			probe_lost_send_nr = loss_cut_exempt(pkt) ? 0 : pkt->send_nr;
			probe_lost_window = pkt->sent_window;
			skip_fast_resend_past(oldest);
			send_packet(pkt);
		}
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

	// Increase RTO
	const unsigned new_timeout = ignore_loss ? retransmit_timeout : retransmit_timeout * 2;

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
	flush_from = oldest_seq();
	for (int i = 0; i < cur_window_packets; ++i) {
		OutgoingPacket *pkt = outbuf.get(seq_nr - i - 1);
		if (pkt == 0 || pkt->transmissions == 0 || pkt->need_resend) continue;
		mark_lost(pkt);
	}

	// the RTO resends the oldest packet below: a later timeout of it is a repeat. Not when
	// it sends it for the first time: no copy of it was in flight, so the RTO set no ssthresh.
	if (!ignore_loss && cur_window_packets > 0) {
		OutgoingPacket *const resent = oldest_packet();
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
			, oldest_seq(), retransmit_timeout
			, (unsigned)max_window, int(cur_window_packets));

		OutgoingPacket *pkt = oldest_packet();
		assert(pkt);

		// Re-send the packet.
		send_packet(pkt);
		skip_fast_resend_past(oldest_seq());
	}

	return true;
}

void UTPSocket::check_timeouts()
{
	#ifdef _DEBUG
	check_invariant();
	#endif

	// this invariant should always be true
	assert(cur_window_packets == 0 || oldest_packet());

	UTP_DEBUG_LOG(log, "CheckTimeouts timeout:%d max_window:%u cur_window:%u "
		"state:%s cur_window_packets:%u",
		(int)(rto_timeout - ctx->current_ms), (unsigned)max_window, (unsigned)cur_window,
		statenames[state], cur_window_packets);

	expire_halving();

	if (!in_close_wait()) flush_packets();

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

		// The RTO is for packets in flight: the window probe above asks for a held one.
		if (window_holds_oldest()) rto_timeout = ctx->current_ms + retransmit_timeout;

		send_tail_loss_probe();
		if (in_close_wait() || state >= CS_RESET) return;

		if ((int)(ctx->current_ms - rto_timeout) >= 0
			&& rto_timeout > 0) {
			if (!retransmit_on_timeout()) return;
		}

		// Mark the socket as writable. If the cwnd has grown, or if the number of
		// bytes in-flight is lower than cwnd, we need to make the socket writable again
		// in case it isn't
		notify_writable();

		const bool connected = state == CS_CONNECTED || state == CS_CONNECTED_FULL;
		if (ack_scheduled() && (connected || state == CS_SYN_RECV)) {
			// Drains outside the read loop may call no utp_issue_deferred_acks().
			send_ack();
		} else if (connected
			&& (int)(ctx->current_ms - last_sent_packet) >= KEEPALIVE_INTERVAL) {
			send_keep_alive();
		}
		break;
	}

	// Close?
	case CS_GOT_FIN:
	case CS_DESTROY_DELAY:
		if ((int)(ctx->current_ms - rto_timeout) >= 0)
			abort_connection(UTP_ECONNRESET);
		else
			flush_packets();
		break;
	// prevent warning
	case CS_UNINITIALIZED:
	case CS_RESET:
	case CS_DESTROY:
		break;
	}
}

// Should be called every 100ms
void utp_check_timeouts(utp_context *ctx)
{
	assert(ctx);
	if (!ctx) return;

	utp_update_clock(ctx);

	if (ctx->current_ms - ctx->last_check < TIMEOUT_CHECK_INTERVAL)
		return;

	ctx->last_check = ctx->current_ms;

	expire_rst_info(ctx);

	ctx->utp_sockets.erase_if(
		[](UTPSocket* conn){
			conn->check_timeouts();
			return conn->state == CS_DESTROY;
		}
	);
}

int utp_context_hold_time(utp_context *ctx)
{
	assert(ctx);
	if (!ctx || ctx->time_held) return 0;
	utp_update_clock(ctx);
	return utp_context_set_time(ctx, ctx->current_ms, utp_socket_microseconds(ctx, NULL));
}
