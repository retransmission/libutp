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
#include <stddef.h>
#include <assert.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <limits.h> // for UINT_MAX
#include <time.h>

#include <algorithm>
#include <limits>

#include "utp_socket.h"

#define REORDER_BUFFER_SIZE 32

// How many packets a packet's ack_nr may be behind the last one acked. A packet further behind is
// dropped: a sender with a spoofed address has to guess ack_nr. An ACK-only packet that late has
// no news: newer ACKs overtook it.
#define ACK_NR_ALLOWED_WINDOW DUPLICATE_ACKS_BEFORE_RESEND
// The same for DATA and FIN once connected. Newer ACKs can overtake them too, but they do have
// news, and the peer takes a drop for a loss. This is one full flight, the limit of RFC 5961,
// section 5.2.
#define DATA_ACK_NR_ALLOWED_WINDOW OUTGOING_BUFFER_MAX_SIZE

// How much older (µs) a peer's ACK with the same ack_nr may be and still count as one the
// network reordered. Far longer than two ACKs sent close together get swapped by; far shorter
// than the 71.6 minutes after which the 32-bit timestamp wraps and a newer one looks older.
#define WINDOW_REORDER_USEC 1000000


#define DIV_ROUND_UP(num, denom) ((num + denom - 1) / denom)

static void utp_register_recv_packet(UTPSocket *conn, size_t len)
{
	++conn->_stats.nrecv;
	conn->_stats.nbytes_recv += len;

	if (len <= PACKET_SIZE_MID) {
		if (len <= PACKET_SIZE_EMPTY) {
			conn->ctx->context_stats._nraw_recv[PACKET_SIZE_EMPTY_BUCKET]++;
		} else if (len <= PACKET_SIZE_SMALL) {
			conn->ctx->context_stats._nraw_recv[PACKET_SIZE_SMALL_BUCKET]++;
		} else
			conn->ctx->context_stats._nraw_recv[PACKET_SIZE_MID_BUCKET]++;
	} else {
		if (len <= PACKET_SIZE_BIG) {
			conn->ctx->context_stats._nraw_recv[PACKET_SIZE_BIG_BUCKET]++;
		} else
			conn->ctx->context_stats._nraw_recv[PACKET_SIZE_HUGE_BUCKET]++;
	}
}


// Takes the delay samples of a packet, both ways. Returns the peer's sample of our delay, or 0.
static uint32 update_delays(UTPSocket *conn, const PacketFormatV1 *pf1, const uint64 time, const int64 min_rtt)
{
	uint64 p = pf1->tv_usec;

	conn->last_measured_delay = conn->ctx->current_ms;

	// get delay in both directions
	// record the delay to report back
	const uint32 their_delay = (uint32)(p == 0 ? 0 : time - p);
	conn->reply_micro = their_delay;
	uint32 prev_delay_base = conn->their_hist.delay_base;
	if (their_delay != 0) conn->their_hist.add_sample(their_delay, conn->ctx->current_ms);

	// if their new delay base is less than their previous one
	// we should shift our delay base in the other direction in order
	// to take the clock skew into account
	if (prev_delay_base != 0 &&
		wrapping_compare_less(conn->their_hist.delay_base, prev_delay_base, TIMESTAMP_MASK)) {
		// never adjust more than 10 milliseconds
		if (prev_delay_base - conn->their_hist.delay_base <= 10000) {
			conn->our_hist.shift(prev_delay_base - conn->their_hist.delay_base);
		}
	}

	const uint32 actual_delay = (uint32(pf1->reply_micro)==INT_MAX?0:uint32(pf1->reply_micro));

	// if the actual delay is 0, it means the other end
	// hasn't received a sample from us yet, and doesn't
	// know what it is. We can't update out history unless
	// we have a true measured sample
	if (actual_delay != 0) {
		conn->our_hist.add_sample(actual_delay, conn->ctx->current_ms);

		update_average_delay(conn, actual_delay);
	}

	// if our new delay base is less than our previous one
	// we should shift the other end's delay base in the other
	// direction in order to take the clock skew into account
	// This is commented out because it creates bad interactions
	// with our adjustment in the other direction. We don't really
	// need our estimates of the other peer to be very accurate
	// anyway. The problem with shifting here is that we're more
	// likely shift it back later because of a low latency. This
	// second shift back would cause us to shift our delay base
	// which then get's into a death spiral of shifting delay bases
/*	if (prev_delay_base != 0 &&
		wrapping_compare_less(conn->our_hist.delay_base, prev_delay_base)) {
		// never adjust more than 10 milliseconds
		if (prev_delay_base - conn->our_hist.delay_base <= 10000) {
			conn->their_hist.Shift(prev_delay_base - conn->our_hist.delay_base);
		}
	}
*/

	// if the delay estimate exceeds the RTT, adjust the base_delay to
	// compensate
	assert(min_rtt >= 0);
	if (int64(conn->our_hist.get_value()) > min_rtt) {
		conn->our_hist.shift((uint32)(conn->our_hist.get_value() - min_rtt));
	}

	return actual_delay;
}

// What one ACK newly acks, cumulatively and selectively.
struct AckCount {
	int acks;
	size_t acked_bytes;
	int64 min_rtt;
	bool oldest_acked, newly_acked, sack_empty;
	uint64 max_sacked_send_nr;
};

static AckCount count_acked(UTPSocket *conn, const PacketFormatV1 *pf1, const uint16 pk_ack_nr,
	const byte *selack_ptr, const uint64 time)
{
	// Process acknowledgment
	// acks is the number of packets that was acked
	int acks = (pk_ack_nr - (conn->seq_nr - 1 - conn->cur_window_packets)) & ACK_NR_MASK;

	// this happens when we receive an old ack nr
	if (acks > conn->cur_window_packets) acks = 0;

	// figure out how many bytes were acked
	size_t acked_bytes = 0;
	bool newly_acked = false;

	// the minimum rtt of all acks
	// this is the upper limit on the delay we get back
	// from the other peer. Our delay cannot exceed
	// the rtt of the packet. If it does, clamp it.
	// this is done in apply_ledbat_ccontrol()
	int64 min_rtt = std::numeric_limits<int64_t>::max();

	for (int i = 0; i < acks; ++i) {
		uint32 seq = (conn->seq_nr - conn->cur_window_packets + i) & ACK_NR_MASK;
		OutgoingPacket *pkt = (OutgoingPacket*)conn->outbuf.get(seq);
		if (pkt == 0 || pkt->transmissions == 0) continue;
		assert((int)(pkt->payload) >= 0);
		newly_acked = true;
		acked_bytes += pkt->payload;

		// Only a packet sent once gives a round trip: a resent packet's time_sent is its
		// last resend, and the ACK may answer an earlier copy (Karn's rule). The delay
		// estimate is capped at this round trip, so a short one would shift the delay base.
		if (pkt->transmissions == 1) {
			// in case our clock is not monotonic
			if (pkt->time_sent < time)
				min_rtt = std::min<int64>(min_rtt, time - pkt->time_sent);
			else
				min_rtt = std::min<int64>(min_rtt, 50000);
		}
	}

	const bool oldest_acked = newly_acked;
	const bool sack_empty = selack_ptr != NULL && sack_is_empty(selack_ptr, selack_ptr[-1]);
	uint64 max_sacked_send_nr = 0;
	if (selack_ptr != NULL) {
		conn->peer_sent_sack = true;
		if (!sack_empty) {
			acked_bytes += conn->selective_ack_bytes((pk_ack_nr + 2) & ACK_NR_MASK,
				selack_ptr, selack_ptr[-1], min_rtt, time, pf1->tv_usec, pf1->reply_micro, newly_acked, max_sacked_send_nr);
		}
	}

	return { acks, acked_bytes, min_rtt, oldest_acked, newly_acked, sack_empty, max_sacked_send_nr };
}

// if we get the same ack_nr as in the last packet
// increase the duplicate_ack counter, otherwise reset
// it to 0.
// It's important to only count ACKs in ST_STATE packets. Any other
// packet (primarily ST_DATA) is likely to have been sent because of the
// other end having new outgoing data, not in response to incoming data.
// For instance, if we're receiving a steady stream of payload with no
// outgoing data, and we suddently have a few bytes of payload to send (say,
// a bittorrent HAVE message), we're very likely to see 3 duplicate ACKs
// immediately after sending our payload packet. This effectively disables
// the fast-resend on duplicate-ack logic for bi-directional connections
// (except in the case of a selective ACK). This is in line with BSD4.4 TCP
// implementation.
// An ACK that changes the window is a window update (RFC 5681, section 2),
// and one before the oldest packet went out is not about it. Nor is one that
// answers a copy of a packet the peer already had, one of our resends: its
// timestamps echo a packet sent before the oldest (the timestamp heuristic of
// RFC 6582, section 4.2), or it carries no selective ACK from a peer that adds
// one whenever it holds packets past a hole, as a peer does until it closes:
// until its FIN arrives, its ACKs say whether it does (see reported_end in resend_losses()).
// An ACK with a selective ACK counts only if it acks a packet not acked before
// (RFC 6675, section 2): the peer also sends one, unchanged, for a copy of a
// packet it already acked. Once the oldest was resent, that packet must have
// gone out after the resend, or the ACK says nothing of the resend. One with
// no bit set counts while more packets sent after the oldest packet's last
// send sit past the mask's reported bits (an older libutp's reports on 30)
// than duplicate ACKs were counted. If the oldest was resent and there are no
// timestamps, it must also come a round trip after the resend.
static void count_duplicate_ack(UTPSocket *conn, const PacketFormatV1 *pf1, const uint16 pk_ack_nr,
	const uint8 pk_flags, const byte *selack_ptr, const AckCount &count, const uint64 time)
{
	const bool sack_empty = count.sack_empty;
	const bool newly_acked = count.newly_acked;
	const uint64 max_sacked_send_nr = count.max_sacked_send_nr;

	// in outbuf while cur_window_packets > 0, but maybe not sent yet
	const OutgoingPacket *oldest_pkt = (OutgoingPacket*)conn->outbuf.get(conn->seq_nr - conn->cur_window_packets);
	const uint32 peer_time = pf1->tv_usec;
	const uint32 reply_micro = pf1->reply_micro;
	if (pk_ack_nr == ((conn->seq_nr - conn->cur_window_packets - 1) & ACK_NR_MASK)
		&& pk_flags == ST_STATE
		&& pf1->windowsize == conn->max_window_user
		&& oldest_pkt->transmissions > 0
		&& (!has_timestamps(peer_time, reply_micro)
			|| echoes_send_since(oldest_pkt->time_sent, peer_time, reply_micro))
		&& (selack_ptr != NULL
			? (sack_empty
				? conn->answers_last_send(oldest_pkt, time, peer_time, reply_micro)
					&& conn->sent_after_past_sack(oldest_pkt->send_nr, sack_reported_bits(selack_ptr[-1])) > conn->duplicate_ack
				: (oldest_pkt->transmissions == 1 ? newly_acked : max_sacked_send_nr > oldest_pkt->send_nr))
			: !conn->peer_sent_sack || conn->got_fin)) {
		++conn->duplicate_ack;
		// It's likely that the probe was rejected due to its size, but we haven't got an
		// ICMP report back yet. Duplicate ACKs of an older packet say nothing about the
		// probe: its own ACK, duplicate ACKs or timeout settle it
		if (conn->duplicate_ack == DUPLICATE_ACKS_BEFORE_RESEND)
			conn->mtu_packet_lost(oldest_pkt, "DUPACK");
	} else {
		conn->duplicate_ack = 0;
	}
}

static void fast_timeout_retry(UTPSocket *conn, const int acks)
{
	// Fast timeout-retry. Only an ACK of a packet of the timed-out flight moves it on. A
	// duplicate ACK changes nothing here; let through, it would end the mode whenever
	// fast_resend_seq_nr has moved past the oldest packet.
	if (conn->fast_timeout && acks > 0) {

		#if UTP_DEBUG_LOGGING
		conn->log(UTP_LOG_DEBUG, "Fast timeout %u,%u,%u?", (uint)conn->cur_window, conn->seq_nr - conn->timeout_seq_nr, conn->timeout_seq_nr);
		#endif

		const uint16 oldest = (conn->seq_nr - conn->cur_window_packets) & ACK_NR_MASK;
		// Resend the oldest packet while it is the next one this mode resends. Once the
		// timeout's flight is acked, the mode ends.
		if (oldest == conn->fast_resend_seq_nr
			&& wrapping_compare_less(oldest, conn->timeout_seq_nr, ACK_NR_MASK)) {
			// Resend the oldest packet if the timeout marked it and nothing has resent it
			// since: the timeout itself resent the oldest, and flush_packets() resends the
			// rest of the flight as the window opens. A resend clears need_resend.
			// Only check_timeouts() marks packets, so new data sent after the timeout is
			// never resent here.
			// This moves fast_resend_seq_nr only past a packet it resends. If a resend by
			// flush_packets() is lost, three duplicate ACKs without a selective ACK must
			// still be able to resend the packet.
			OutgoingPacket *pkt = (OutgoingPacket*)conn->outbuf.get(oldest);
			if (pkt && pkt->transmissions > 0 && pkt->need_resend) {

				#if UTP_DEBUG_LOGGING
				conn->log(UTP_LOG_DEBUG, "Packet %u fast timeout-retry.", oldest);
				#endif

				++conn->_stats.fastrexmit;

				conn->fast_resend_seq_nr++;
				conn->send_packet(pkt);
			}
		} else {
			conn->fast_timeout = false;
		}
	}
}

// The packets an ACK sends at once: the tail Nagle held, unless the peer's window holds it, and the
// next resend after a timeout. They carry ack_nr.
static void send_for_ack(UTPSocket *const conn, const int acks)
{
	// flush Nagle, unless the peer's window holds the packet
	if (conn->cur_window_packets == 1 && !conn->window_holds_oldest()) {
		OutgoingPacket *pkt = (OutgoingPacket*)conn->outbuf.get(conn->seq_nr - 1);
		// do we still have quota?
		if (pkt->transmissions == 0) {
			conn->send_packet(pkt);
		}
	}

	fast_timeout_retry(conn, acks);
}

static void ack_sent_packets(UTPSocket *conn, const PacketFormatV1 *pf1, const uint16 pk_ack_nr,
	const uint64 time, const int acks, UTPSocket::DelayCredit &credit)
{
	// Update fast resend counter
	conn->skip_fast_resend_past(pk_ack_nr);

	#if UTP_DEBUG_LOGGING
	conn->log(UTP_LOG_DEBUG, "fast_resend_seq_nr:%u", conn->fast_resend_seq_nr);
	#endif

	for (int i = 0; i < acks; ++i) {
		int ack_status = conn->ack_packet(conn->seq_nr - conn->cur_window_packets, time, pf1->tv_usec, pf1->reply_micro, credit);
		// if ack_status is 0, the packet was acked.
		// if acl_stauts is 1, it means that the packet had already been acked
		// if it's 2, the packet has not been sent yet
		// We need to break this loop in the latter case. This could potentially
		// happen if we get an ack_nr that does not exceed what we have stuffed
		// into the outgoing buffer, but does exceed what we have sent
		if (ack_status == 2) {
			#ifdef _DEBUG
			OutgoingPacket* pkt = (OutgoingPacket*)conn->outbuf.get(conn->seq_nr - conn->cur_window_packets);
			assert(pkt->transmissions == 0);
			#endif

			break;
		}
		conn->cur_window_packets--;

		#if UTP_DEBUG_LOGGING
		conn->log(UTP_LOG_DEBUG, "decementing cur_window_packets:%u", conn->cur_window_packets);
		#endif

	}

	// packets in front of this may have been acked by a
	// selective ack (EACK). Keep decreasing the window packet size
	// until we hit a packet that is still waiting to be acked
	// in the send queue
	// this is especially likely to happen when the other end
	// has the EACK send bug older versions of uTP had
	while (conn->cur_window_packets > 0 && !conn->outbuf.get(conn->seq_nr - conn->cur_window_packets)) {
		conn->cur_window_packets--;

		#if UTP_DEBUG_LOGGING
		conn->log(UTP_LOG_DEBUG, "decementing cur_window_packets:%u", conn->cur_window_packets);
		#endif

	}

	#ifdef _DEBUG
	if (conn->cur_window_packets == 0)
		assert(conn->cur_window == 0);
	#endif

	// this invariant should always be true
	assert(conn->cur_window_packets == 0 || conn->outbuf.get(conn->seq_nr - conn->cur_window_packets));

	// DATA and FIN send these later, after any move of ack_nr.
	if (pf1->type() == ST_STATE) send_for_ack(conn, acks);
}

static void resend_losses(UTPSocket *conn, const PacketFormatV1 *pf1, const uint16 pk_ack_nr,
	const uint8 pk_flags, const byte *selack_ptr, const uint64 time, const uint64 cut_send_nr,
	UTPSocket::DelayCredit &credit)
{
	// Process selective acknowledgent
	if (selack_ptr != NULL) {
		conn->selective_ack(pk_ack_nr + 2, selack_ptr, selack_ptr[-1], time, pf1->tv_usec, pf1->reply_micro, cut_send_nr, credit);
	}

	// Three duplicate ACKs: the oldest packet in flight is lost. It goes out
	// after selective_ack() (which clears duplicate_ack via send_packet() when
	// it resends oldest) and with the delay this ACK reported. Without a
	// selective ACK, fast_resend_seq_nr prevents resending oldest twice.
	// A lost MTU probe was counted as lost in count_duplicate_ack(); it is resent without
	// UTP_UDP_DONTFRAG, as every resend is, and the window is kept.
	if (conn->cur_window_packets > 0 && conn->duplicate_ack == DUPLICATE_ACKS_BEFORE_RESEND) {
		const uint oldest = (conn->seq_nr - conn->cur_window_packets) & ACK_NR_MASK;
		// duplicate_ack counts only once this packet was sent
		OutgoingPacket *pkt = (OutgoingPacket*)conn->outbuf.get(oldest);
		if (selack_ptr != NULL || ((oldest - conn->fast_resend_seq_nr) & ACK_NR_MASK) <= OUTGOING_BUFFER_MAX_SIZE) {
			conn->resend_lost(oldest, pkt, cut_send_nr);
		}
	}

	// The ACK reports on the packet after pk_ack_nr, and a selective ACK on as many more as
	// its mask has bits for (sack_reported_bits()). The peer adds a selective ACK to an ST_STATE
	// whenever it holds packets out of order; an older libutp stops once it has sent its FIN
	// (its send_ack() tests state < CS_GOT_FIN). So an ST_STATE without one, before the peer's FIN, reports
	// on every packet sent: none past pk_ack_nr has arrived. Other packets say nothing past
	// pk_ack_nr + 1. A FIN still on its way is missed: until it arrives, which takes the peer's
	// timeout if it was lost, RACK may resend the packets the peer holds, up to the halved window
	// at once. A reordered ST_STATE, older than an ACK already handled, tells nothing of what the
	// peer holds now.
	const bool current_ack = ((pk_ack_nr + 1) & ACK_NR_MASK)
		== ((conn->seq_nr - conn->cur_window_packets) & ACK_NR_MASK);
	const uint16 reported_end = selack_ptr != NULL ? pk_ack_nr + 2 + sack_reported_bits(selack_ptr[-1])
		: pk_flags == ST_STATE && !conn->got_fin && current_ack ? conn->seq_nr : pk_ack_nr + 2;
	conn->resend_lost_packets(reported_end, cut_send_nr);
	// A loss that this ACK showed halved the window for every packet the ACK covers.
	if (conn->loss_cut_send_nr >= cut_send_nr)
		credit = {};
}

static void update_peer_window(UTPSocket *conn, const PacketFormatV1 *pf1, const uint16 pk_seq_nr,
	const uint16 pk_ack_nr, const uint8 pk_flags, const bool overtaken, const int acks)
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
	// older than the packet the window came from (WINDOW_REORDER_USEC).
	const uint32 pk_usec = pf1->tv_usec;
	const bool reordered = (pk_ack_nr == conn->window_ack_nr || keepalive)
		&& pk_usec != conn->window_usec
		&& (uint32)(conn->window_usec - pk_usec) <= WINDOW_REORDER_USEC;
	const bool current = pk_flags == ST_STATE
		? (newer_ack || keepalive) && !reordered
		: !overtaken && !wrapping_compare_less(pk_seq_nr, conn->window_seq_nr, SEQ_NR_MASK)
			&& (pk_seq_nr != conn->window_seq_nr || newer_ack);
	if (current) {
		const bool held = conn->window_holds_oldest();
		// A peer that takes data again gets the next probe soon. One that answers a probe with
		// a window still too small gets it later each time.
		if (acks > 0 || pf1->windowsize >= conn->get_packet_size())
			conn->window_probe_backoff = 0;
		else if (conn->window_probes > 0 && conn->window_probe_delay() < MAX_WINDOW_PROBE_DELAY)
			++conn->window_probe_backoff;
		// The window probe is due this long after the window falls below a full packet. An ACK
		// of a packet puts it off whatever the window: ack_packet() in ack_sent_packets() may raise the packet
		// size above it. A small window that repeats does not: a peer that sends it with data
		// of its own would hold ours for good.
		if (acks > 0 || pf1->windowsize == 0 || conn->max_window_user >= conn->get_packet_size())
			conn->zerowindow_time = conn->ctx->current_ms + conn->window_probe_delay();
		conn->max_window_user = pf1->windowsize;
		// A probe's answer that still holds the queued packet: ask again after the delay.
		if (conn->window_probes > 0 && conn->window_holds_oldest())
			conn->zerowindow_time = conn->ctx->current_ms + conn->window_probe_delay();
		conn->window_probes = 0;
		// The held packet goes out now: its RTO starts here, not at the last timeout check.
		if (held && !conn->window_holds_oldest())
			conn->rto_timeout = conn->ctx->current_ms + conn->retransmit_timeout;
		conn->window_seq_nr = pk_seq_nr;
		if (!keepalive)
			conn->window_ack_nr = pk_ack_nr;
		conn->window_usec = pk_usec;
	}
}

// Returns true if this packet completes a connection we opened.
static bool complete_connect(UTPSocket *conn, const uint16 pk_ack_nr, const uint8 pk_flags)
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
		// it counted the SYN-ACKs resent
		conn->retransmit_count = 0;
		conn->timeout_resent = false;
		// clear the half-open timeout: the first packet written starts the retransmit timeout
		conn->rto_timeout = 0;
	}

	// Outgoing connection completion
	if (pk_flags == ST_STATE && conn->state == CS_SYN_SENT)	{
		conn->state = CS_CONNECTED;
		conn->max_window = conn->initial_window();
		connected = true;
	}

	return connected;
}

// Delivers an in-order packet, and what waited for it in the reorder buffer.
static void deliver_in_order(UTPSocket *conn, const byte *data, const size_t len, const int acks)
{
	size_t count = len;
	if (count > 0 && conn->state != CS_FIN_SENT) {

		#if UTP_DEBUG_LOGGING
		conn->log(UTP_LOG_DEBUG, "Got Data len:%u (rb:%u)", (uint)count, (uint)utp_call_get_read_buffer_size(conn->ctx, conn));
		#endif

		// Post bytes to the upper layer
		conn->deliver_payload(data, count);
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

			// on_read may have closed or aborted the connection: then no EOF follows
			if (conn->state == CS_CONNECTED || conn->state == CS_CONNECTED_FULL) {
				conn->state = CS_GOT_FIN;
				conn->rto_timeout = conn->ctx->current_ms + std::min<uint>(conn->rto * 3, 60);


				#if UTP_DEBUG_LOGGING
				conn->log(UTP_LOG_DEBUG, "Posting EOF");
				#endif

				utp_call_on_state_change(conn->ctx, conn, UTP_STATE_EOF);
			}

			// if the other end wants to close, ack, at the time after
			// the callbacks so far (delay sample, read, EOF)
			utp_update_clock(conn->ctx, conn);
			conn->send_ack();
		}

		// Quick get-out in case there is nothing to reorder
		if (conn->reorder_count == 0)
			break;

		// Check if there are additional buffers in the reorder buffers
		// that need delivery.
		byte *const pp = (byte*)conn->take_reorder_entry(conn->ack_nr + 1);
		if (pp == NULL)
			break;
		count = *(uint*)pp;
		if (count > 0 && conn->state != CS_FIN_SENT) {
			// Pass the bytes to the upper layer
			conn->deliver_payload(pp + sizeof(uint), count);
		}
		conn->ack_nr++;

		// Free the element from the reorder buffer
		free_inbuf_entry(pp);
	}

	// on_read and on_state_change above may have closed the socket
	if (conn->state != CS_DESTROY) send_for_ack(conn, acks);
	// After send_for_ack(): a tail or a resend may be lost, so the ACK goes on its own too. A
	// new packet flush_packets() sends carries it instead (send_packet()).
	conn->schedule_ack();
	if (conn->state != CS_DESTROY) conn->flush_packets();
	conn->notify_writable();
}

// Getting an out of order packet.
// The packet needs to be remembered and rearranged later.
// Returns len if it keeps the packet, and 0 if it drops it.
static size_t hold_out_of_order(UTPSocket *conn, const uint16 pk_seq_nr, const uint seqnr, const byte *data,
	const size_t len)
{
	// if we have received a FIN packet, and the EOF-sequence number
	// is lower than the sequence number of the packet we just received
	// something is wrong.
	if (conn->got_fin && wrapping_compare_less(conn->eof_pkt, pk_seq_nr, SEQ_NR_MASK)) {

		#if UTP_DEBUG_LOGGING
		conn->log(UTP_LOG_DEBUG, "Got an invalid packet sequence number, past EOF "
			"reorder_count:%u len:%u (rb:%u)",
			conn->reorder_count, (uint)len, (uint)utp_call_get_read_buffer_size(conn->ctx, conn));
		#endif
		return 0;
	}

	// we need to grow the circle buffer before we
	// check if the packet is already in here, so that
	// we don't end up looking at an older packet (since
	// the indices wraps around).
	// The peer sets seqnr: the REORDER_BUFFER_MAX_SIZE check in receive_payload() limits the growth.
	conn->inbuf.ensure_size(pk_seq_nr + 1, seqnr + 1);

	// Has this packet already been received? (i.e. a duplicate)
	// If that is the case, just discard it.
	if (conn->inbuf.get(pk_seq_nr) != NULL) {
		++conn->_stats.nduprecv;

		return 0;
	}

	// In CS_FIN_SENT nothing more is read, so track only the sequence number.
	const size_t held = conn->state == CS_FIN_SENT ? 0 : len;

	// Drop a payload past the cap without SACKing it, so the peer resends it.
	if (held > 0 && conn->reorder_bytes + held > conn->reorder_cap()) {

		#if UTP_DEBUG_LOGGING
		conn->log(UTP_LOG_DEBUG, "Got out of order data past reorder buffer cap "
			"reorder_count:%u reorder_bytes:%u len:%u", conn->reorder_count,
			(uint)conn->reorder_bytes, (uint)held);
		#endif
		conn->schedule_ack();
		return 0;
	}

	// Allocate memory to fit the packet that needs to re-ordered, or store
	// the empty sentinel when no payload bytes need to be kept.
	void *mem = &reorder_empty_marker;
	if (held > 0) {
		byte *const buf = (byte*)malloc(held + sizeof(uint));
		if (buf == NULL) {
			conn->schedule_ack();
			return 0;
		}
		*(uint*)buf = (uint)held;
		memcpy(buf + sizeof(uint), data, held);
		mem = buf;
	}

	// Insert into reorder buffer and increment the count
	// of # of packets to be reordered.
	// we add one to seqnr in order to leave the last
	// entry empty, that way the assert in send_state
	// is valid. we have to add one to seqnr too, in order
	// to make the circular buffer grow around the correct
	// point (which is conn->ack_nr + 1).
	assert(conn->inbuf.get(pk_seq_nr) == NULL);
	assert((pk_seq_nr & conn->inbuf.mask) != ((conn->ack_nr+1) & conn->inbuf.mask));
	conn->inbuf.put(pk_seq_nr, mem);
	conn->reorder_count++;
	conn->reorder_bytes += held;

	#if UTP_DEBUG_LOGGING
	conn->log(UTP_LOG_DEBUG, "Got out of order data reorder_count:%u len:%u (rb:%u)",
		conn->reorder_count, (uint)held, (uint)utp_call_get_read_buffer_size(conn->ctx, conn));
	#endif

	conn->schedule_ack();

	return len;
}

static size_t receive_payload(UTPSocket *conn, const uint16 pk_seq_nr, const uint8 pk_flags,
	const uint seqnr, const byte *data, const byte *packet_end, const int acks)
{
	if (pk_flags == ST_STATE) {
		// This is a state packet only.
		return 0;
	}

	// The connection is not in a state that can accept data?
	if (conn->state != CS_CONNECTED &&
		conn->state != CS_CONNECTED_FULL &&
		conn->state != CS_FIN_SENT) {
		return 0;
	}

	conn->peer_sent_data = true;

	// A callback in utp_process_incoming() handed us a copy of this packet.
	if (seqnr >= REORDER_BUFFER_MAX_SIZE) {
		++conn->_stats.nduprecv;
		conn->schedule_ack();
		return 0;
	}

	// Is this a finalize packet?
	if (pk_flags == ST_FIN && !conn->got_fin) {

		#if UTP_DEBUG_LOGGING
		conn->log(UTP_LOG_DEBUG, "Got FIN eof_pkt:%u", pk_seq_nr);
		#endif

		conn->got_fin = true;
		conn->eof_pkt = pk_seq_nr;
		// Discard any packets already buffered past eof_pkt so they neither
		// occupy reorder_bytes nor appear in selective ACKs before ack_nr
		// reaches eof_pkt.
		conn->drop_reorder_past_eof();
	}

	const size_t len = (size_t)(packet_end - data);
	if (seqnr != 0) return hold_out_of_order(conn, pk_seq_nr, seqnr, data, len);
	deliver_in_order(conn, data, len, acks);
	return len;
}

// Process an incoming packet
// syn is true if this is the first packet received. It will cut off parsing
// as soon as the header is done
size_t utp_process_incoming(UTPSocket *conn, const byte *packet, size_t len, bool syn, uint64 received_us)
{
	utp_register_recv_packet(conn, len);

	utp_update_clock(conn->ctx, conn);

	const PacketFormatV1 *pf1 = (PacketFormatV1*)packet;
	const byte *packet_end = packet + len;

	uint16 pk_seq_nr = pf1->seq_nr;
	uint16 pk_ack_nr = pf1->ack_nr;
	uint8 pk_flags   = pf1->type();

	if (pk_flags >= ST_NUM_STATES) return 0;

	#if UTP_DEBUG_LOGGING
	conn->log(UTP_LOG_DEBUG, "Got %s. seq_nr:%u ack_nr:%u state:%s timestamp:" I64u " reply_micro:%u"
		, flagnames[pk_flags], pk_seq_nr, pk_ack_nr, statenames[conn->state]
		, uint64(pf1->tv_usec), (uint32)(pf1->reply_micro));
	#endif

	// mark receipt time
	uint64 time = received_us ? received_us : utp_socket_microseconds(conn->ctx, conn);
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
	const uint16 curr_window = conn->cur_window_packets + allowed_window;

	// ignore packets whose ack_nr is invalid. This would imply a spoofed address
	// or a malicious attempt to attach the uTP implementation.
	// acking a packet that hasn't been sent yet!
	// SYN packets have an exception, since there are no previous packets
	if ((pk_flags != ST_SYN || conn->state != CS_SYN_RECV) && 
		(wrapping_compare_less(conn->seq_nr - 1, pk_ack_nr, ACK_NR_MASK)
		|| wrapping_compare_less(pk_ack_nr, conn->seq_nr - 1 - curr_window, ACK_NR_MASK))) {
#if UTP_DEBUG_LOGGING
	conn->log(UTP_LOG_DEBUG, "Invalid ack_nr: %u. our seq_nr: %u last unacked: %u"
	, pk_ack_nr, conn->seq_nr, (conn->seq_nr - conn->cur_window_packets) & ACK_NR_MASK);
#endif
		return 0;
	}

	// DATA or FIN that newer ACKs overtook: take its payload, but not its ack_nr, its selective ACK
	// or its window.
	const bool overtaken = wrapping_compare_less(pk_ack_nr,
		conn->seq_nr - 1 - conn->cur_window_packets - ACK_NR_ALLOWED_WINDOW, ACK_NR_MASK);

	// RSTs are handled earlier, since the connid matches the send id not the recv id
	assert(pk_flags != ST_RESET);

	// TODO: maybe send a ST_RESET if we're in CS_RESET?

	const byte *selack_ptr = NULL;
	const byte *ext_bits = NULL;

	// Unpack UTP packet options
	if (conn->get_header_size() > len) {

		#if UTP_DEBUG_LOGGING
		conn->log(UTP_LOG_DEBUG, "Invalid packet size (less than header size)");
		#endif

		return 0;
	}
	// Data pointer, past the extension headers
	const byte *const data = parse_extensions(packet, len, overtaken ? NULL : &selack_ptr,
		&ext_bits);
	if (data == NULL) {

		#if UTP_DEBUG_LOGGING
		conn->log(UTP_LOG_DEBUG, "Invalid extension chain");
		#endif

		return 0;
	}
	if (ext_bits != NULL) {
		memcpy(conn->extensions, ext_bits, 8);

		#if UTP_DEBUG_LOGGING
		conn->log(UTP_LOG_DEBUG, "got extension bits:%02x%02x%02x%02x%02x%02x%02x%02x",
			conn->extensions[0], conn->extensions[1], conn->extensions[2], conn->extensions[3],
			conn->extensions[4], conn->extensions[5], conn->extensions[6], conn->extensions[7]);
		#endif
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

	uint seqnr = conn->past_expected(pk_seq_nr);

	// Getting an invalid sequence number?
	if (seqnr >= REORDER_BUFFER_MAX_SIZE) {
		if (seqnr >= (SEQ_NR_MASK + 1) - REORDER_BUFFER_MAX_SIZE && pk_flags != ST_STATE) {
			++conn->_stats.nduprecv;
			conn->schedule_ack();
		}

		#if UTP_DEBUG_LOGGING
		conn->log(UTP_LOG_DEBUG, "    Got old Packet/Ack (%u/%u)=%u"
			, pk_seq_nr, conn->ack_nr, seqnr);
		#endif
		return 0;
	}

	// A copy of the packet that UTP_ON_READ has now
	if (conn->reading && seqnr == 0 && pk_flags != ST_STATE) {
		++conn->_stats.nduprecv;
		conn->schedule_ack();
		return 0;
	}

	const AckCount count = count_acked(conn, pf1, pk_ack_nr, selack_ptr, time);
	const int acks = count.acks;
	const size_t acked_bytes = count.acked_bytes;
	const int64 min_rtt = count.min_rtt;
	const bool newly_acked = count.newly_acked;
	const bool oldest_acked = count.oldest_acked;

	if (conn->cur_window_packets > 0 && !overtaken)
		count_duplicate_ack(conn, pf1, pk_ack_nr, pk_flags, selack_ptr, count, time);

	// Judge the timeout only once the peer ACKs a new packet, while the oldest
	// outgoing packet and its retransmission time are still available.
	if (conn->timeout_undo_pending && newly_acked)
		conn->undo_spurious_timeout(oldest_acked, pf1->tv_usec, pf1->reply_micro);

	#if UTP_DEBUG_LOGGING
	conn->log(UTP_LOG_DEBUG, "acks:%d acked_bytes:%u seq_nr:%d cur_window:%u cur_window_packets:%u relative_seqnr:%u max_window:%u min_rtt:%u rtt:%u",
		acks, (uint)acked_bytes, conn->seq_nr, (uint)conn->cur_window, conn->cur_window_packets,
		seqnr, (uint)conn->max_window, (uint)(min_rtt / 1000), conn->rtt_ms());
	#endif

	const uint32 actual_delay = update_delays(conn, pf1, time, min_rtt);

	// UTP_ON_DELAY_SAMPLE and UTP_ON_CONNECT wait for ack_packet() and
	// selective_ack(): utp_get_rtt() in them reads this ACK's sample
	int delay_sample_ms = -1;
	bool connected = false;

	// Snapshot the transmission boundary before any resend in response to this packet increments
	// next_send_nr, so every resend sent here sits above a cut triggered later in the same packet.
	const uint64 cut_send_nr = conn->next_send_nr;
	UTPSocket::DelayCredit credit;
	const size_t prev_peer_window = conn->max_window_user;

	// sanity check, the other end should never ack packets
	// past the point we've sent
	if (acks <= conn->cur_window_packets) {
		update_peer_window(conn, pf1, pk_seq_nr, pk_ack_nr, pk_flags, overtaken, acks);

		connected = complete_connect(conn, pk_ack_nr, pk_flags);

		ack_sent_packets(conn, pf1, pk_ack_nr, time, acks, credit);
	}

	resend_losses(conn, pf1, pk_ack_nr, pk_flags, selack_ptr, time, cut_send_nr, credit);

	// only apply the congestion controller on acks
	// if we don't have a delay measurement, there's
	// no point in invoking the congestion control.
	// An ACK of only resent packets gives no round trip: cap the delay at the smoothed one,
	// or skip the update if there is no round trip yet.
	// After the loss checks above: an ACK that shows a loss cuts the window, not grows it.
	if (actual_delay != 0 && acked_bytes >= 1
		&& (min_rtt != std::numeric_limits<int64_t>::max() || conn->got_rtt))
		delay_sample_ms = conn->apply_ccontrol(acked_bytes, credit, prev_peer_window, actual_delay,
			min_rtt != std::numeric_limits<int64_t>::max() ? min_rtt : int64(conn->rtt_us));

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
	assert(conn->cur_window_packets == 0 || conn->outbuf.get(conn->seq_nr - conn->cur_window_packets));

	#if UTP_DEBUG_LOGGING
	conn->log(UTP_LOG_DEBUG, "acks:%d acked_bytes:%u seq_nr:%u cur_window:%u cur_window_packets:%u ",
		acks, (uint)acked_bytes, conn->seq_nr, (uint)conn->cur_window, conn->cur_window_packets);
	#endif

	// The callbacks so far may have handed us other packets of this connection, or a copy of
	// this one, and so moved ack_nr.
	seqnr = conn->past_expected(pk_seq_nr);

	// An ACK or a window update can make room for queued packets or
	// retransmissions. flush_packets() skips packets already in flight.
	// The packets carry ack_nr: an in-order DATA or FIN packet moves it
	// below, so for one, flush once it has.
	// The writable callback comes after that flush: a write in it goes behind the resends.
	bool const moves_ack_nr = pk_flags != ST_STATE && seqnr == 0 && (conn->state == CS_CONNECTED
		|| conn->state == CS_CONNECTED_FULL || conn->state == CS_FIN_SENT);
	if (!moves_ack_nr) {
		if (conn->state != CS_DESTROY) {
			if (pk_flags != ST_STATE) send_for_ack(conn, acks);
			conn->flush_packets();
		}
		// In case the ack dropped the current window below the max_window size
		conn->notify_writable();
		// as above: both call back
		seqnr = conn->past_expected(pk_seq_nr);
	}

	return receive_payload(conn, pk_seq_nr, pk_flags, seqnr, data, packet_end, acks);
}
