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

bool UTPSocket::answers_last_send(const OutgoingPacket *const pkt, const uint64 now,
	const uint32 peer_time, const uint32 peer_reply_micro) const noexcept
{
	if (pkt->transmissions == 1)
		return true;
	return has_timestamps(peer_time, peer_reply_micro)
		? echoes_send_since(pkt->time_sent, peer_time, peer_reply_micro)
		: now >= pkt->time_sent
			&& now - pkt->time_sent >= std::max<uint64>(uint64(shortest_rtt()) * 1000U, 1000U);
}

// Highest send_nr of `pkt` that a selective ACK proves the peer holds, or 0 when `pkt` was resent
// without the peer having reported it missing (or the ACK echoes an earlier copy).
uint64 UTPSocket::sacked_send_nr(const OutgoingPacket *const pkt, const uint64 now,
	const uint32 peer_time, const uint32 peer_reply_micro) const noexcept
{
	if (pkt->transmissions == 1)
		return pkt->send_nr;
	return pkt->last_send_reported_missing && answers_last_send(pkt, now, peer_time, peer_reply_micro)
		? pkt->send_nr : 0;
}

uint UTPSocket::sent_after_past_sack(const uint64 after_send_nr, const int reported_bits) const noexcept
{
	const uint16 oldest = (seq_nr - cur_window_packets) & ACK_NR_MASK;
	uint count = 0;
	for (int i = 1 + reported_bits; i < cur_window_packets; ++i) {
		const OutgoingPacket *const pkt = (const OutgoingPacket*)outbuf.get(oldest + i);
		if (pkt != NULL && pkt->transmissions > 0 && pkt->send_nr > after_send_nr) {
			if (++count >= DUPLICATE_ACKS_BEFORE_RESEND)
				break;
		}
	}
	return count;
}

// Judges the last timeout by the first ACK after it that acknowledges anything. The timeout was
// spurious, a delay spike and not a loss, if that ACK covers the oldest packet and answers the
// original, a copy sent before the resend that came before the timeout: its timestamps echo a
// copy stamped before that resend (Eifel detection, RFC 3522). The round trip cannot tell: an ACK
// that came less than a round trip after that resend would have come before the timeout. Then the
// window from before the timeout comes back, and the packets the timeout marked lost count as in
// flight again, so they are not resent (the Eifel response, RFC 4015).
void UTPSocket::undo_spurious_timeout(bool oldest_acked, uint32 peer_time, uint32 peer_reply_micro)
{
	timeout_undo_pending = false;

	// A selective ACK without the oldest packet: it is missing
	if (!oldest_acked) return;

	const OutgoingPacket *oldest = (OutgoingPacket*)outbuf.get(seq_nr - cur_window_packets);
	if (oldest == NULL || oldest->transmissions < 2)
		return;

	// Without a timestamp, no undo.
	if (!has_timestamps(peer_time, peer_reply_micro)
		|| echoes_send_since(undo_first_resend, peer_time, peer_reply_micro))
		return;

	log(UTP_LOG_NORMAL, "Spurious timeout. max_window:%u timeout_window:%u", (uint)undo_max_window, (uint)max_window);
	// Take back the timeout's cut, and any cut since
	max_window = undo_max_window;
	slow_start = undo_slow_start;
	ssthresh = undo_ssthresh;
	_stats.loss_cuts = undo_loss_cuts;
	_stats.loss_cut_bytes = undo_loss_cut_bytes;
	loss_cut_send_nr = undo_loss_cut_send_nr;
	fast_timeout = false;
	for (int i = 0; i < cur_window_packets; ++i) {
		OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(seq_nr - i - 1);
		if (pkt == NULL || !pkt->need_resend) continue;
		pkt->need_resend = false;
		cur_window += pkt->payload;
	}
}

// returns:
// 0: the packet was acked.
// 1: it means that the packet had already been acked
// 2: the packet has not been sent yet
int UTPSocket::ack_packet(const uint16 seq, const uint64 now, const uint32 peer_time, const uint32 peer_reply_micro, DelayCredit& credit)
{
	OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(seq);

	// the packet has already been acked (or not sent)
	if (pkt == NULL) {

		#if UTP_DEBUG_LOGGING
		log(UTP_LOG_DEBUG, "got ack for:%u (already acked, or never sent)", seq);
		#endif

		return 1;
	}

	// can't ack packets that haven't been sent yet!
	if (pkt->transmissions == 0) {

		#if UTP_DEBUG_LOGGING
		log(UTP_LOG_DEBUG, "got ack for:%u (never sent, pkt_size:%u need_resend:%u)",
			seq, (uint)pkt->payload, pkt->need_resend);
		#endif

		return 2;
	}

	#if UTP_DEBUG_LOGGING
	log(UTP_LOG_DEBUG, "got ack for:%u (pkt_size:%u need_resend:%u)",
		seq, (uint)pkt->payload, pkt->need_resend);
	#endif

	// Whether the ACK answers the resend, or an earlier copy: then the resend's send time says
	// nothing about what the peer has received (RFC 8985, step 2). The ACK's timestamps tell, however
	// soon or late it comes: the round trip misjudges a short path, where the round trips measured
	// with a full window include queueing and a resend's ACK comes back faster, and a delay spike,
	// where the original's ACK comes a round trip after the resend. Without timestamps, an ACK
	// less than a round trip after the resend, and at least 1 ms (rtt is 0 on a path under 1 ms),
	// answers an earlier copy.
	const bool last_send = answers_last_send(pkt, now, peer_time, peer_reply_micro);
	if (last_send)
		latest_acked_send_time = std::max(latest_acked_send_time, pkt->time_sent);
	// A tail loss probe went out and no ACK or resend of the oldest packet settled it since: the
	// ACK of the oldest packet, the one the probe resent, repairs a loss. The probe left the
	// window alone: respond as to any other loss (RFC 8985, 7.4.2). A selective ACK of another
	// resent packet does not: its loss was answered when it was resent. Without DSACK nothing
	// tells that only the original's ACK was lost: the peer drops the duplicate as old before it
	// records its timestamp, so the ACK's timestamps look the same either way. An ACK of a held
	// original repairs nothing. A packet lost for its size, an MTU probe, says nothing about
	// congestion (RFC 8899, section 3).
	bool const is_oldest = seq == ((seq_nr - cur_window_packets) & ACK_NR_MASK);
	if (probe_lost_send_nr != 0 && is_oldest && pkt->transmissions > 1 && !pkt->lost_for_size && last_send) {
		log(UTP_LOG_NORMAL, "Tail loss probe repaired seq_nr:%u", seq);
		maybe_decay_win(ctx->current_ms, probe_lost_send_nr, probe_lost_window, next_send_nr);
	}
	if (last_send && !window_answers(pkt->send_nr, pkt->sent_window)) {
		credit.bytes += pkt->payload;
		credit.sent_window = std::min<size_t>(credit.sent_window, pkt->sent_window);
	}
	outbuf.put(seq, NULL);

	// The probe arrived at its padded size: a cumulative or a selective ACK.
	// A resent probe is no longer the probe (send_packet()). A probe counted
	// lost arrived too, if the ACK's timestamps echo the padded copy and not
	// the resend: a late ACK must not lower the ceiling below a size that fits.
	// The peer echoes the last packet it took, not the one acked: a packet of
	// ours sent before the resend and reordered behind it, or a peer whose ACK
	// clock lags the arrival time it measures, makes the resend's ACK echo an
	// earlier copy too. A lone probe's resend comes a whole timeout after it:
	// only an echo older than the resend by half the timeout is the padded
	// copy's. Else the floor would rise to a size the path dropped.
	uint32 arrived = pkt == mtu_probe ? pkt->probe_size : 0;
	if (pkt->lost_for_size && seq == mtu_lost_seq && pkt->transmissions == 2
		&& has_timestamps(peer_time, peer_reply_micro)
		&& !echoes_send_since(pkt->time_sent, peer_time, peer_reply_micro)) {
		// The echo is older than the resend: the probe may only be late, overtaken by
		// later packets. Forget the loss, but only once for one floor and ceiling: a peer
		// whose ACK clock lags echoes so on every resend.
		if (!mtu_probe_late) {
			mtu_probe_late = true;
			mtu_probe_losses = 0;
		}
		if (!echoes_send_since(pkt->time_sent - uint64(rto) * 500U, peer_time, peer_reply_micro))
			arrived = pkt->probe_size;
	}
	if (pkt == mtu_probe) mtu_probe = NULL;
	if (arrived > mtu_floor) {
		mtu_floor = arrived;
		mtu_ceiling = std::max(mtu_ceiling, mtu_floor);
		mtu_search_update();
		// One packet of the new size must fit: with nothing in flight, no ACK would grow the window.
		// RFC 8899, section 3, forbids a raise in bytes, but LEDBAT's minimum window is a number
		// of packets (RFC 6817, 2.4.2).
		max_window = std::max(max_window, get_packet_size());
		mtu_log("ACK");
	}

	// if we never re-sent the packet, update the RTT estimate
	if (pkt->transmissions == 1) {
		// Estimate the round trip time. A UTP_GET_MICROSECONDS that steps back
		// (or an earlier arrival time) gives no sample.
		if (now >= pkt->time_sent) {
			const uint64 ertt_us = now - pkt->time_sent;
			if (!got_rtt) {
				// First round trip time sample
				got_rtt = true;
				rtt_us = ertt_us;
				rtt_var_us = ertt_us / 2;
			} else {
				// Compute new round trip times
				const uint64 delta = rtt_us > ertt_us ? rtt_us - ertt_us : ertt_us - rtt_us;
				rtt_var_us = rtt_var_us - rtt_var_us / 4 + delta / 4;
				rtt_us = rtt_us - rtt_us / 8 + ertt_us / 8;
			}
			rtt_hist.add_sample((uint32)(ertt_us / 1000), ctx->current_ms);
			const uint rtt_var_ms = (uint)((rtt_var_us + 500) / 1000);
			rto = std::max<uint>(rtt_ms() + rtt_var_ms * 4U, MIN_RTO);

			#if UTP_DEBUG_LOGGING
			log(UTP_LOG_DEBUG, "rtt:%u avg:%u var:%u rto:%u",
				(uint)(ertt_us / 1000), rtt_ms(), rtt_var_ms, rto);
			#endif
		}

	}
	retransmit_timeout = rto;
	rto_timeout = ctx->current_ms + rto;
	// if need_resend is set, this packet has already
	// been considered timed-out, and is not included in
	// the cur_window anymore
	if (!pkt->need_resend) {
		assert(cur_window >= pkt->payload + pkt->padding);
		cur_window -= pkt->payload + pkt->padding;
	}
	free_packet(ctx, pkt);
	retransmit_count = 0;
	timeout_resent = false;
	last_acked = ctx->current_ms;
	// The probe resent the oldest packet: a selective ACK of a later one, sent before the probe
	// arrived, leaves its repair to judge.
	if (is_oldest) {
		probe_sent = false;
		probe_lost_send_nr = 0;
	}
	return 0;
}

// count the number of bytes that were acked by the EACK header
size_t UTPSocket::selective_ack_bytes(const uint base, const byte *const mask, const byte len, int64& min_rtt,
	const uint64 now, const uint32 peer_time, const uint32 peer_reply_micro, bool& newly_acked, uint64& max_sacked_send_nr) const noexcept
{
	if (cur_window_packets == 0) return 0;

	size_t acked_bytes = 0;

	for (int bits = len * 8 - 1; bits >= 0; --bits) {
		if (!(mask[bits >> 3] & (1 << (bits & 7))))
			continue;

		const uint16 v = (base + bits) & ACK_NR_MASK;

		// Ignore sequence numbers outside (oldest, seq_nr).
		if (((seq_nr - v - 1) & ACK_NR_MASK) >= (uint16)(cur_window_packets - 1))
			continue;

		// Ignore packets we haven't sent yet or packets that have already been acked.
		const OutgoingPacket *const pkt = (const OutgoingPacket*)outbuf.get(v);
		if (!pkt || pkt->transmissions == 0)
			continue;

		assert((int)(pkt->payload) >= 0);
		newly_acked = true;
		// The caller counts one duplicate ACK however many bits are new, so a timestamp is enough
		// here, whether or not the peer had reported pkt missing: if the bits are for earlier
		// copies, a packet sent since pkt's resend still arrived.
		max_sacked_send_nr = std::max(max_sacked_send_nr,
			echoes_send_since(pkt->time_sent, peer_time, peer_reply_micro) ? pkt->send_nr
				: sacked_send_nr(pkt, now, peer_time, peer_reply_micro));
		acked_bytes += pkt->payload;
		// a resent packet's time_sent is its last resend, so the ACK may answer an
		// earlier copy: only a packet sent once gives a round trip (Karn's rule)
		if (pkt->transmissions == 1) {
			if (pkt->time_sent < now)
				min_rtt = std::min<int64>(min_rtt, now - pkt->time_sent);
			else
				min_rtt = std::min<int64>(min_rtt, 50000);
		}
	}
	return acked_bytes;
}

// A packet the peer has not acknowledged, sent well before one it has, is lost (RACK, RFC
// 8985). This resends a packet whose later resend is lost, and the rest of a gap after the
// few packets selective_ack() resends, which would otherwise wait for a timeout. A quarter of
// the round trip tolerates reordering. A resent packet counts as sent at its resend, so it is
// resent again only once a packet sent after that resend is acknowledged.
// Only packets before `reported_end` count: the ACK says nothing of later ones, which may
// have arrived. A selective ACK covers the packets its mask has bits for (sack_reported_bits()),
// so the tail of a gap past them is resent once a later ACK covers it. An ST_STATE without one
// covers every packet sent (see utp_process_incoming()).
void UTPSocket::resend_lost_packets(const uint16 reported_end, const uint64 cut_send_nr)
{
	if (cur_window_packets == 0 || latest_acked_send_time == 0)
		return;

	const uint16 oldest = (seq_nr - cur_window_packets) & ACK_NR_MASK;
	const uint16 n_reported = (reported_end - oldest) & ACK_NR_MASK;
	// none when a reordered ACK ends before the oldest packet in flight
	const int n = n_reported < 0x8000 ? std::min<int>(cur_window_packets, n_reported) : 0;

	// At least 1 ms, so a path under 4 ms still tolerates some reordering.
	const uint64 reorder_window_us = std::max<uint64>(rtt_us / 4U, 1000U);
	if (latest_acked_send_time < reorder_window_us)
		return;
	const uint64 lost_before = latest_acked_send_time - reorder_window_us;
	int lost = 0;
	uint16 first_lost = 0;
	for (int i = 0; i < n; ++i) {
		OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(oldest + i);
		if (pkt == NULL)
			continue; // acked
		if (pkt->need_resend) {
			if (pkt->time_sent < lost_before)
				pkt->missing_reported = true;
			continue; // already queued for resending
		}
		if (pkt->transmissions == 0)
			break; // not sent yet
		if (pkt->time_sent >= lost_before) {
			// first transmissions go out in sequence order, so later ones are newer still
			if (pkt->transmissions == 1)
				break;
			continue;
		}
		const uint16 v = (oldest + i) & ACK_NR_MASK;
		// used in parse_log.py
		log(UTP_LOG_NORMAL, "Packet %u lost. Resending", v);
		if (!probe_lost_first_time(pkt))
			maybe_decay_win(ctx->current_ms, pkt->send_nr, pkt->sent_window, cut_send_nr);
		// A lost packet no longer takes room in the window, as after a timeout; flush_packets()
		// resends it once the window has room.
		pkt->need_resend = true;
		pkt->missing_reported = true;
		assert(cur_window >= pkt->payload + pkt->padding);
		cur_window -= pkt->payload + pkt->padding;
		pkt->padding = 0;
		if (lost++ == 0)
			first_lost = v;
	}
	if (lost == 0)
		return;

	// The first lost packet goes at once, whatever the window, as TCP's fast retransmit does
	// (RFC 5681, 3.2): lost packets the ACK does not report on may still fill the window.
	send_packet((OutgoingPacket*)outbuf.get(first_lost));
	skip_fast_resend_past(first_lost);
	// flush_packets() resends the rest once the window has room. The packets before
	// flush_from were sent and need nothing: start it at the first lost one. A flush_from
	// outside the window, left behind by an ACK, already means a scan from the oldest.
	const uint16 flushed = (flush_from - oldest) & ACK_NR_MASK;
	if (flushed <= cur_window_packets && ((first_lost - oldest) & ACK_NR_MASK) < flushed)
		flush_from = first_lost;
}


void UTPSocket::selective_ack(const uint base, const byte *const mask, const byte len, const uint64 now, const uint32 peer_time, const uint32 peer_reply_micro, const uint64 cut_send_nr, DelayCredit& credit)
{
	if (cur_window_packets == 0) return;

	const int reported_bits = sack_reported_bits(len);
	int bits = len * 8 - 1;
	const uint16 oldest = (seq_nr - cur_window_packets) & ACK_NR_MASK;
	// A current empty SACK with a sent packet past reported_bits means the peer holds a packet past
	// the mask; otherwise only zero bits below a set bit were overtaken by an arrived packet.
	// The highest send_nr of those the peer may hold, or 0 if this is no such SACK.
	uint64 past_empty_sack = 0;
	if (((base - oldest) & ACK_NR_MASK) == 1 && sack_is_empty(mask, len)) {
		for (int i = 1 + reported_bits; i < cur_window_packets; ++i) {
			const OutgoingPacket *const pkt = (const OutgoingPacket*)outbuf.get(oldest + i);
			if (pkt != NULL && pkt->transmissions > 0)
				past_empty_sack = std::max(past_empty_sack, pkt->send_nr);
		}
	}
	bool seen_acked = past_empty_sack != 0;

	// Newly-acknowledged packets seen above v during this reverse scan: total count (for
	// first-transmission holes, which precede every higher seq_nr) and top three send_nrs (for
	// resent holes, which only packets transmitted after that resend can prove lost).
	uint new_any = 0;
	uint64 new1 = 0, new2 = 0, new3 = 0;

	// resends is a stack of sequence numbers we need to resend. Since we
	// iterate in reverse over the acked packets, at the end, the top packets
	// are the ones we want to resend
	int resends[MAX_EACK];
	int nr = 0;

#if UTP_DEBUG_LOGGING
	// a digit per bit, and the NUL: len is a byte, so up to 255 * 8 digits
	char bitmask[255 * 8 + 1] = {0};
	int counter = bits;
	for (int i = 0; i <= bits; ++i) {
		bool bit_set = counter >= 0 && mask[counter>>3] & (1 << (counter & 7));
		bitmask[i] = bit_set ? '1' : '0';
		--counter;
	}

	log(UTP_LOG_DEBUG, "Got EACK [%s] base:%u", bitmask, base);
#endif

	do {
		// Iterate from higher sequence numbers down to base - 1 (bits == -1), covering both the
		// selective ACK mask and the hole immediately below base when it is still in flight.
		const uint16 v = (base + bits) & ACK_NR_MASK;

		// Ignore sequence numbers outside [oldest, seq_nr).
		if (((seq_nr - v - 1) & ACK_NR_MASK) >= (uint16)cur_window_packets)
			continue;

		const bool bit_set = bits >= 0 && (mask[bits>>3] & (1 << (bits & 7)));

		// ignore bits that represents packets we haven't sent yet
		// or packets that have already been acked
		OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(v);
		if (bit_set && (!pkt || pkt->transmissions > 0))
			seen_acked = true;
		if (!pkt || pkt->transmissions == 0) {

			#if UTP_DEBUG_LOGGING
			log(UTP_LOG_DEBUG, "skipping %u. pkt:%p transmissions:%u %s",
				v, (void*)pkt, pkt?pkt->transmissions:0, pkt?"(not sent yet?)":"(already acked?)");
			#endif
			continue;
		}

		// Count the number of segments that were successfully received past it.
		if (bit_set) {
			// A reordered old SACK whose mask still covers oldest cannot cumulatively ACK it here.
			if (v == oldest)
				continue;
			if (new_any < DUPLICATE_ACKS_BEFORE_RESEND)
				++new_any;
			const uint64 s = sacked_send_nr(pkt, now, peer_time, peer_reply_micro);
			if (s > new1) { new3 = new2; new2 = new1; new1 = s; }
			else if (s > new2) { new3 = new2; new2 = s; }
			else if (s > new3) { new3 = s; }
			ack_packet(v, now, peer_time, peer_reply_micro, credit);
			continue;
		}

		if (seen_acked && bits < reported_bits
			&& (pkt->transmissions == 1 || new1 > pkt->send_nr
				|| (past_empty_sack > pkt->send_nr
					&& answers_last_send(pkt, now, peer_time, peer_reply_micro))))
			pkt->missing_reported = true;

		const uint add = pkt->transmissions == 1 ? new_any
			: (new1 > pkt->send_nr) + (new2 > pkt->send_nr) + (new3 > pkt->send_nr);
		const bool was_at_limit = pkt->sacked_after >= DUPLICATE_ACKS_BEFORE_RESEND;
		pkt->sacked_after = std::min<uint>(DUPLICATE_ACKS_BEFORE_RESEND, pkt->sacked_after + add);

		// The ACK that takes the count to the limit resends at once (up to four packets), past the
		// window too: a fast resend. A queued packet is not in cur_window, so a resend of it for
		// each later ACK would overfill the window: flush_packets() sends it when there is room.
		if (pkt->sacked_after >= DUPLICATE_ACKS_BEFORE_RESEND && !(pkt->need_resend && was_at_limit)) {
			// resends is a stack, and we're mostly interested in the top of it
			// if we're full, just throw away the lower half
			if (nr >= MAX_EACK - 2) {
				memmove(resends, &resends[MAX_EACK/2], MAX_EACK/2 * sizeof(resends[0]));
				nr -= MAX_EACK / 2;
			}
			resends[nr++] = v;

			#if UTP_DEBUG_LOGGING
			log(UTP_LOG_DEBUG, "no ack for %u", v);
			#endif

		} else {

			#if UTP_DEBUG_LOGGING
			log(UTP_LOG_DEBUG, "not resending %u sacked_after:%u dup_ack:%u fast_resend_seq_nr:%u",
				v, pkt->sacked_after, duplicate_ack, fast_resend_seq_nr);
			#endif
		}
	} while (--bits >= -1);

	int i = 0;
	while (nr > 0) {
		// base + bits above can pass 65535: compare seq_nrs masked
		uint v = resends[--nr] & ACK_NR_MASK;
		// don't consider the tail of 0:es to be lost packets
		// only unacked packets with acked packets after should
		// be considered lost
		OutgoingPacket *pkt = (OutgoingPacket*)outbuf.get(v);

		// this may be an old (re-ordered) packet, and some of the
		// packets in here may have been acked already. In which
		// case they will not be in the send queue anymore
		if (!pkt) continue;

		// On Loss
		resend_lost(v, pkt, cut_send_nr);

		// Re-send max 4 packets.
		if (++i >= 4) break;
	}
}

// Resend packet v, presumed lost. Cuts the window for the loss as
// maybe_decay_win() allows, but not for an MTU probe lost the first time, nor
// for a packet still waiting for its resend: resend_lost_packets() or a
// timeout has judged the loss of that copy.
void UTPSocket::resend_lost(const uint16 v, OutgoingPacket *const pkt, const uint64 cut_send_nr)
{
	// used in parse_log.py
	log(UTP_LOG_NORMAL, "Packet %u lost. Resending", v);

	// before send_packet() assigns a new send_nr for the resend
	if (!pkt->need_resend && !probe_lost_first_time(pkt))
		maybe_decay_win(ctx->current_ms, pkt->send_nr, pkt->sent_window, cut_send_nr);
	mtu_packet_lost(pkt, "PROBE-RESEND");

	pkt->missing_reported = true;
	send_packet(pkt);
	skip_fast_resend_past(v);
}
