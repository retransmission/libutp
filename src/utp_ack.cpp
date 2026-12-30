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

#include "utp_ack.h"

// Minimum and maximum RTO (ms) once a timed-out packet is answered before the first RTT sample.
// 3 s follows RFC 6298 (5.7); 8 s is the longest timeout a SYN backs off to (1, 2, 4, 8 s).
#define FALLBACK_RTO 3000
#define MAX_FALLBACK_RTO 8000

void raise_fallback_rto(UTPSocket *conn, const unsigned backed_off) noexcept
{
	conn->rto = clamp<unsigned>(std::max(conn->rto, backed_off), FALLBACK_RTO, MAX_FALLBACK_RTO);
}

// Whether selective ACKs use the 3-packet / 3-duplicate-ACK count rule. Once the path proves
// reordering, RACK's time rule decides instead -- except in close wait, where no new writes,
// tail loss probe, or RTO run and the count rule is the only recovery left for a lost tail.
[[nodiscard]] static inline bool counts_sack_losses(const UTPSocket *conn) noexcept
{
	return !conn->reordering_seen || conn->in_close_wait();
}

bool UTPSocket::answers_last_send(const OutgoingPacket *const pkt, const uint64_t now,
	const uint32_t peer_time, const uint32_t peer_reply_micro) const noexcept
{
	if (pkt->transmissions == 1)
		return true;
	return has_timestamps(peer_time, peer_reply_micro)
		? echoes_send_since(pkt->time_sent, peer_time, peer_reply_micro)
		: now >= pkt->time_sent
			&& now - pkt->time_sent >= (shortest_rtt() ? shortest_rtt() : 1000U);
}

// Highest send_nr of `pkt` that a selective ACK proves the peer holds, or 0 when `pkt` was resent
// without the peer having reported it missing (or the ACK echoes an earlier copy).
uint64_t UTPSocket::sacked_send_nr(const OutgoingPacket *const pkt, const uint64_t now,
	const uint32_t peer_time, const uint32_t peer_reply_micro) const noexcept
{
	if (pkt->transmissions == 1)
		return pkt->send_nr;
	return pkt->last_send_reported_missing && answers_last_send(pkt, now, peer_time, peer_reply_micro)
		? pkt->send_nr : 0;
}

unsigned UTPSocket::sent_after_past_sack(const uint64_t after_send_nr, const int reported_bits) const noexcept
{
	const uint16_t oldest = oldest_seq();
	unsigned count = 0;
	for (int i = 1 + reported_bits; i < cur_window_packets; ++i) {
		const OutgoingPacket *const pkt = outbuf.get(oldest + i);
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
void UTPSocket::undo_spurious_timeout(bool oldest_acked, uint32_t peer_time,
	uint32_t peer_reply_micro)
{
	undo.pending = false;

	// A selective ACK without the oldest packet: it is missing
	if (!oldest_acked) return;

	// Without a timestamp, no undo.
	if (!has_timestamps(peer_time, peer_reply_micro)
		|| echoes_send_since(undo.first_resend, peer_time, peer_reply_micro))
		return;

	log(UTP_LOG_NORMAL, "Spurious timeout. max_window:%u timeout_window:%u",
		(unsigned)undo.max_window, (unsigned)max_window);
	// Take back the timeout's cut, and any cut since
	max_window = undo.max_window;
	slow_start = undo.slow_start;
	halving_active = undo.halving_active;
	ssthresh = undo.ssthresh;
	_stats.loss_cuts = undo.loss_cuts;
	_stats.loss_cut_bytes = undo.loss_cut_bytes;
	loss_cut_send_nr = undo.loss_cut_send_nr;
	for (int i = 0; i < cur_window_packets; ++i) {
		OutgoingPacket *pkt = outbuf.get(seq_nr - i - 1);
		if (pkt == NULL || !pkt->need_resend) continue;
		pkt->need_resend = false;
		cur_window += pkt->payload;
	}
}

// returns:
// 0: the packet was acked.
// 1: it means that the packet had already been acked
// 2: the packet has not been sent yet
int UTPSocket::ack_packet(const uint16_t seq, const uint64_t now, const uint32_t peer_time,
	const uint32_t peer_reply_micro)
{
	OutgoingPacket *pkt = outbuf.get(seq);

	// the packet has already been acked (or not sent)
	if (pkt == NULL) {
		UTP_DEBUG_LOG(log, "got ack for:%u (already acked, or never sent)", seq);

		return 1;
	}

	// can't ack packets that haven't been sent yet!
	if (pkt->transmissions == 0) {
		UTP_DEBUG_LOG(log, "got ack for:%u (never sent, pkt_size:%u need_resend:%u)",
			seq, (unsigned)pkt->payload, pkt->need_resend);

		return 2;
	}

	UTP_DEBUG_LOG(log, "got ack for:%u (pkt_size:%u need_resend:%u)",
		seq, (unsigned)pkt->payload, pkt->need_resend);

	// Whether the ACK answers the resend, or an earlier copy: then the resend's send time says
	// nothing about what the peer has received (RFC 8985, step 2). The ACK's timestamps tell, however
	// soon or late it comes: the round trip misjudges a short path, where the round trips measured
	// with a full window include queueing and a resend's ACK comes back faster, and a delay spike,
	// where the original's ACK comes a round trip after the resend. Without timestamps, an ACK
	// less than a round trip after the resend answers an earlier copy; a round trip that reads
	// 0 counts as 1 ms.
	const bool last_send = answers_last_send(pkt, now, peer_time, peer_reply_micro);
	if (last_send)
		latest_acked_send_time = std::max(latest_acked_send_time, pkt->time_sent);
	// A tail loss probe went out and no ACK or resend of the oldest packet settled it since: the
	// ACK of the oldest packet, the one the probe resent, repairs a loss. The probe left the
	// window alone: respond as to any other loss (RFC 8985, 7.4.2). A selective ACK of another
	// resent packet does not: its loss was answered when it was resent. Without DSACK nothing
	// tells that only the original's ACK was lost: the peer drops the duplicate as old before it
	// records its timestamp, so the ACK's timestamps look the same either way. An ACK of a held
	// original repairs nothing.
	bool const is_oldest = seq == oldest_seq();
	if (probe_lost_send_nr != 0 && is_oldest && last_send) {
		log(UTP_LOG_NORMAL, "Tail loss probe repaired seq_nr:%u", seq);
		maybe_decay_win(ctx->current_ms, probe_lost_send_nr, probe_lost_window, next_send_nr);
	}
	outbuf.put(seq, NULL);

	mtu_probe_acked(pkt, seq, peer_time, peer_reply_micro);

	// If we never re-sent the packet, update the RTT estimate. A UTP_GET_MICROSECONDS that steps
	// back (or an earlier arrival time) gives no sample.
	if (pkt->transmissions == 1 && now >= pkt->time_sent) {
		const uint64_t ertt_us = now - pkt->time_sent;
		if (!got_rtt) {
			// First round trip time sample
			got_rtt = true;
			rtt_us = ertt_us;
			rtt_var_us = ertt_us / 2;
		} else {
			// Compute new round trip times
			const uint64_t delta = rtt_us > ertt_us ? rtt_us - ertt_us : ertt_us - rtt_us;
			rtt_var_us = rtt_var_us - rtt_var_us / 4 + delta / 4;
			rtt_us = rtt_us - rtt_us / 8 + ertt_us / 8;
		}
		// Skip 0-us samples (coarse or held clock): a 0 sample would pin delay_base at 0 for
		// DELAY_BASE_HISTORY minutes and hide real minimum round trips. Clamp to INT32_MAX:
		// past it, the wrap-aware minimum reads the sample as short.
		if (ertt_us != 0)
			rtt_hist.add_sample((uint32_t)std::min<uint64_t>(ertt_us, INT32_MAX), ctx->current_ms);
		const unsigned rtt_var_ms = (unsigned)((rtt_var_us + 500) / 1000);
		rto = std::max<unsigned>(rtt_ms() + rtt_var_ms * 4U, MIN_RTO);

		UTP_DEBUG_LOG(log, "rtt:%u avg:%u var:%u rto:%u",
			(unsigned)(ertt_us / 1000), rtt_ms(), rtt_var_ms, rto);
	} else if (!got_rtt && retransmit_count > 0) {
		// The round trip may exceed the timeout: then each packet is resent before its ACK, and
		// none gives a sample. Raise the timeout (RFC 6298, 5.7), and keep a longer one that it
		// backed off to, until a sample comes. The limit is for a path that loses packets: each
		// one resent would double the timeout again.
		raise_fallback_rto(this, retransmit_timeout);
	}
	retransmit_timeout = rto;
	if (!in_close_wait()) rto_timeout = ctx->current_ms + rto;
	// mark_lost() already removed need_resend packets from cur_window.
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

// Queues a sent packet for resend by flush_packets(), and cuts the window for its loss.
static inline void queue_lost_packet(UTPSocket *conn, const uint16_t v, OutgoingPacket *const pkt,
	const uint64_t cut_send_nr)
{
	// used in parse_log.py
	conn->log(UTP_LOG_NORMAL, "Packet %u lost. Resending", v);
	conn->cut_window_on_loss(pkt, cut_send_nr);
	conn->mark_lost(pkt);
	pkt->missing_reported = true;
}

// Rewinds flush_from so flush_packets() sends later queued losses once the window has room, then
// sends the first lost packet at once, whatever the window (RFC 5681, 3.2): lost packets the ACK
// does not report on may still fill the window.
static inline void resend_first_lost(UTPSocket *conn, const uint16_t first_lost)
{
	const uint16_t oldest = conn->oldest_seq();
	const uint16_t flushed = (conn->flush_from - oldest) & ACK_NR_MASK;
	if (flushed <= conn->cur_window_packets && ((first_lost - oldest) & ACK_NR_MASK) < flushed)
		conn->flush_from = first_lost;
	conn->skip_fast_resend_past(first_lost);
	conn->send_packet(conn->outbuf.get(first_lost));
}

// A packet the peer has not acknowledged, sent well before one it has, is lost (RACK, RFC
// 8985). This resends a packet whose later resend is lost, and the rest of a gap after the
// few packets resend_losses() resends, which would otherwise wait for a timeout. A quarter of
// the round trip tolerates reordering. A resent packet counts as sent at its resend, so it is
// resent again only once a packet sent after that resend is acknowledged.
// Only packets before `reported_end` count: the ACK says nothing of later ones, which may
// have arrived. A selective ACK covers the packets its mask has bits for (sack_reported_bits()),
// so the tail of a gap past them is resent once a later ACK covers it. An ST_STATE without one
// covers every packet sent (see utp_process_incoming()).
void UTPSocket::resend_lost_packets(const uint16_t reported_end, const uint64_t cut_send_nr)
{
	// an ended connection resends nothing (send_packet()), so it logs no resend either
	if (cur_window_packets == 0 || latest_acked_send_time == 0 || state >= CS_RESET)
		return;

	const uint16_t oldest = oldest_seq();
	const uint16_t n_reported = (reported_end - oldest) & ACK_NR_MASK;
	// none when a reordered ACK ends before the oldest packet in flight
	const int n = n_reported < 0x8000 ? std::min<int>(cur_window_packets, n_reported) : 0;

	// At least 1 ms, so a path under 4 ms still tolerates some reordering.
	const uint64_t reorder_window_us = std::max<uint64_t>(rtt_us / 4U, 1000U);
	if (latest_acked_send_time < reorder_window_us)
		return;
	const uint64_t lost_before = latest_acked_send_time - reorder_window_us;
	int lost = 0;
	uint16_t first_lost = 0;
	for (int i = 0; i < n; ++i) {
		OutgoingPacket *pkt = outbuf.get(oldest + i);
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
		const uint16_t v = (oldest + i) & ACK_NR_MASK;
		queue_lost_packet(this, v, pkt, cut_send_nr);
		if (lost++ == 0)
			first_lost = v;
	}
	if (lost == 0)
		return;

	resend_first_lost(this, first_lost);
}


int UTPSocket::selective_ack(const unsigned base, const uint8_t *const mask, const uint8_t len,
	const bool dup_ack, const uint64_t now, const uint32_t peer_time,
	const uint32_t peer_reply_micro, uint16_t (&resends)[MAX_EACK])
{
	if (cur_window_packets == 0) return 0;

	const int reported_bits = sack_reported_bits(len);
	int bits = len * 8 - 1;
	const uint16_t oldest = oldest_seq();
	// A current empty SACK with a sent packet past reported_bits means the peer holds a packet past
	// the mask; otherwise only zero bits below a set bit were overtaken by an arrived packet.
	// The highest send_nr of those the peer may hold, or 0 if this is no such SACK.
	uint64_t past_empty_sack = 0;
	if (((base - oldest) & ACK_NR_MASK) == 1 && sack_is_empty(mask, len)) {
		for (int i = 1 + reported_bits; i < cur_window_packets; ++i) {
			const OutgoingPacket *const pkt = outbuf.get(oldest + i);
			if (pkt != NULL && pkt->transmissions > 0)
				past_empty_sack = std::max(past_empty_sack, pkt->send_nr);
		}
	}
	bool seen_acked = past_empty_sack != 0;

	// Newly-acknowledged packets seen above v during this reverse scan: total count (for
	// first-transmission holes, which precede every higher seq_nr), top three send_nrs from
	// sacked_send_nr() (for resent holes), and on a current duplicate SACK for a resent oldest,
	// the highest send_nr of an unreported resend whose send time the ACK echoes (at most +1).
	unsigned new_any = 0;
	uint64_t new1 = 0, new2 = 0, new3 = 0, new_echo = 0;
	const bool count_losses = counts_sack_losses(this);
	const bool track_echo = dup_ack && ((base - oldest) & ACK_NR_MASK) == 1
		&& oldest_packet()->transmissions > 1;

	// resends is a stack of sequence numbers we need to resend. Since we
	// iterate in reverse over the acked packets, at the end, the top packets
	// are the ones we want to resend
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
		const uint16_t v = (base + bits) & ACK_NR_MASK;

		// Ignore sequence numbers outside [oldest, seq_nr).
		if (((seq_nr - v - 1) & ACK_NR_MASK) >= (uint16_t)cur_window_packets)
			continue;

		const bool bit_set = bits >= 0 && (mask[bits>>3] & (1 << (bits & 7)));

		// ignore bits that represents packets we haven't sent yet
		// or packets that have already been acked
		OutgoingPacket *pkt = outbuf.get(v);
		if (bit_set && (!pkt || pkt->transmissions > 0))
			seen_acked = true;
		if (!pkt || pkt->transmissions == 0) {
			UTP_DEBUG_LOG(log, "skipping %u. pkt:%p transmissions:%u %s",
				v, (void*)pkt, pkt?pkt->transmissions:0, pkt?"(not sent yet?)":"(already acked?)");
			continue;
		}

		// Count the number of segments that were successfully received past it.
		if (bit_set) {
			// A reordered old SACK whose mask still covers oldest cannot cumulatively ACK it here.
			if (v == oldest)
				continue;
			if (new_any < DUPLICATE_ACKS_BEFORE_RESEND)
				++new_any;
			const uint64_t s = sacked_send_nr(pkt, now, peer_time, peer_reply_micro);
			if (s > new1) { new3 = new2; new2 = new1; new1 = s; }
			else if (s > new2) { new3 = new2; new2 = s; }
			else if (s > new3) { new3 = s; }
			else if (track_echo && s == 0
				&& echoes_send_since(pkt->time_sent, peer_time, peer_reply_micro))
				new_echo = std::max(new_echo, pkt->send_nr);
			ack_packet(v, now, peer_time, peer_reply_micro);
			continue;
		}

		if (seen_acked && bits < reported_bits
			&& (pkt->transmissions == 1 || new1 > pkt->send_nr
				|| (past_empty_sack > pkt->send_nr
					&& answers_last_send(pkt, now, peer_time, peer_reply_micro))))
			pkt->missing_reported = true;

		unsigned add = pkt->transmissions == 1 ? new_any
			: (new1 > pkt->send_nr) + (new2 > pkt->send_nr) + (new3 > pkt->send_nr);
		if (v == oldest && add == 0 && new_echo > pkt->send_nr)
			add = 1;
		const bool was_at_limit = pkt->sacked_after >= DUPLICATE_ACKS_BEFORE_RESEND;
		pkt->sacked_after = std::min<unsigned>(DUPLICATE_ACKS_BEFORE_RESEND, pkt->sacked_after + add);

		// The ACK that takes the count to the limit resends at once (up to four packets), past the
		// window too: a fast resend. A queued packet is not in cur_window, so a resend of it for
		// each later ACK would overfill the window: flush_packets() sends it when there is room.
		if (count_losses && pkt->sacked_after >= DUPLICATE_ACKS_BEFORE_RESEND
			&& !(pkt->need_resend && was_at_limit)) {
			// resends is a stack, and we're mostly interested in the top of it
			// if we're full, just throw away the lower half
			if (nr >= MAX_EACK - 2) {
				memmove(resends, &resends[MAX_EACK/2], (nr - MAX_EACK / 2) * sizeof(resends[0]));
				nr -= MAX_EACK / 2;
			}
			resends[nr++] = v;

			UTP_DEBUG_LOG(log, "no ack for %u", v);
		} else {
			UTP_DEBUG_LOG(log, "not resending %u sacked_after:%u dup_ack:%u fast_resend_seq_nr:%u",
				v, pkt->sacked_after, duplicate_ack, fast_resend_seq_nr);
		}
	} while (--bits >= -1);

	return nr;
}

// Resend packet v, presumed lost. Cuts the window for the loss, but not for a
// packet still waiting for its resend: resend_lost_packets() or a timeout has
// judged the loss of that copy.
void UTPSocket::resend_lost(const uint16_t v, OutgoingPacket *const pkt, const uint64_t cut_send_nr)
{
	if (state >= CS_RESET) return;

	// used in parse_log.py
	log(UTP_LOG_NORMAL, "Packet %u lost. Resending", v);

	// before send_packet() assigns a new send_nr for the resend
	if (!pkt->need_resend) cut_window_on_loss(pkt, cut_send_nr);
	mtu_packet_lost(pkt, "PROBE-RESEND");

	pkt->missing_reported = true;
	skip_fast_resend_past(v);
	send_packet(pkt, true);
}

AckCount count_acked(UTPSocket *conn, const PacketFormatV1 *pf1, const uint16_t pk_ack_nr,
	const uint8_t *selack_ptr, const uint64_t time)
{
	// Process acknowledgment
	// acks is the number of packets that was acked
	int acks = (pk_ack_nr - (conn->seq_nr - 1 - conn->cur_window_packets)) & ACK_NR_MASK;

	// this happens when we receive an old ack nr
	if (acks > conn->cur_window_packets) acks = 0;

	AckCount count{};
	count.acks = acks;
	const uint32_t peer_time = pf1->tv_usec;
	const uint32_t peer_reply_micro = pf1->reply_micro;
	enum class ReorderCheck : uint8_t { WATCH, PROVED, SKIP };
	ReorderCheck reorder = conn->reordering_seen ? ReorderCheck::SKIP : ReorderCheck::WATCH;

	auto count_pkt = [&](const OutgoingPacket *const pkt) noexcept {
		assert((int)(pkt->payload) >= 0);
		count.newly_acked = true;
		count.acked_bytes += pkt->payload;
		// An MTU probe in this ACK may have set the echo and proves nothing for data.
		if (reorder != ReorderCheck::SKIP && pkt->probe_size != 0)
			reorder = ReorderCheck::SKIP;
		// Only a packet sent once gives a round trip: a resent packet's time_sent is its
		// last resend, and the ACK may answer an earlier copy (Karn's rule). The delay
		// estimate is capped at this round trip, so a short one would shift the delay base.
		if (pkt->transmissions == 1) {
			// in case our clock is not monotonic
			if (pkt->time_sent < time)
				count.min_rtt = std::min<int64_t>(count.min_rtt, time - pkt->time_sent);
			else
				count.min_rtt = std::min<int64_t>(count.min_rtt, 50000);
		} else if (reorder == ReorderCheck::WATCH && pkt->fast_resent) {
			if (conn->shortest_rtt() == 0 || !has_timestamps(peer_time, peer_reply_micro))
				reorder = ReorderCheck::SKIP;
			else if (echoes_earlier_copy(conn, pkt, peer_time, peer_reply_micro))
				reorder = ReorderCheck::PROVED;
		}
	};

	for (int i = 0; i < acks; ++i) {
		const uint32_t seq = (conn->oldest_seq() + i) & ACK_NR_MASK;
		const OutgoingPacket *const pkt = conn->outbuf.get(seq);
		if (pkt == 0 || pkt->transmissions == 0) continue;
		count_pkt(pkt);
	}

	count.oldest_acked = count.newly_acked;
	if (selack_ptr != NULL) {
		conn->peer_sent_sack = true;
		const uint8_t len = selack_ptr[-1];
		count.sack_empty = sack_is_empty(selack_ptr, len);
		if (!count.sack_empty && conn->cur_window_packets > 1) {
			const unsigned base = (pk_ack_nr + 2) & ACK_NR_MASK;
			const bool track_sacked_send_nr = counts_sack_losses(conn) && acks == 0
				&& conn->oldest_packet()->transmissions > 1;
			for (int bits = len * 8 - 1; bits >= 0; --bits) {
				if (!(selack_ptr[bits >> 3] & (1 << (bits & 7))))
					continue;
				const uint16_t v = (base + bits) & ACK_NR_MASK;
				// Ignore sequence numbers outside (oldest, seq_nr).
				const uint16_t dist = (conn->seq_nr - v - 1) & ACK_NR_MASK;
				if (dist >= (uint16_t)(conn->cur_window_packets - 1))
					continue;
				const OutgoingPacket *const pkt = conn->outbuf.get(v);
				if (!pkt || pkt->transmissions == 0)
					continue;
				count_pkt(pkt);
				// The caller counts one duplicate ACK however many bits are new, so a timestamp is
				// enough here, whether or not the peer had reported pkt missing: if the bits are
				// for earlier copies, a packet sent since pkt's resend still arrived.
				if (track_sacked_send_nr) {
					count.max_sacked_send_nr = std::max(count.max_sacked_send_nr,
						echoes_send_since(pkt->time_sent, peer_time, peer_reply_micro)
							? pkt->send_nr
							: conn->sacked_send_nr(pkt, time, peer_time, peer_reply_micro));
				}
			}
		}
	}

	// The count rule resent a packet and the original arrived: the path reorders, so from here on
	// selective ACKs outside close wait use only time (RFC 8985, 6.2).
	if (reorder == ReorderCheck::PROVED)
		conn->reordering_seen = true;

	return count;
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
// timestamps, it must also come a round trip after the resend. On a path that
// reorders, selective ACKs stop counting outside close wait. Before the first
// round trip sample, duplicate SYN-ACKs from a peer whose SYN-ACK carries no
// timestamp echo still ack the SYN after DATA goes out: without a selective ACK,
// count no more duplicate ACKs than packets sent after the oldest.
void count_duplicate_ack(UTPSocket *conn, const PacketFormatV1 *pf1, const uint16_t pk_ack_nr,
	const uint8_t pk_flags, const uint8_t *selack_ptr, const AckCount &count, const uint64_t time)
{
	if (selack_ptr != NULL ? !counts_sack_losses(conn) : conn->peer_sent_sack && !conn->got_fin) {
		conn->duplicate_ack = 0;
		return;
	}
	// in outbuf while cur_window_packets > 0, but maybe not sent yet
	const OutgoingPacket *oldest_pkt = conn->oldest_packet();
	const uint32_t peer_time = pf1->tv_usec;
	const uint32_t reply_micro = pf1->reply_micro;
	if (pk_ack_nr == ((conn->oldest_seq() - 1) & ACK_NR_MASK)
		&& pk_flags == ST_STATE
		&& pf1->windowsize == conn->max_window_user
		&& oldest_pkt->transmissions > 0
		&& (!has_timestamps(peer_time, reply_micro)
			|| echoes_send_since(oldest_pkt->time_sent, peer_time, reply_micro))
		&& (selack_ptr == NULL
			? (conn->got_rtt
				|| conn->sent_after_past_sack(oldest_pkt->send_nr, 0) > conn->duplicate_ack)
			: (count.sack_empty
				? conn->answers_last_send(oldest_pkt, time, peer_time, reply_micro)
					&& conn->sent_after_past_sack(oldest_pkt->send_nr, sack_reported_bits(selack_ptr[-1])) > conn->duplicate_ack
				: (oldest_pkt->transmissions == 1
					? count.newly_acked : count.max_sacked_send_nr > oldest_pkt->send_nr)))) {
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

// Acknowledges cumulative and selective packets; returns how many lost packets were written to
// `resends` for resend_losses() to transmit.
int ack_sent_packets(UTPSocket *conn, const PacketFormatV1 *pf1, const uint16_t pk_ack_nr,
	const uint8_t *selack_ptr, const uint64_t time, const int acks,
	uint16_t (&resends)[MAX_EACK])
{
	// Update fast resend counter
	conn->skip_fast_resend_past(pk_ack_nr);

	UTP_DEBUG_LOG(conn->log, "fast_resend_seq_nr:%u", conn->fast_resend_seq_nr);

	for (int i = 0; i < acks; ++i) {
		int ack_status = conn->ack_packet(conn->oldest_seq(), time, pf1->tv_usec,
			pf1->reply_micro);
		// if ack_status is 0, the packet was acked.
		// if acl_stauts is 1, it means that the packet had already been acked
		// if it's 2, the packet has not been sent yet
		// We need to break this loop in the latter case. This could potentially
		// happen if we get an ack_nr that does not exceed what we have stuffed
		// into the outgoing buffer, but does exceed what we have sent
		if (ack_status == 2) {
			#ifdef _DEBUG
			OutgoingPacket* pkt = conn->oldest_packet();
			assert(pkt->transmissions == 0);
			#endif

			break;
		}
		conn->cur_window_packets--;

		UTP_DEBUG_LOG(conn->log, "decementing cur_window_packets:%u", conn->cur_window_packets);
	}

	// packets in front of this may have been acked by a
	// selective ack. Keep decreasing the window packet size
	// until we hit a packet that is still waiting to be acked
	// in the send queue
	// this is especially likely to happen when the other end
	// has the selective ACK send bug older versions of uTP had
	while (conn->cur_window_packets > 0 && !conn->oldest_packet()) {
		conn->cur_window_packets--;

		UTP_DEBUG_LOG(conn->log, "decementing cur_window_packets:%u", conn->cur_window_packets);
	}

	#ifdef _DEBUG
	if (conn->cur_window_packets == 0)
		assert(conn->cur_window == 0);
	#endif

	// this invariant should always be true
	assert(conn->cur_window_packets == 0 || conn->oldest_packet());

	return selack_ptr != NULL
		? conn->selective_ack(pk_ack_nr + 2, selack_ptr, selack_ptr[-1], acks == 0, time,
			pf1->tv_usec, pf1->reply_micro, resends)
		: 0;
}

void resend_losses(UTPSocket *conn, const uint16_t pk_ack_nr, const uint8_t pk_flags,
	const uint8_t *selack_ptr, const uint16_t *const resends, int nr, const uint64_t cut_send_nr)
{
	// Snapshot oldest's send_nr when this SACK's count_duplicate_ack() reached the resend
	// threshold, so a re-entrant UTP_SENDTO cannot leave an inner non-SACK count for an outer
	// selective ACK to act on (and bypass fast_resend_seq_nr).
	const uint64_t dupack_send_nr = selack_ptr != NULL && conn->cur_window_packets > 0
		&& conn->duplicate_ack == DUPLICATE_ACKS_BEFORE_RESEND
		? conn->oldest_packet()->send_nr : 0;

	// Resend max 4 packets that selective_ack() found lost. A re-entrant ACK inside a resend
	// below can prove reordering or ack/resend queued holes.
	for (int i = 0; nr > 0 && i < 4 && counts_sack_losses(conn); ) {
		const uint16_t v = resends[--nr];
		if (((conn->seq_nr - v - 1) & ACK_NR_MASK) >= (uint16_t)conn->cur_window_packets)
			continue;
		OutgoingPacket *pkt = conn->outbuf.get(v);

		// A re-entrant callback inside UTP_SENDTO may have already acked or resent v.
		if (!pkt || pkt->sacked_after < DUPLICATE_ACKS_BEFORE_RESEND) continue;

		// On Loss
		conn->resend_lost(v, pkt, cut_send_nr);
		++i;
	}

	// Three duplicate ACKs: the oldest packet in flight is lost. It goes out
	// after the selective-ACK resends above (which clear duplicate_ack via
	// send_packet() when they resend oldest) and with the delay this ACK
	// reported. Without a selective ACK, fast_resend_seq_nr prevents resending oldest twice
	// (including after a peer's FIN, when an older libutp stops sending selective ACKs even
	// on a reordering path).
	// A lost MTU probe was counted as lost in count_duplicate_ack(); it is resent without
	// UTP_UDP_DONTFRAG, as every resend is, and the window is kept.
	if (conn->cur_window_packets > 0 && conn->duplicate_ack == DUPLICATE_ACKS_BEFORE_RESEND) {
		const unsigned oldest = conn->oldest_seq();
		// duplicate_ack counts only once this packet was sent
		OutgoingPacket *pkt = conn->outbuf.get(oldest);
		if (selack_ptr != NULL
			? (counts_sack_losses(conn) && dupack_send_nr != 0 && pkt->send_nr == dupack_send_nr)
			: ((oldest - conn->fast_resend_seq_nr) & ACK_NR_MASK) <= OUTGOING_BUFFER_MAX_SIZE) {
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
		== conn->oldest_seq();
	const uint16_t reported_end = selack_ptr != NULL
		? pk_ack_nr + 2 + sack_reported_bits(selack_ptr[-1])
		: pk_flags == ST_STATE && !conn->got_fin && current_ack ? conn->seq_nr : pk_ack_nr + 2;
	conn->resend_lost_packets(reported_end, cut_send_nr);
}

// Entering close wait stops new writes, tail loss probes, and RTO retransmits: resend any sent
// packets whose count-rule resend reordering_seen deferred.
void resend_deferred_losses(UTPSocket *conn)
{
	if (!conn->reordering_seen || conn->cur_window_packets == 0)
		return;
	const uint16_t oldest = conn->oldest_seq();
	const uint64_t cut_send_nr = conn->next_send_nr;
	bool marked = false;
	uint16_t first_marked = 0;
	for (int i = 0; i < conn->cur_window_packets; ++i) {
		const uint16_t v = (oldest + i) & ACK_NR_MASK;
		OutgoingPacket *const pkt = conn->outbuf.get(v);
		if (pkt == NULL || pkt->need_resend) continue;
		if (pkt->transmissions == 0) break;
		if (pkt->sacked_after < DUPLICATE_ACKS_BEFORE_RESEND) continue;
		queue_lost_packet(conn, v, pkt, cut_send_nr);
		if (!marked) {
			first_marked = v;
			marked = true;
		}
	}
	if (marked)
		resend_first_lost(conn, first_marked);
}
