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

#include "utp_socket.h"

// Data timeouts in a row after which the path may have narrowed below the
// floor with no ICMP report: a black hole (RFC 8899, section 4.3). Its
// default MAX_PROBES is 3. libutp kills the connection at the 5th.
#define MTU_BLACK_HOLE_TIMEOUTS 3

// The MTU search ends once floor and ceiling are this many bytes apart or
// less: another probe would gain at most that, about 1% of a 1400-byte packet
#define MTU_SEARCH_DONE_GAP 16

// The IPv4 search's floor, a UDP payload: a 604-byte datagram, 28 bytes over
// IPV4_MIN_DATAGRAM
#define MTU_IPV4_FLOOR 576

// Common link MTUs (IP datagram bytes), largest first: jumbo, Ethernet,
// PPPoE, 6in4, GRE, 6in4 over PPPoE, DS-Lite, WireGuard (IPv4 outer, IPv6
// outer, over PPPoE), common VPNs, IPsec, IPv6 minimum, SLIP. Not the IPv4
// minimum, 576: it is the IPv4 floor.
// The search probes these sizes, and ends when none is left
// between floor and ceiling.
static const uint16_t MTU_COMMON_SIZES[] = {
	9000, 1500, 1492, 1480, 1476, 1472, 1460, 1440, 1420, 1412, 1400, 1380, 1280, 1006
};
// Tunnel headers are mostly multiples of 20 bytes (IPv4 20, IPv6 40,
// WireGuard 60 and 80), and so are the paths they leave below a link's MTU.
// With no common size left, the search probes the IP sizes that are
// multiples of this, and bisects the last gap.
#define MTU_GRID 20

// The size to probe with `pkt`, a packet about to be sent, or 0 for none.
//
// While the search is open, packets are mtu.floor bytes or less, a size
// known to get through. One new data packet at a time is the probe: it is
// padded to mtu.last, the size being probed, and sent with
// UTP_UDP_DONTFRAG. The probe waits until the window has room for enough
// packets after it to raise duplicate ACKs, so its loss is seen in a round
// trip rather than at a timeout. A window that stays too small for that, out
// of slow start or capped by the peer or UTP_SNDBUF, sends the probe when
// nothing else is in flight, once there is an RTT sample: a timeout then
// blames the probe alone, without a congestion response.
size_t UTPSocket::mtu_probe_size_for(const OutgoingPacket *pkt) const
{
	const PacketFormatV1 *p1 = (const PacketFormatV1*)pkt->data;
	uint16_t const pkt_seq_nr = p1->seq_nr;
	// a packet built before the floor came down goes with UTP_UDP_FRAGMENT
	if (pkt->transmissions > 0 || p1->type() != ST_DATA || pkt->length > mtu.floor)
		return 0;
	bool const oldest = pkt_seq_nr == oldest_seq();
	bool lone;
	size_t const probe_size = mtu_probe_size_wanted(lone);
	if (lone && !oldest) return 0;
	// the padding counts against the window too (pkt->padding); is_full()
	// keeps room for it
	if (probe_size == 0 || cur_window + (probe_size - pkt->length) > max_send()) return 0;
	return probe_size;
}

// The size a new data packet is to be probed at, once the window has room for
// its padding; 0 if it is not to be a probe. `lone`: only with no packet before
// it in flight. mtu_probe_size_for() describes the rules.
size_t UTPSocket::mtu_probe_size_wanted(bool &lone) const
{
	lone = false;
	if (mtu.floor >= mtu.ceiling || mtu.probe != NULL) return 0;
	size_t const max_send = this->max_send();
	uint32_t const min_probe = mtu.floor + PROBE_PADDING_MIN;
	// no probe fits: even the smallest padded probe exceeds max_send
	if (max_send < min_probe - get_header_size()) return 0;

	// A probe bigger than a window the peer or UTP_SNDBUF keep smaller would
	// never go out, and the search would stop: take the next lower common
	// size until it fits, or halve toward the floor when none is left. The
	// ceiling stays: the path did not refuse the size, and the window may grow.
	size_t target = mtu.last;
	size_t const room = std::min(send_buffer(), max_window_user);
	while (target - mtu.floor > MTU_SEARCH_DONE_GAP && room < target - get_header_size()) {
		uint32_t const common = mtu_common_size(min_probe, (uint32_t)target, false);
		target = common != 0 ? common : (mtu.floor + target) / 2;
	}
	// near the end of the search, target may have no room for a full packet's
	// padding: probe the smallest size that has
	size_t const probe_size = std::max<size_t>(target, min_probe);
	if (probe_size > mtu.ceiling) return 0;

	size_t const probe_payload = probe_size - get_header_size();
	// the probe (padded to probe_size) and enough packets after it to raise
	// duplicate ACKs
	size_t const probe_window = DUPLICATE_ACKS_BEFORE_RESEND * get_packet_size() + probe_payload;
	if (max_send < probe_window) {
		bool const window_stays_small = !slow_start || room < probe_window;
		// Before the first RTT sample, a timeout takes seconds to show a lone probe lost.
		// A lone probe must fit once the window drains: otherwise is_full() holds every
		// new packet for a probe mtu_probe_size_for() never sends.
		if (!window_stays_small || !got_rtt || max_send < probe_payload) return 0;
		lone = true;
	}
	return probe_size;
}

// this should be called every time we change mtu.floor or mtu.ceiling
void UTPSocket::mtu_search_update()
{
	assert(mtu.floor <= mtu.ceiling);

	// enable a new probe to be sent
	mtu.probe = NULL;
	mtu.probe_losses = 0;
	mtu.probe_late = 0;

	// Binary search over the common sizes the floor can be padded to
	// (PROBE_PADDING_MIN) below the ceiling; the upper median favours the
	// larger sizes
	uint32_t const lo = mtu.floor + PROBE_PADDING_MIN;
	uint32_t common = mtu_common_size(lo, mtu.ceiling, true);
	// A common size less than PROBE_PADDING_MIN below a ceiling still to be
	// probed gives way to it, as to a larger common size: once it is the
	// floor, a full packet cannot be padded to the ceiling (1464 bytes, below
	// Ethernet's 1472), and the search would end short of it. Not with
	// mtu.grid_search: a ceiling whose probe was lost already
	// (mtu_probe_lost()) is no likelier the path's
	if (common != 0 && !mtu.ceiling_probed && !mtu.grid_search && mtu.ceiling - common < PROBE_PADDING_MIN)
		common = mtu.ceiling;
	// if the floor and ceiling are close enough, consider the
	// MTU binary search complete. With no common size left, a path between
	// the common sizes is rare: stop there too, unless mtu.grid_search
	bool const done = mtu.ceiling - mtu.floor <= MTU_SEARCH_DONE_GAP
		|| (common == 0 && !mtu.grid_search);
	if (done) {
		// The search stops up to MTU_SEARCH_DONE_GAP bytes short of the
		// ceiling, which is often the path's MTU itself: the host's, the
		// route's with utp_route_udp_mtu(), or an ICMP report's. Probe it
		// once first. Not when a full packet has no room to be padded to it
		// (mtu_probe_size_for()): the probe would never go out, and the
		// search never end.
		if (!mtu.ceiling_probed && mtu.ceiling >= lo) {
			mtu.last = mtu.ceiling;
			return;
		}
		// Then a common size left within MTU_SEARCH_DONE_GAP: it is likely
		// the path's MTU (1472 bytes IP, 12 bytes over a 1460-byte floor)
		if (common != 0) {
			mtu.last = common;
			return;
		}
		// We set the current value to floor since that's the only size we
		// know can go through, and the ceiling to floor to terminate the
		// searching
		mtu.last = mtu.floor;
		mtu_log("DONE");
		if (mtu.floor < mtu.ceiling) {
			mtu.ceiling = mtu.floor;
			mtu.ceiling_source = MtuSearch::CEILING_SEARCH;
		}
		mtu.grid_search = false;
		return;
	}
	uint32_t const grid = common != 0 ? 0 : mtu_grid_size(lo, mtu.ceiling);
	mtu.last = common != 0 ? common : grid != 0 ? grid : (mtu.floor + mtu.ceiling) / 2;
}

// The oldest packet in flight timed out: settle the MTU probe, and search
// again after MTU_BLACK_HOLE_TIMEOUTS in a row. Returns
// whether the loss was the probe's size alone, which needs no congestion
// response.
bool UTPSocket::mtu_timeout()
{
	// Nothing in flight, nothing lost. Else outbuf holds the oldest packet.
	if (cur_window_packets == 0) return false;

	// The oldest packet not acked is the probe, and it was the only
	// packet sent or a packet after it was selectively acked:
	// everything else arrived, so it was most likely dropped for its
	// size. If every packet sent timed out, that says nothing about
	// its size.
	uint16_t const oldest = oldest_seq();
	// `unacked`: a packet after the oldest was sent and not acked,
	// so it timed out too
	bool acked, unacked;
	packets_after(oldest, acked, unacked);
	OutgoingPacket *first = outbuf.get(oldest);
	// A probe lost for its size says nothing about congestion (RFC
	// 8899, section 3). To accelerate the binary search for the MTU,
	// resend immediately and don't reset the window size. Not when
	// its unpadded resend is lost too, or when other packets timed
	// out with it: that loss is congestion's
	bool const ignore_loss = !unacked && probe_lost_first_time(first);
	mtu_settle_probe(first, acked, unacked, "PROBE-TIMEOUT");
	log(UTP_LOG_MTU, "MTU [TIMEOUT]");

	// Packets larger than the family floor, yet no larger than the
	// floor, lost again and again: the path may have narrowed below
	// the floor. Larger ones, built before an ICMP report lowered it,
	// go out with UTP_UDP_FRAGMENT and say nothing. A probe counts at
	// its packet's size: send_packet() pads a copy. Search again from
	// the family floor. Lost ACKs, or an outage, time out on a path
	// that still carries the old floor: probe that size first. The
	// ceiling stays: a search that had ended then ends at that probe's
	// ACK, with no probes of the sizes it ruled out.
	if (retransmit_count == MTU_BLACK_HOLE_TIMEOUTS - 1
		&& first->length > mtu_family_floor() && first->length <= mtu.floor) {
		mtu_log("BLACK-HOLE");
		uint32_t const lost_floor = mtu.floor;
		mtu.floor = mtu_family_floor();
		mtu_reset(lost_floor);
	}
	return ignore_loss;
}

// Of the packets in the window after `seq`: `acked`, one was acked;
// `unacked`, one was sent and not acked.
void UTPSocket::packets_after(uint16_t seq, bool &acked, bool &unacked) const
{
	acked = unacked = false;
	uint16_t const oldest = oldest_seq();
	for (int i = ((seq - oldest) & ACK_NR_MASK) + 1; i < cur_window_packets; ++i) {
		OutgoingPacket const *p = outbuf.get(oldest + i);
		if (p == NULL) acked = true;
		else if (p->transmissions > 0) unacked = true;
	}
}

// Count the probe in flight lost, and mark it lost for its size, so its resend gets no
// congestion response. Each packet keeps its own mark: a second probe lost
// before the first is resent must not clear the first one's
void UTPSocket::mtu_probe_mark_lost()
{
	++_stats.mtu_probes_lost;
	mtu.probe->lost_for_size = true;
	mtu.lost_seq = ((PacketFormatV1*)mtu.probe->data)->seq_nr;
}

// `pkt`, sent before, was lost. If it is the probe, count the loss and log `tag`.
void UTPSocket::mtu_packet_lost(const OutgoingPacket *pkt, const char *tag)
{
	if (pkt == mtu.probe) {
		mtu_probe_lost();
		mtu_log(tag);
	}
}

// `pkt`, sent before, was lost: count it lost for its size when a packet after
// it was acked or none was sent. Settle the probe either way.
void UTPSocket::mtu_settle_probe(const OutgoingPacket *pkt, bool acked, bool unacked, const char *tag)
{
	if (acked || !unacked)
		mtu_packet_lost(pkt, tag);
	mtu.probe = NULL;
}

// The probe was lost: probe its size again, or lower the ceiling below it
// after MTU_PROBE_TRIES losses in a row. A probe at the host's ceiling with
// the search still wide open is the first try (mtu_reset()): its losses send
// the search on below it instead, and keep the ceiling, which is not probed
// again (mtu.ceiling_probed) unless no common size is below it.
void UTPSocket::mtu_probe_lost()
{
	mtu_probe_mark_lost();
	// Losses count for the largest size lost in a row: a smaller probe, made
	// to fit the window, says that size fails too. A larger one starts anew.
	if (mtu.probe_losses == 0 || mtu.probe->probe_size > mtu.probe_losses_size) {
		mtu.probe_losses = 0;
		mtu.probe_losses_size = mtu.probe->probe_size;
	}
	if (++mtu.probe_losses < MTU_PROBE_TRIES) {
		mtu.probe = NULL;
		return;
	}
	mtu_postpone_reset();
	bool const lost_ceiling = mtu.probe_losses_size == mtu.ceiling
		&& mtu.ceiling - mtu.floor > MTU_SEARCH_DONE_GAP;
	if (lost_ceiling && mtu.ceiling_source == MtuSearch::CEILING_HOST) {
		// With no common size below, binary search, and try the ceiling
		// again at the end (mtu_search_update()). Not from a floor an earlier
		// search found: that search ended there.
		if (mtu_no_common_size_above(mtu_family_floor()))
			mtu.grid_search = true;
		else
			mtu.ceiling_probed = true;
		mtu_search_update();
		// Tunnels often use the IPv6 minimum MTU: probe it next. For IPv6
		// it is the floor. Below a jumbo ceiling, probe Ethernet first.
		uint32_t const ipv6_min = IPV6_MIN_MTU - ip_overhead();
		uint32_t const ethernet = ETHERNET_MTU - ip_overhead();
		if (mtu.floor + PROBE_PADDING_MIN <= ethernet && ethernet < mtu.ceiling)
			mtu.last = ethernet;
		else if (mtu.floor + PROBE_PADDING_MIN <= ipv6_min && ipv6_min < mtu.ceiling)
			mtu.last = ipv6_min;
		return;
	}
	// A reported ceiling lost with no common size below: search the grid,
	// as below a host ceiling lost at its first try
	if (lost_ceiling && mtu.ceiling_source == MtuSearch::CEILING_REPORTED
		&& mtu_no_common_size_above(mtu.floor))
		mtu.grid_search = true;
	mtu.ceiling = mtu.probe_losses_size - 1;
	mtu.ceiling_source = MtuSearch::CEILING_SEARCH;
	// just below a lost size, the ceiling is worth a probe only as a common size
	mtu.ceiling_probed = mtu_common_size(mtu.ceiling, mtu.ceiling + 1, false) == 0;
	mtu_search_update();
}

void UTPSocket::mtu_probe_acked(const OutgoingPacket *pkt, const uint16_t seq,
	const uint32_t peer_time, const uint32_t peer_reply_micro)
{
	// The probe arrived at its padded size: a cumulative or a selective ACK.
	// A resent probe is no longer the probe (send_packet()).
	uint32_t arrived = pkt == mtu.probe ? pkt->probe_size : 0;
	if (pkt->lost_for_size && seq == mtu.lost_seq && pkt->transmissions == 2
		&& echoes_earlier_copy(this, pkt, peer_time, peer_reply_micro)) {
		// The probe may only be late, overtaken by later packets. Forget the loss, but only
		// MTU_PROBE_LATE_MAX times until the next mtu_search_update(): a peer whose
		// ACK clock lags echoes so on every resend. With no loss counted, the probe
		// was lost before the last one: that uses up none of them.
		if (mtu.probe_late < MTU_PROBE_LATE_MAX && mtu.probe_losses != 0) {
			++mtu.probe_late;
			mtu.probe_losses = 0;
		}
		// A probe counted lost arrived too, if the ACK's timestamps echo the padded
		// copy and not the resend: a late ACK must not lower the ceiling below a size
		// that fits. The peer echoes the last packet it took, not the one acked: a
		// packet of ours sent before the resend and reordered behind it, or a peer
		// whose ACK clock lags the arrival time it measures, makes the resend's ACK
		// echo an earlier copy too. A lone probe's resend comes a whole timeout after
		// it: only an echo older than the resend by half the timeout is the padded
		// copy's. Else the floor would rise to a size the path dropped.
		if (echoes_earlier_by(pkt->time_sent, uint64_t(rto) * 500U, peer_time, peer_reply_micro))
			arrived = pkt->probe_size;
	}
	if (pkt == mtu.probe) mtu.probe = NULL;
	if (arrived > mtu.floor) {
		mtu.floor = arrived;
		if (mtu.floor > mtu.ceiling) {
			mtu.ceiling = mtu.floor;
			mtu.ceiling_source = MtuSearch::CEILING_SEARCH;
		}
		mtu_search_update();
		// One packet of the new size must fit: with nothing in flight, no ACK would grow the window.
		// RFC 8899, section 3, forbids a raise in bytes, but LEDBAT's minimum window is a number
		// of packets (RFC 6817, 2.4.2).
		max_window = std::max(max_window, get_packet_size());
		mtu_log("ACK");
	}
}

bool UTPSocket::mtu_no_common_size_above(uint32_t floor) const
{
	return mtu_common_size(floor + PROBE_PADDING_MIN, mtu.ceiling, false) == 0;
}

// The size the family is sure to carry. Less would not pass TCP... IPv6
// guarantees a 1280-byte MTU (RFC 8200): 1232 bytes of UDP payload.
uint32_t UTPSocket::mtu_family_floor() const
{
	return addr.get_family() == AF_INET6 ? IPV6_MIN_MTU - ip_overhead() : MTU_IPV4_FLOOR;
}

// The common size (MTU_COMMON_SIZES as UDP payload) in [lo, hi): the upper
// median of those there if `median`, else the largest; 0 if there is none.
// A size less than PROBE_PADDING_MIN below another (1412 and 1420) gives
// way to it: once the lower one is the floor, a full packet cannot be
// padded to the upper one, and the search would end short of it.
uint32_t UTPSocket::mtu_common_size(uint32_t lo, uint32_t hi, bool median) const
{
	uint32_t const overhead = ip_overhead();
	uint32_t sizes[std::size(MTU_COMMON_SIZES)];
	size_t n = 0;
	for (uint16_t const common_mtu : MTU_COMMON_SIZES) {
		uint32_t const size = common_mtu - overhead;
		if (lo <= size && size < hi) sizes[n++] = size;
	}
	if (n == 0) return 0;
	// largest first: the upper median is the ((n - 1) / 2)th
	size_t i = median ? (n - 1) / 2 : 0;
	while (i > 0 && sizes[i - 1] - sizes[i] < PROBE_PADDING_MIN) --i;
	return sizes[i];
}

// The upper median of the sizes in [lo, hi) whose IP datagram is a multiple
// of MTU_GRID bytes, as UDP payload; 0 if there is none.
uint32_t UTPSocket::mtu_grid_size(uint32_t lo, uint32_t hi) const
{
	uint32_t const overhead = ip_overhead();
	uint32_t const first = (lo + overhead + MTU_GRID - 1) / MTU_GRID;
	uint32_t const last = (hi + overhead - 1) / MTU_GRID;
	if (first > last) return 0;
	return (first + (last - first + 1) / 2) * MTU_GRID - overhead;
}

// Probe the ceiling first; lost, the search goes on below it
// (mtu_probe_lost()). With no common size above `grid_floor` it goes over the
// grid, also when a probe made smaller to fit the window is lost in place of
// the ceiling's. `source`: where the ceiling came from.
void UTPSocket::mtu_search_from_ceiling(uint32_t grid_floor, MtuSearch::CeilingSource source)
{
	mtu.ceiling_source = source;
	mtu.ceiling_probed = false;
	mtu.grid_search = mtu_no_common_size_above(grid_floor);
	mtu_search_update();
	mtu.last = mtu.ceiling;
}

void UTPSocket::mtu_log(const char *tag)
{
	log(UTP_LOG_MTU, "MTU [%s] floor:%d ceiling:%d current:%d", tag, mtu.floor, mtu.ceiling, mtu.last);
}

void UTPSocket::mtu_postpone_reset() noexcept
{
	uint64_t const due = ctx->current_ms + MTU_SEARCH_RESTART_MS;
	// 0 is the "never started" sentinel in mtu_reset_due() and icmp_too_big()
	mtu.discover_time = due != 0 ? due : UINT64_MAX;
}

// An ICMP report: the packet `quoted_seq` was too big for a hop that takes
// `reported` bytes of UDP payload, or MTU_REPORTED_NONE.
void UTPSocket::mtu_too_big(uint16_t quoted_seq, uint32_t reported)
{
	// The report is about the probe only if it quotes the probe's seq_nr. A
	// late report can quote an earlier probe, already counted lost.
	bool const about_probe = mtu.probe != NULL
		&& quoted_seq == ((const PacketFormatV1*)mtu.probe->data)->seq_nr;
	if (about_probe && reported >= mtu.probe->probe_size) {
		// The probe was too big, yet no bigger than the report says fits: the
		// report has no valid size, or is wrong for this path (a later hop, a
		// tunnel's headers).
		// Probing the reported size again is lost again, and each report would
		// re-arm it: count the probe lost, as a timeout would. RFC 8899
		// section 4.6.2 discards such a report instead; the probe's timeout or
		// duplicate ACKs then end the same way.
		mtu_probe_lost();
		mtu_log("ICMP");
		return;
	}

	// The report rules out the probe's size, also when it quotes an older packet
	if (mtu.probe != NULL && reported < mtu.probe->probe_size) mtu_probe_mark_lost();
	// A report at or above the ceiling teaches nothing (RFC 8899, section
	// 4.6.2): leave the probe, its losses, and the ceiling state alone.
	if (reported < mtu.ceiling) {
		mtu.ceiling = reported;
		// A lower ceiling puts off the periodic search: no try at a larger
		// size soon after a Packet Too Big (RFC 1191, section 6.3)
		mtu_postpone_reset();
		// every packet is mtu.floor bytes: a route narrower than it must lower it
		mtu.floor = std::min(mtu.floor, mtu.ceiling);
		// The floor may be lower than the report: there might be more
		// segments with smaller MTUs after the one that sent it. But test
		// the reported size first.
		mtu_search_from_ceiling(mtu.floor, MtuSearch::CEILING_REPORTED);
	}
	mtu_log("ICMP");
}

// `first_probe`: the size to probe first, unless the ceiling is below it
void UTPSocket::mtu_reset(uint32_t first_probe)
{
	// Only the periodic search raises the ceiling back to the host's MTU; a
	// false black hole must not postpone it (a real one does when its probes
	// fail in mtu_probe_lost()).
	bool const periodic = mtu_reset_due();
	if (periodic) mtu_postpone_reset();
	// The callback's value is unchecked, and 0 when UTP_GET_UDP_MTU is unset.
	// With no room for payload after the header, get_packet_size() would be 0
	// or wrap around
	uint32_t udp_mtu = get_udp_mtu();
	if (udp_mtu <= get_header_size()) udp_mtu = mtu_family_floor();
	if (periodic || udp_mtu < mtu.ceiling) {
		mtu.ceiling = udp_mtu;
		// Keep the size the last search confirmed, so packets stay that size
		// and the search probes only above it, unless the ceiling is smaller.
		mtu.floor = std::min(mtu.floor, mtu.ceiling);
		// A host or route ceiling is often the path's MTU: probe it first
		// unless `first_probe` is smaller, and the search may end at its ACK.
		mtu_search_from_ceiling(mtu_family_floor(), MtuSearch::CEILING_HOST);
	} else {
		// Kept ceiling across a black hole: keep ceiling_source and (while the
		// search is still open above first_probe) ceiling_probed and
		// grid_search. After a finished search, allow probing the old floor
		// once; search the grid if no common size lies below a host/reported
		// ceiling, or at or below a search-derived one.
		if (first_probe >= mtu.ceiling) {
			uint32_t const hi = mtu.ceiling
				+ (mtu.ceiling_source == MtuSearch::CEILING_SEARCH ? 1 : 0);
			mtu.ceiling_probed = false;
			mtu.grid_search = mtu_common_size(
				mtu_family_floor() + PROBE_PADDING_MIN, hi, false) == 0;
		}
		mtu_search_update();
	}
	mtu.last = std::min(first_probe, mtu.ceiling);
	mtu_log("RESET");
}
