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
#include <inttypes.h>
#include <limits.h>

#include <algorithm>

#include "utp_socket.h"

// number of bytes to increase max window size by, per RTT. This is
// scaled down linearly proportional to off_target. i.e. if all packets
// in one window have 0 delay, window size will increase by this number.
// Typically it's less. TCP increases one MSS per RTT, which is 1500
#define MAX_CWND_INCREASE_BYTES_PER_RTT 3000
// An idle connection's window decays at a timeout only after this many ms without an ACK: the old
// 1 s RTO floor, so a sender that pauses between bursts keeps its window as before MIN_RTO fell.
#define MIN_IDLE_DECAY 1000
// this is the minimum max_window value. It can never drop below this
#define MIN_WINDOW_SIZE 10

size_t UTPSocket::delay_decrease(const DelayCredit& credit, const double overshoot) noexcept
{
	// Delay alone never takes the window below two packets:
	// RFC 6817's MIN_CWND, which LEDBAT++ requires. Below that,
	// nothing is in flight to measure the delay with. Nor does it go
	// below half of the window the ACKed packets were sent under, which
	// it shares with loss cuts (maybe_decay_win()).
	const size_t floor = std::max(2 * get_packet_size(), credit.sent_window / 2);
	const size_t limit = max_window - std::min(max_window, floor);
	const double gain = delay_decrease_fraction + credit.bytes * std::min(overshoot, 0.5);
	const size_t whole_bytes = static_cast<size_t>(gain);
	delay_decrease_fraction = gain - whole_bytes;
	return std::min(whole_bytes, limit);
}

// Returns the delay sample for UTP_ON_DELAY_SAMPLE, in ms: our delay before
// the clock drift penalty.
int UTPSocket::apply_ccontrol(const size_t bytes_acked, const DelayCredit& credit,
	const size_t prev_peer_window, const uint32_t actual_delay, const int64_t min_rtt)
{
	// the delay can never be greater than the rtt. The min_rtt
	// variable is the RTT in microseconds

	assert(min_rtt >= 0);
	int32_t our_delay = std::min<uint32_t>(our_hist.get_value(), uint32_t(min_rtt));
	assert(our_delay != INT_MAX);
	assert(our_delay >= 0);
	const int delay_sample_ms = our_delay / 1000;

	// target is microseconds
	int target = target_delay;

	// this is here to compensate for very large clock drift that affects
	// the congestion controller into giving certain endpoints an unfair
	// share of the bandwidth. We have an estimate of the clock drift
	// (clock_drift). The unit of this is microseconds per 5 seconds.
	// empirically, a reasonable cut-off appears to be about 200000
	// (which is pretty high). The main purpose is to compensate for
	// people trying to "cheat" uTP by making their clock run slower,
	// and this definitely catches that without any risk of false positives
	// if clock_drift < -200000 start applying a penalty delay proportional
	// to how far beoynd -200000 the clock drift is
	int32_t penalty = 0;
	if (clock_drift < -200000) {
		penalty = (-clock_drift - 200000) / 7;
		our_delay += penalty;
	}

	double off_target = target - our_delay;

	// the min around the bytes_acked protects against the case where the window size was recently
	// shrunk and the number of acked bytes exceeds that. This is considered no more than one full
	// window, in order to keep the gain within sane boundries.
	assert(bytes_acked > 0);
	double window_factor = std::min<double>(bytes_acked, max_window) / std::max<double>(max_window, bytes_acked);

	double scaled_gain;
	if (off_target >= 0) {
		// Below the target, grow by at most MAX_CWND_INCREASE_BYTES_PER_RTT per round trip:
		//
		//    (off_target / target) * (bytes_acked / max_window) * MAX_CWND_INCREASE_BYTES_PER_RTT
		//
		// scaling the increase by the fraction of the window this ack represents, and by how far
		// below the target the delay is. off_target is at most target, so a garbage delay (a
		// wrapped timestamp, a malicious peer) cannot grow the window faster.
		double delay_factor = off_target / target;
		scaled_gain = MAX_CWND_INCREASE_BYTES_PER_RTT * window_factor * delay_factor;

		// the +1. is to allow for floating point imprecision
		assert(scaled_gain <= 1. + MAX_CWND_INCREASE_BYTES_PER_RTT * window_factor);
	} else {
		// Above the target, shrink in proportion to the window and to how far the delay
		// overshoots, by at most half the window per round trip: LEDBAT++'s multiplicative
		// decrease (§4.2, draft-irtf-iccrg-ledbat-plus-plus). A fixed gain would shrink a
		// large window by a few kilobytes per round trip, so the queue it built when the
		// bottleneck slowed down would take tens of seconds to drain. The clock drift
		// penalty above counts as overshoot too: a peer that slows its clock to look less
		// loaded gets the window a truly loaded path would.
		const double overshoot = -off_target / target;
		scaled_gain = -double(delay_decrease(credit, overshoot));
	}

	if (scaled_gain > 0 && ctx->current_ms - last_maxed_out_window > 1000) {
		// if it was more than 1 second since we tried to send a packet
		// and stopped because we hit the max window, we're most likely rate
		// limited (which prevents us from ever hitting the window size)
		// if this is the case, we cannot let the max_window grow indefinitely
		scaled_gain = 0;
	}

	// Grow to at most twice the peer's window: one loss cut then still leaves room for all of it.
	// The path is not tested beyond that window, and a larger max_window could go out as one burst
	// when it opens.
	//
	// Use the window from before the ACK if it is larger: an ACK of a whole flight shows only what
	// that flight left of it.
	uint64_t const larger_peer_window = std::max(prev_peer_window, max_window_user);
	uint64_t const growth_limit = std::max<uint64_t>(max_window, 2 * larger_peer_window);

	size_t ledbat_cwnd;
	if (scaled_gain > 0) {
		// An ACK of one packet can earn less than a byte: carry the fraction to the next ACK.
		const double total_gain = delay_increase_fraction + scaled_gain;
		const size_t whole_bytes = static_cast<size_t>(total_gain);
		ledbat_cwnd = size_t(std::min<uint64_t>(max_window + whole_bytes, growth_limit));
		delay_increase_fraction = total_gain - whole_bytes;
	} else {
		ledbat_cwnd = (max_window + scaled_gain < MIN_WINDOW_SIZE) ? MIN_WINDOW_SIZE : (size_t)(max_window + scaled_gain);
	}

	// Only a negative gain, a delay over the target, makes the window smaller here.
	size_t const before = max_window;
	// The delay sample lags the queue by a round trip, in which slow start doubles the window,
	// so the queue is about twice what the sample shows. Exiting at a quarter of the target
	// keeps that doubling under the target.
	bool const delay_exit = slow_start && our_delay > target / 4;
	if (slow_start && !delay_exit) {
		// TCP-style slow start: the window grows by what was acked, doubling every
		// round trip until it reaches ssthresh or the delay nears the target. One ACK
		// can at most double it: a cumulative ACK for a flight sent under a larger
		// window, as after a timeout, must not jump the window by that flight.
		// The window grows only while at least half of it was in flight over the
		// last round trip (RFC 7661): growth while the application or the peer's
		// receive window holds sending back would open a window the path was never
		// tested at.
		size_t const ss_cwnd = size_t(std::min<uint64_t>(
			max_window + std::min(bytes_acked, max_window), growth_limit));
		if (inflight_peak * 2 < max_window) {
			// Up to the window an MTU probe needs (mtu_probe_size_wanted(): four packets and the
			// padding, which is less than the ceiling): else a sender that keeps less in flight
			// never gets a probe out.
			size_t const probe_window = mtu.floor < mtu.ceiling
				? (DUPLICATE_ACKS_BEFORE_RESEND + 1) * get_packet_size() + mtu.ceiling : 0;
			max_window = std::max(std::min({ ss_cwnd, std::max(probe_window, max_window), ssthresh }),
				ledbat_cwnd);
		} else {
			max_window = std::max(std::min(ss_cwnd, ssthresh), ledbat_cwnd);
		}
	} else {
		max_window = ledbat_cwnd;
	}
	// a new sample each round trip, from what was in flight before this ACK. At least 1 ms: under
	// 0.5 ms rtt_ms() is 0, and each ACK would start a sample.
	if (ctx->current_ms - inflight_peak_ms >= std::max<unsigned>(rtt_ms(), 1U)) {
		inflight_peak = cur_window + bytes_acked;
		inflight_peak_ms = ctx->current_ms;
	}
	if (max_window < before) _stats.delay_cut_bytes += before - max_window;


	// make sure that the congestion window is below max
	// make sure that we don't shrink our window too small
	const size_t unclamped = std::min(before, max_window);
	max_window = clamp<size_t>(max_window, MIN_WINDOW_SIZE, send_buffer());
	if (max_window < unclamped) {
		// send_buffer() clamped the window, which is no answer to a loss or a delay: scale
		// the windows of the packets in flight with it.
		const double scale = double(max_window) / unclamped;
		for (int i = 0; i < cur_window_packets; ++i) {
			OutgoingPacket *const pkt = outbuf.get(seq_nr - i - 1);
			if (pkt != NULL)
				pkt->sent_window = uint32_t(pkt->sent_window * scale);
		}
		probe_lost_window = uint32_t(probe_lost_window * scale);
	}

	// Check slow-start exit after clamping: send_buffer() caps both max_window and a delay-exit
	// ssthresh, and must not end slow start while max_window stays below ssthresh.
	if (delay_exit) {
		ssthresh = std::min(ssthresh, max_window);
		slow_start = false;
	} else if (slow_start && max_window >= ssthresh) {
		slow_start = false;
	}

	// used in parse_log.py
	log(UTP_LOG_NORMAL, "actual_delay:%u our_delay:%d their_delay:%u off_target:%d max_window:%u "
			"delay_base:%u delay_sum:%d target_delay:%d acked_bytes:%u cur_window:%u "
			"scaled_gain:%f rtt:%u rate:%" PRIu64 " wnduser:%u rto:%u timeout:%d "
			"get_microseconds:%" PRIu64 " "
			"cur_window_packets:%u packet_size:%u their_delay_base:%u their_actual_delay:%u "
			"average_delay:%d clock_drift:%d clock_drift_raw:%d delay_penalty:%d "
			"current_delay_sum:%" PRId64 " "
			"current_delay_samples:%d average_delay_base:%d last_maxed_out_window:%" PRIu64 " opt_sndbuf:%d "
			"current_ms:%" PRIu64,
			actual_delay, our_delay / 1000, their_hist.get_value() / 1000,
			int(off_target / 1000), unsigned(max_window), uint32_t(our_hist.delay_base),
			int((our_delay + their_hist.get_value()) / 1000), int(target / 1000), unsigned(bytes_acked),
			(unsigned)cur_window, (float)(scaled_gain), rtt_ms(),
			uint64_t(max_window) * 1000000 / (rtt_hist.delay_base?rtt_hist.delay_base:50000),
			(unsigned)max_window_user, rto, (int)(rto_timeout - ctx->current_ms),
			utp_socket_microseconds(ctx, this), cur_window_packets, (unsigned)get_packet_size(),
			their_hist.delay_base, their_hist.delay_base + their_hist.get_value(),
			average_delay, clock_drift, clock_drift_raw, penalty / 1000,
			current_delay_sum, current_delay_samples, average_delay_base,
			uint64_t(last_maxed_out_window), int(opt_sndbuf), uint64_t(ctx->current_ms));
	return delay_sample_ms;
}

// Test if we're ready to decay max_window
// XXX this breaks when spaced by > INT_MAX/2, which is 49
// days; the failure mode in that case is we do an extra decay
// or fail to do one when we really shouldn't.
static bool can_decay_win(const UTPSocket *conn, int64_t msec) noexcept
{
	return (msec - conn->last_rwin_decay) >= MAX_WINDOW_DECAY;
}

// Halve the congestion window for the loss of a copy sent at `lost_send_nr`
// under a window of `lost_window`, unless the window already answers for it.
// `cut_send_nr` is the new cut boundary. If the window shrank since that copy
// went out, cut only what is left to half of `lost_window`, and move the
// boundary only past the copies that this answers for. A loss of a copy sent
// before the last halving for loss began, or found less than MAX_WINDOW_DECAY
// after that, takes no more than what is left of that halving. Never drop
// below two full packets, RFC 6817's MIN_CWND (or MIN_WINDOW_SIZE): with one
// in flight, no later packet's ACK can show its loss, and a window below one
// could hold every new packet until a timeout.
void UTPSocket::maybe_decay_win(const uint64_t current_ms, const uint64_t lost_send_nr,
	const size_t lost_window, const uint64_t cut_send_nr) noexcept
{
	if (window_answers(lost_send_nr, lost_window))
		return;
	const size_t before = max_window;
	if (lost_send_nr > loss_halving_send_nr && can_decay_win(this, current_ms)) {
		if (before >= lost_window)
			loss_cut_send_nr = cut_send_nr;
		loss_halving_send_nr = cut_send_nr;
		loss_keep_ratio = 0.5;
		last_rwin_decay = current_ms;
	} else if (loss_keep_ratio >= 1) {
		return;
	}
	const size_t floor = std::min(before, std::max<size_t>(2 * get_packet_size(), MIN_WINDOW_SIZE));
	max_window = std::max({std::max(before, lost_window) / 2, size_t(before * loss_keep_ratio), floor});
	if (max_window < before) {
		if (loss_keep_ratio <= 0.5) // the first cut of this halving
			++_stats.loss_cuts;
		_stats.loss_cut_bytes += before - max_window;
		for (int i = 0; i < cur_window_packets; ++i) {
			OutgoingPacket *const pkt = outbuf.get(seq_nr - i - 1);
			if (pkt == NULL)
				continue;
			if (pkt->send_nr > cut_send_nr) // this ACK resent it before the cut: count it as sent after
				pkt->sent_window = uint32_t(max_window);
			else if (pkt->sent_window / 2 >= max_window) // answered, even if the window grows again
				loss_cut_send_nr = std::max(loss_cut_send_nr, pkt->send_nr);
		}
	}
	loss_keep_ratio = before >= lost_window || max_window <= floor
		? 1 : std::min(1.0, loss_keep_ratio * before / max_window);
	slow_start = false;
	ssthresh = max_window;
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
		if ((int)(ctx->current_ms - last_acked) >= MIN_IDLE_DECAY) {
			max_window = std::max<size_t>(max_window * 2 / 3, size_t(packet_size));
			// Clear the pre-idle peak so an app-limited burst after idle does not grow the window.
			inflight_peak = 0;
		}
	} else {
		// With packets in flight, the oldest is in outbuf (the resend in retransmit_on_timeout() asserts
		// it). Its timed_out bit tells a repeated timeout of these packets from the
		// first. retransmit_count can't: any ACK, a selective one too, clears it, and
		// an MTU probe's timeout counts in it.
		const OutgoingPacket *oldest_pkt = cur_window_packets > 0
			? oldest_packet() : NULL;
		const bool first_timeout = oldest_pkt != NULL && !oldest_pkt->timed_out;

		// The first timeout of these packets may be spurious: a delay spike, not a
		// loss. Keep the state it replaces, for the first ACK to judge. The timeouts
		// after it, until an ACK, are the same spike's: the first ACK still judges.
		// Not when a packet waits for a resend already: RACK or an earlier timeout
		// found a loss, which an undo would take back.
		if (first_timeout) {
			// Judge only if it was resent once before (the tail loss probe, RACK, a
			// selective ACK or an earlier timeout), which restarted the timeout, and
			// measure from that resend: an ACK echoing an earlier copy answers the
			// original. A probe lost for its size went out once more, unpadded, before
			// any congestion resend. The peer echoes the last packet it took, not the one
			// that filled the gap: measured from the timeout's own resend, a packet of
			// ours reordered behind it would pass a real loss for a delay spike. Resent
			// twice, the first resend's time is gone.
			const unsigned first_sends = oldest_pkt->lost_for_size ? 2U : 1U;
			bool pending = oldest_pkt->transmissions == first_sends + 1
				&& !oldest_pkt->need_resend;
			const uint16_t oldest = oldest_seq();
			for (int i = 1; i < cur_window_packets && pending; ++i) {
				const OutgoingPacket *pkt = outbuf.get(oldest + i);
				if (pkt == NULL) continue;
				if (pkt->transmissions == 0) break;
				pending = !pkt->need_resend;
			}
			undo.pending = pending;
			if (pending) {
				undo.max_window = max_window;
				undo.slow_start = slow_start;
				undo.ssthresh = ssthresh;
				undo.loss_cuts = _stats.loss_cuts;
				undo.loss_cut_bytes = _stats.loss_cut_bytes;
				undo.loss_cut_send_nr = loss_cut_send_nr;
				undo.first_resend = oldest_pkt->time_sent;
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
		if (cur_window_packets == 0) inflight_peak = 0;
		loss_cut_send_nr = next_send_nr;
	}
}

// Adds one delay sample of the peer to the average that gives the clock drift.
static void update_average_delay(UTPSocket *conn, const uint32_t actual_delay)
{
	// this is keeping an average of the delay samples
	// we've recevied within the last 5 seconds. We sum
	// all the samples and increase the count in order to
	// calculate the average every 5 seconds. The samples
	// are based off of the average_delay_base to deal with
	// wrapping counters.
	if (conn->average_delay_base == 0) conn->average_delay_base = actual_delay;
	int64_t average_delay_sample = 0;
	// distance walking from lhs to rhs, downwards
	const uint32_t dist_down = conn->average_delay_base - actual_delay;
	// distance walking from lhs to rhs, upwards
	const uint32_t dist_up = actual_delay - conn->average_delay_base;

	if (dist_down > dist_up) {
		// average_delay_base < actual_delay, we should end up
		// with a positive sample
		average_delay_sample = dist_up;
	} else {
		// average_delay_base >= actual_delay, we should end up
		// with a negative sample
		average_delay_sample = -int64_t(dist_down);
	}
	// The peer chooses actual_delay. A quarter of the int32 range leaves room for the average, its
	// rebase and the drift between two windows to stay inside int32.
	conn->current_delay_sum += clamp<int64_t>(average_delay_sample, -INT_MAX / 4, INT_MAX / 4);
	++conn->current_delay_samples;

	if (conn->ctx->current_ms > conn->average_sample_time) {

		int32_t prev_average_delay = conn->average_delay;

		// write the new average
		conn->average_delay = (int32_t)(conn->current_delay_sum / conn->current_delay_samples);
		// each slot represents 5 seconds
		conn->average_sample_time += 5000;

		conn->current_delay_sum = 0;
		conn->current_delay_samples = 0;

		// normalize the average samples
		// since we're only interested in the slope
		// of the curve formed by the average delay samples,
		// we can cancel out the actual offset to make sure
		// we won't have problems with wrapping.
		int min_sample = std::min<int32_t>(prev_average_delay, conn->average_delay);
		int max_sample = std::max<int32_t>(prev_average_delay, conn->average_delay);

		// normalize around zero. Try to keep the min <= 0 and max >= 0
		int adjust = 0;
		if (min_sample > 0) {
			// adjust all samples (and the baseline) down by min_sample
			adjust = -min_sample;
		} else if (max_sample < 0) {
			// adjust all samples (and the baseline) up by -max_sample
			adjust = -max_sample;
		}
		if (adjust) {
			conn->average_delay_base -= adjust;
			conn->average_delay += adjust;
			prev_average_delay += adjust;
		}

		// update the clock drift estimate
		// the unit is microseconds per 5 seconds
		// what we're doing is just calculating the average of the
		// difference between each slot. Since each slot is 5 seconds
		// and the timestamps unit are microseconds, we'll end up with
		// the average slope across our history. If there is a consistent
		// trend, it will show up in this value

		int32_t drift = conn->average_delay - prev_average_delay;

		// clock_drift is a rolling average
		conn->clock_drift = (int64_t(conn->clock_drift) * 7 + drift) / 8;
		conn->clock_drift_raw = drift;
	}
}

// Takes the delay samples of a packet, both ways. Returns the peer's sample of our delay, or 0.
uint32_t update_delays(UTPSocket *conn, const PacketFormatV1 *pf1, const uint64_t time,
	const int64_t min_rtt)
{
	conn->last_measured_delay = conn->ctx->current_ms;

	// get delay in both directions
	// record the delay to report back
	const uint32_t their_delay = set_reply_micro(conn, pf1->tv_usec, time);
	uint32_t prev_delay_base = conn->their_hist.delay_base;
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

	const uint32_t actual_delay = (uint32_t(pf1->reply_micro)==INT_MAX?0:uint32_t(pf1->reply_micro));

	// count_acked() keeps min_rtt >= 0 (INT64_MAX when nothing sent once was acked).
	assert(min_rtt >= 0);

	// if the actual delay is 0, it means the other end
	// hasn't received a sample from us yet, and doesn't
	// know what it is. We can't update our history unless
	// we have a true measured sample
	if (actual_delay != 0) {
		const uint32_t sample_delay = conn->our_hist.add_sample(actual_delay, conn->ctx->current_ms);

		update_average_delay(conn, actual_delay);

		// A delay estimate past the RTT means a wrong base delay, as after a clock step.
		// Adjust the base delay to leave what this RTT adds to the shortest one: the queue
		// built since then, without shifting past the 3-sample minimum delay.
		const uint64_t rtt = uint64_t(min_rtt); // non-negative per assert above
		if (sample_delay > rtt) {
			const uint32_t delay = conn->our_hist.get_value();
			if (delay > rtt) {
				// queue <= rtt < delay <= sample_delay <= UINT32_MAX
				const uint32_t queue = conn->rtt_hist.delay_base_initialized
					&& rtt > conn->rtt_hist.delay_base
					? uint32_t(rtt - conn->rtt_hist.delay_base) : 0;
				conn->our_hist.shift(std::min(delay, sample_delay - queue));
			}
		}
	}

	// Their delay base is not shifted when ours falls: a later low delay would shift it back,
	// which shifts ours again, and both bases spiral away.

	return actual_delay;
}
