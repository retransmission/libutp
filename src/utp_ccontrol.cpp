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

// number of bytes to increase max window size by, per RTT. This is
// scaled down linearly proportional to off_target. i.e. if all packets
// in one window have 0 delay, window size will increase by this number.
// Typically it's less. TCP increases one MSS per RTT, which is 1500
#define MAX_CWND_INCREASE_BYTES_PER_RTT 3000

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
	const size_t prev_peer_window, const uint32 actual_delay, const int64 min_rtt)
{
	// the delay can never be greater than the rtt. The min_rtt
	// variable is the RTT in microseconds

	assert(min_rtt >= 0);
	int32 our_delay = std::min<uint32>(our_hist.get_value(), uint32(min_rtt));
	assert(our_delay != INT_MAX);
	assert(our_delay >= 0);
	const int delay_sample_ms = our_delay / 1000;

	// This test the connection under heavy load from foreground
	// traffic. Pretend that our delays are very high to force the
	// connection to use sub-packet size window sizes
	//our_delay *= 4;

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
	int32 penalty = 0;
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
	uint64 const larger_peer_window = std::max(prev_peer_window, max_window_user);
	uint64 const growth_limit = std::max<uint64>(max_window, 2 * larger_peer_window);

	size_t ledbat_cwnd;
	if (scaled_gain > 0) {
		// An ACK of one packet can earn less than a byte: carry the fraction to the next ACK.
		const double total_gain = delay_increase_fraction + scaled_gain;
		const size_t whole_bytes = static_cast<size_t>(total_gain);
		ledbat_cwnd = size_t(std::min<uint64>(max_window + whole_bytes, growth_limit));
		delay_increase_fraction = total_gain - whole_bytes;
	} else {
		ledbat_cwnd = (max_window + scaled_gain < MIN_WINDOW_SIZE) ? MIN_WINDOW_SIZE : (size_t)(max_window + scaled_gain);
	}

	// Only a negative gain, a delay over the target, makes the window smaller here.
	size_t const before = max_window;
	if (slow_start) {
		// TCP-style slow start: the window grows by what was acked, doubling every
		// round trip until it reaches ssthresh or the delay nears the target. One ACK
		// can at most double it: a cumulative ACK for a flight sent under a larger
		// window, as after a timeout, must not jump the window by that flight.
		// The window grows only while at least half of it was in flight over the
		// last round trip (RFC 7661): growth while the application or the peer's
		// receive window holds sending back would open a window the path was never
		// tested at.
		size_t const ss_cwnd = size_t(std::min<uint64>(
			max_window + std::min(bytes_acked, max_window), growth_limit));
		if (our_delay > target / 4) {
			// The delay sample lags the queue by a round trip, in which slow start
			// doubles the window, so the queue is about twice what the sample shows.
			// Exiting at a quarter of the target keeps that doubling under the target.
			max_window = ledbat_cwnd;
			ssthresh = std::min(ssthresh, max_window);
		} else if (inflight_peak * 2 < max_window) {
			// Up to the window an MTU probe needs (mtu_probe_size_wanted(): four packets and the
			// padding, which is less than the ceiling): else a sender that keeps less in flight
			// never gets a probe out.
			size_t const probe_window = mtu_floor < mtu_ceiling
				? (DUPLICATE_ACKS_BEFORE_RESEND + 1) * get_packet_size() + mtu_ceiling : 0;
			max_window = std::max(std::min({ ss_cwnd, std::max(probe_window, max_window), ssthresh }),
				ledbat_cwnd);
		} else {
			max_window = std::max(std::min(ss_cwnd, ssthresh), ledbat_cwnd);
		}
		if (max_window >= ssthresh) slow_start = false;
	} else {
		max_window = ledbat_cwnd;
	}
	// a new sample each round trip, from what was in flight before this ACK. At least 1 ms: under
	// 0.5 ms rtt_ms() is 0, and each ACK would start a sample.
	if (ctx->current_ms - inflight_peak_ms >= std::max<uint>(rtt_ms(), 1U)) {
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
			OutgoingPacket *const pkt = (OutgoingPacket*)outbuf.get(seq_nr - i - 1);
			if (pkt != NULL)
				pkt->sent_window = uint32(pkt->sent_window * scale);
		}
		probe_lost_window = uint32(probe_lost_window * scale);
	}

	// used in parse_log.py
	log(UTP_LOG_NORMAL, "actual_delay:%u our_delay:%d their_delay:%u off_target:%d max_window:%u "
			"delay_base:%u delay_sum:%d target_delay:%d acked_bytes:%u cur_window:%u "
			"scaled_gain:%f rtt:%u rate:%u wnduser:%u rto:%u timeout:%d get_microseconds:" I64u " "
			"cur_window_packets:%u packet_size:%u their_delay_base:%u their_actual_delay:%u "
			"average_delay:%d clock_drift:%d clock_drift_raw:%d delay_penalty:%d "
			"current_delay_sum:%" PRId64
			"current_delay_samples:%d average_delay_base:%d last_maxed_out_window:" I64u " opt_sndbuf:%d "
			"current_ms:" I64u "",
			actual_delay, our_delay / 1000, their_hist.get_value() / 1000,
			int(off_target / 1000), uint(max_window), uint32(our_hist.delay_base),
			int((our_delay + their_hist.get_value()) / 1000), int(target / 1000), uint(bytes_acked),
			(uint)cur_window, (float)(scaled_gain), rtt_ms(),
			(uint)(max_window * 1000 / (rtt_hist.delay_base?rtt_hist.delay_base:50)),
			(uint)max_window_user, rto, (int)(rto_timeout - ctx->current_ms),
			utp_socket_microseconds(ctx, this), cur_window_packets, (uint)get_packet_size(),
			their_hist.delay_base, their_hist.delay_base + their_hist.get_value(),
			average_delay, clock_drift, clock_drift_raw, penalty / 1000,
			current_delay_sum, current_delay_samples, average_delay_base,
			uint64(last_maxed_out_window), int(opt_sndbuf), uint64(ctx->current_ms));
	return delay_sample_ms;
}

void update_average_delay(UTPSocket *conn, const uint32 actual_delay)
{
	// this is keeping an average of the delay samples
	// we've recevied within the last 5 seconds. We sum
	// all the samples and increase the count in order to
	// calculate the average every 5 seconds. The samples
	// are based off of the average_delay_base to deal with
	// wrapping counters.
	if (conn->average_delay_base == 0) conn->average_delay_base = actual_delay;
	int64 average_delay_sample = 0;
	// distance walking from lhs to rhs, downwards
	const uint32 dist_down = conn->average_delay_base - actual_delay;
	// distance walking from lhs to rhs, upwards
	const uint32 dist_up = actual_delay - conn->average_delay_base;

	if (dist_down > dist_up) {
//			assert(dist_up < INT_MAX / 4);
		// average_delay_base < actual_delay, we should end up
		// with a positive sample
		average_delay_sample = dist_up;
	} else {
//			assert(-int64(dist_down) < INT_MAX / 4);
		// average_delay_base >= actual_delay, we should end up
		// with a negative sample
		average_delay_sample = -int64(dist_down);
	}
	conn->current_delay_sum += average_delay_sample;
	++conn->current_delay_samples;

	if (conn->ctx->current_ms > conn->average_sample_time) {

		int32 prev_average_delay = conn->average_delay;

		assert(conn->current_delay_sum / conn->current_delay_samples < INT_MAX);
		assert(conn->current_delay_sum / conn->current_delay_samples > -INT_MAX);
		// write the new average
		conn->average_delay = (int32)(conn->current_delay_sum / conn->current_delay_samples);
		// each slot represents 5 seconds
		conn->average_sample_time += 5000;

		conn->current_delay_sum = 0;
		conn->current_delay_samples = 0;

		// this makes things very confusing when logging the average delay
//#if !g_log_utp
		// normalize the average samples
		// since we're only interested in the slope
		// of the curve formed by the average delay samples,
		// we can cancel out the actual offset to make sure
		// we won't have problems with wrapping.
		int min_sample = std::min<int32>(prev_average_delay, conn->average_delay);
		int max_sample = std::max<int32>(prev_average_delay, conn->average_delay);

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
//#endif

		// update the clock drift estimate
		// the unit is microseconds per 5 seconds
		// what we're doing is just calculating the average of the
		// difference between each slot. Since each slot is 5 seconds
		// and the timestamps unit are microseconds, we'll end up with
		// the average slope across our history. If there is a consistent
		// trend, it will show up in this value

		//int64 slope = 0;
		int32 drift = conn->average_delay - prev_average_delay;

		// clock_drift is a rolling average
		conn->clock_drift = (int64(conn->clock_drift) * 7 + drift) / 8;
		conn->clock_drift_raw = drift;
	}
}
