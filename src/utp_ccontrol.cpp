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
#include <limits>
#include <optional>

#include "utp_socket.h"

// number of bytes to increase max window size by, per RTT. This is
// scaled down linearly proportional to off_target. i.e. if all packets
// in one window have 0 delay, window size will increase by this number.
// Typically it's less. TCP increases one MSS per RTT, which is 1500
#define MAX_CWND_INCREASE_BYTES_PER_RTT 3000
// A queueing delay of more than this many times the target, for longer than a round trip, means
// that the path got slower. A pause of the path ends sooner.
#define SLOWER_PATH_TARGETS 5
// An idle connection's window decays at a timeout only after this many ms without an ACK: the old
// 1 s RTO floor, so a sender that pauses between bursts keeps its window as before MIN_RTO fell.
#define MIN_IDLE_DECAY 1000
// this is the minimum max_window value. It can never drop below this
#define MIN_WINDOW_SIZE 10
// The clock_drift, in microseconds per 5 s, below which the delay gets a penalty
#define CLOCK_DRIFT_CUTOFF 200000
// The most that one window of the average moves clock_drift. One step of a clock is in two windows
// at most: alone, it stops at the cut-off.
#define MAX_DRIFT_CHANGE (CLOCK_DRIFT_CUTOFF / 2)
// A longer window, in ms (3 days), counts as this long: sums of its times then fit in 32 bits
#define MAX_DRIFT_WINDOW (UINT32_MAX / 16)
// The most, in ms, that the windows so far weigh against the next one. Without it, one long pause
// would keep clock_drift the same for minutes of traffic.
#define MAX_DRIFT_TIME 300000

// Elapsed time from `start` to `now`, or nullopt if the clock stepped backward. Exact for 64-bit
// monotonic clocks and wrap-safe for 32-bit counters (a drop from a 32-bit value by >= 2^31 is a
// wrap, matching utp_clock_floor()).
static std::optional<uint64_t> clock_elapsed(const uint64_t now, const uint64_t start) noexcept
{
	if (now >= start)
		return now - start;
	if (start <= std::numeric_limits<uint32_t>::max() && start - now >= 0x80000000ULL) {
		// Both fit in uint32 (now < start <= UINT32_MAX); unsigned diff gives the wrapped delta.
		return uint32_t(now) - uint32_t(start);
	}
	return std::nullopt;
}

// Delay and loss cuts never take the window below two full packets, RFC 6817's MIN_CWND (or
// MIN_WINDOW_SIZE). Never raise a window that is already smaller.
static size_t window_floor(const UTPSocket *const conn, const size_t current) noexcept
{
	return std::min(current, std::max<size_t>(2 * conn->get_packet_size(), MIN_WINDOW_SIZE));
}

// Returns the delay sample for UTP_ON_DELAY_SAMPLE, in ms: our delay before
// the clock drift penalty.
int UTPSocket::apply_ccontrol(const size_t bytes_acked, const size_t prev_peer_window,
	const uint32_t actual_delay, const int64_t min_rtt, const uint64_t now_us)
{
	// the delay can never be greater than the rtt. The min_rtt
	// variable is the RTT in microseconds

	assert(min_rtt >= 0);
	// our_hist.get_value() <= UINT32_MAX and min_rtt >= 0, so our_delay is non-negative and fits
	// in int64 even after adding clock-drift penalty (no 32-bit signed overflow).
	int64_t our_delay = std::min<int64_t>(our_hist.get_value(), min_rtt);
	const int delay_sample_ms = int(std::min<int64_t>(our_delay / 1000, INT_MAX));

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
	if (clock_drift < -CLOCK_DRIFT_CUTOFF) {
		penalty = (-clock_drift - CLOCK_DRIFT_CUTOFF) / 7;
		our_delay += penalty;
	}

	double const off_target = double(int64_t(target) - our_delay);

	// The part of a round trip that this ACK stands for. After a cut, a flight larger than the
	// window is still to be acked: it is one round trip too. If a round trip passed since the
	// last sample, the peak is stale and the current flight is what counts.
	assert(bytes_acked > 0);
	const auto peak_age_ms = clock_elapsed(ctx->current_ms, inflight_peak_ms);
	bool const new_peak = peak_age_ms && *peak_age_ms >= std::max<unsigned>(rtt_ms(), 1U);
	size_t const flight_peak = new_peak ? cur_window + bytes_acked : inflight_peak;
	// Nested std::max(), not an initializer list (see UTPSocket::max_send()).
	double const window_factor = double(bytes_acked)
		// NOLINTNEXTLINE(modernize-min-max-use-initializer-list)
		/ double(std::max(std::max(max_window, flight_peak), bytes_acked));

	// BEP 29: per round trip, grow by at most MAX_CWND_INCREASE_BYTES_PER_RTT below the target, and
	// shrink above it by the same measure:
	//
	//    (off_target / target) * window_factor * MAX_CWND_INCREASE_BYTES_PER_RTT
	//
	// off_target is at most target, so a garbage delay (a wrapped timestamp, a malicious peer)
	// cannot grow the window faster. The decrease does not depend on the size of the window: other
	// senders can hold the delay above our target, and a decrease in proportion to the window
	// would then leave them the whole path.
	double const delay_factor = off_target / target;
	double scaled_gain = MAX_CWND_INCREASE_BYTES_PER_RTT * window_factor * delay_factor;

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

	// The gain of one ACK can be less than a byte: carry the fraction to the next ACK.
	// |total_gain| <= MAX_CWND_INCREASE_BYTES_PER_RTT * (UINT32_MAX + penalty) + 1 (< 2^53), so
	// int64(total_gain) is exact and in range without calling libm floor().
	double const total_gain = window_fraction + scaled_gain;
	int64_t whole_bytes = int64_t(total_gain);
	window_fraction = total_gain - double(whole_bytes);
	if (window_fraction < 0.0) {
		window_fraction += 1.0;
		--whole_bytes;
	}
	// Guard against rounding up to 1.0 (e.g. total_gain in [-2^-54, 0), or x87 80-bit excess
	// precision before storing to 64-bit double): 1.0 - DBL_EPSILON / 2 is the largest double < 1.
	if (window_fraction > 1.0 - 0.5 * std::numeric_limits<double>::epsilon()) {
		window_fraction = 0.0;
		++whole_bytes;
	}

	size_t const floor = window_floor(this, max_window);
	// max_window <= send_buffer() <= INT_MAX (UTP_SNDBUF is int) and whole_bytes <=
	// MAX_CWND_INCREASE_BYTES_PER_RTT, so the clamped value fits non-negatively in size_t
	// (32-bit too) and every operand fits in int64.
	size_t ledbat_cwnd = size_t(clamp<int64_t>(int64_t(max_window) + whole_bytes,
		int64_t(floor), int64_t(growth_limit)));

	// When the path gets slower, its queue holds more than the decrease above can drain in minutes.
	// Cut the window once to what fills the path up to the target.
	if (off_target >= 0
		|| (slower_path != SLOWER_PATH_ANSWERED
			&& our_delay <= int64_t(target) * SLOWER_PATH_TARGETS)) {
		slower_path = SLOWER_PATH_NO;
	} else if (slower_path == SLOWER_PATH_NO) {
		slower_path = SLOWER_PATH_MAYBE;
		slower_path_last_us = now_us;
		slower_path_high_us = 0;
	} else if (slower_path == SLOWER_PATH_MAYBE) {
		// min_rtt >= 0 (asserted above); clamp rtt_us to INT64_MAX so 2 * rtt_now_us cannot
		// overflow uint64. Floor at 1 ms so a sub-ms path (rtt_ms() == 0) does not mistake 1 ms
		// between ACKs for idle time.
		uint64_t const rtt_now_us = std::max<uint64_t>(
			std::min<uint64_t>(rtt_us, std::numeric_limits<int64_t>::max()), uint64_t(min_rtt));
		uint64_t const max_gap_us = std::max<uint64_t>(2ULL * rtt_now_us, 1000U);
		const auto gap_us = clock_elapsed(now_us, slower_path_last_us);
		slower_path_last_us = now_us;
		if (!gap_us || *gap_us > max_gap_us) {
			// No ACK for more than a round trip beyond one flight: an earlier delay says
			// nothing of this one.
			slower_path_high_us = 0;
		} else if (*gap_us > rtt_us || uint64_t(slower_path_high_us) > rtt_us - *gap_us) {
			double const base_rtt = double(shortest_rtt());
			// our_delay > target * SLOWER_PATH_TARGETS > target and base_rtt >= 0, so the
			// ratio is in (0, 1) and the product is in [0, ledbat_cwnd).
			ledbat_cwnd = std::max(floor, size_t(double(ledbat_cwnd) * (base_rtt + target)
				/ (base_rtt + double(our_delay))));
			slower_path = SLOWER_PATH_ANSWERED;
		} else {
			// *gap_us <= rtt_us and slower_path_high_us <= rtt_us - *gap_us, so sum fits in uint64;
			// clamped to uint32 (about 71.6 min) for sub-hour RTTs.
			slower_path_high_us = uint32_t(std::min<uint64_t>(
				uint64_t(slower_path_high_us) + *gap_us, std::numeric_limits<uint32_t>::max()));
		}
	}

	// Only a delay over the target makes the window smaller here.
	size_t const before = max_window;
	// At the target no window grows, so senders keep the shares that slow start gave them:
	// an early exit leaves the path to those that double for longer. A later one overfills
	// the queue, as the delay sample lags it by a round trip, in which the window doubles.
	bool const delay_exit = slow_start && double(our_delay) > target * 0.75;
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
	if (new_peak) {
		inflight_peak = cur_window + bytes_acked;
		inflight_peak_ms = ctx->current_ms;
	} else if (!peak_age_ms) {
		inflight_peak_ms = ctx->current_ms;
	}
	if (max_window < before) _stats.delay_cut_bytes += before - max_window;


	// make sure that the congestion window is below max
	// make sure that we don't shrink our window too small
	const size_t unclamped = std::min(before, max_window);
	max_window = clamp<size_t>(max_window, MIN_WINDOW_SIZE, send_buffer());
	if (max_window < unclamped) {
		// send_buffer() clamped the window, which is no answer to a loss: scale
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

	// Assumed RTT for the rate log field before a base RTT is measured, in us
	constexpr uint32_t LOG_FALLBACK_RTT_US = 50000;

	// used in parse_log.py. our_delay <= UINT32_MAX + penalty and their_hist <= UINT32_MAX, so
	// both millisecond delays fit in int.
	log(UTP_LOG_NORMAL, "actual_delay:%u our_delay:%d their_delay:%u off_target:%d max_window:%u "
			"delay_base:%u delay_sum:%d target_delay:%d acked_bytes:%u cur_window:%u "
			"scaled_gain:%f rtt:%u rate:%" PRIu64 " wnduser:%u rto:%u timeout:%d "
			"get_microseconds:%" PRIu64 " "
			"cur_window_packets:%u packet_size:%u their_delay_base:%u their_actual_delay:%u "
			"clock_drift:%d delay_penalty:%d "
			"current_delay_sum:%" PRId64 " "
			"current_delay_samples:%d average_delay_base:%d last_maxed_out_window:%" PRIu64 " opt_sndbuf:%d "
			"current_ms:%" PRIu64,
			actual_delay, int(our_delay / 1000), their_hist.get_value() / 1000,
			int(off_target / 1000), unsigned(max_window), uint32_t(our_hist.delay_base),
			int((our_delay + their_hist.get_value()) / 1000), int(target / 1000), unsigned(bytes_acked),
			(unsigned)cur_window, (float)(scaled_gain), rtt_ms(),
			uint64_t(max_window) * 1000000
				/ (rtt_hist.delay_base ? rtt_hist.delay_base : LOG_FALLBACK_RTT_US),
			(unsigned)max_window_user, rto, (int)(rto_timeout - ctx->current_ms),
			utp_socket_microseconds(ctx, this), cur_window_packets, (unsigned)get_packet_size(),
			their_hist.delay_base, their_hist.delay_base + their_hist.get_value(),
			clock_drift, penalty / 1000,
			current_delay_sum, current_delay_samples, average_delay_base,
			uint64_t(last_maxed_out_window), int(opt_sndbuf), uint64_t(ctx->current_ms));
	return delay_sample_ms;
}

// Whether the queue may still be full from the last halving for loss: within one round trip of
// when it began, and not ended by a timeout or expired since.
bool UTPSocket::halving_queue_full(const uint64_t now_us) const noexcept
{
	if (!halving_active)
		return false;
	const auto elapsed = clock_elapsed(now_us, loss_halving_us);
	// Before the first RTT sample, rtt_us is 0; fall back to rto (ms -> us). On a 0-us-RTT path
	// (e.g. coarse custom clock), match the halving's cached ms tick so same-ACK resends stay
	// exempt even if an uncached custom microsecond clock ticks before send_packet().
	if (!got_rtt)
		return elapsed && *elapsed <= uint64_t(rto) * 1000;
	if (rtt_us == 0)
		return ctx->current_ms == last_rwin_decay;
	return elapsed && *elapsed <= rtt_us;
}

// Whether the loss of the copy of `pkt` in flight makes no congestion cut: the first loss of an
// MTU probe, or a resend sent into the still-full queue within a round trip of a halving.
bool UTPSocket::loss_cut_exempt(const OutgoingPacket *const pkt) const noexcept
{
	return probe_lost_first_time(pkt) || pkt->resent_after_halving;
}

// Expire the time-based halving cooldowns once both MAX_WINDOW_DECAY and a round trip have
// elapsed, so 32-bit clocks cannot wrap back into either window. Reads current_ms only.
void UTPSocket::expire_halving() noexcept
{
	if (!halving_active)
		return;
	const auto elapsed = clock_elapsed(ctx->current_ms, last_rwin_decay);
	const uint64_t queue_ms = got_rtt ? rtt_us / 1000 : uint64_t(rto);
	if (!elapsed || *elapsed >= std::max<uint64_t>(MAX_WINDOW_DECAY, queue_ms + 1000))
		halving_active = false;
}

// The window cut for the loss of the copy of `pkt` in flight. None for the first loss of an MTU
// probe, nor for a loss that the last halving answers for. `cut_send_nr` is maybe_decay_win()'s.
void UTPSocket::cut_window_on_loss(const OutgoingPacket *const pkt, const uint64_t cut_send_nr)
{
	// A pending tail loss probe deferred the congestion cut for the copy it replaced: judge that
	// copy before send_packet() clears probe_lost_send_nr, even if the probe copy itself is exempt.
	if (probe_lost_send_nr != 0 && pkt == oldest_packet())
		maybe_decay_win(ctx->current_ms, probe_lost_send_nr, probe_lost_window, cut_send_nr);
	if (!loss_cut_exempt(pkt))
		maybe_decay_win(ctx->current_ms, pkt->send_nr, pkt->sent_window, cut_send_nr);
}

// Test if we're ready to decay max_window. A backward clock step (!elapsed) also allows a cut
// rather than suppressing loss response.
static bool can_decay_win(const UTPSocket *conn, uint64_t msec) noexcept
{
	const auto elapsed = clock_elapsed(msec, conn->last_rwin_decay);
	return !elapsed || *elapsed >= MAX_WINDOW_DECAY;
}

// Halve the congestion window for the loss of a copy sent at `lost_send_nr`
// under a window of `lost_window`, unless the window already answers for it: a
// loss cut or a timeout since covers it, or half of `lost_window` is all that is left.
// `cut_send_nr` is the new cut boundary. If the window shrank since that copy
// went out, cut only what is left to half of `lost_window`, and move the
// boundary only past the copies that this answers for. A loss of a copy sent
// before the last halving for loss began — or, while halving_active is true,
// found less than MAX_WINDOW_DECAY after it — takes no more than what is left
// of that halving. Never drop below two full packets, RFC 6817's MIN_CWND (or
// MIN_WINDOW_SIZE): with one in flight, no later packet's ACK can show its
// loss, and a window below one could hold every new packet until a timeout.
void UTPSocket::maybe_decay_win(const uint64_t current_ms, const uint64_t lost_send_nr,
	const size_t lost_window, const uint64_t cut_send_nr)
{
	if (lost_send_nr <= loss_cut_send_nr || lost_window / 2 >= max_window)
		return;
	const size_t before = max_window;
	const bool new_halving = lost_send_nr > loss_halving_send_nr
		&& (!halving_active || can_decay_win(this, current_ms));
	if (new_halving) {
		// Read the clock before mutating halving state so a callback sees consistent state.
		const uint64_t halving_us = utp_socket_microseconds(ctx, this);
		if (before >= lost_window)
			loss_cut_send_nr = cut_send_nr;
		loss_halving_send_nr = cut_send_nr;
		loss_keep_ratio = 0.5;
		last_rwin_decay = current_ms;
		loss_halving_us = halving_us;
		halving_active = true;
	} else if (loss_keep_ratio >= 1) {
		return;
	}
	const size_t floor = window_floor(this, before);
	max_window = std::max({std::max(before, lost_window) / 2, size_t(before * loss_keep_ratio), floor});
	const bool shrunk = max_window < before;
	if (shrunk) {
		if (loss_keep_ratio <= 0.5) // the first cut of this halving
			++_stats.loss_cuts;
		_stats.loss_cut_bytes += before - max_window;
	}
	if ((shrunk || new_halving)
		&& (next_send_nr > cut_send_nr || (shrunk && loss_cut_send_nr < cut_send_nr))) {
		for (int i = 0; i < cur_window_packets; ++i) {
			OutgoingPacket *const pkt = outbuf.get(seq_nr - i - 1);
			if (pkt == NULL)
				continue;
			if (pkt->send_nr > cut_send_nr) {
				// this ACK resent it before the cut: count it as sent after
				if (shrunk)
					pkt->sent_window = uint32_t(max_window);
				if (new_halving && pkt->is_congestion_resend())
					pkt->resent_after_halving = true;
			} else if (shrunk && pkt->sent_window / 2 >= max_window) {
				// answered, even if the window grows again
				loss_cut_send_nr = std::max(loss_cut_send_nr, pkt->send_nr);
			}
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
	const auto idle_ms = clock_elapsed(ctx->current_ms, last_acked);
	const bool idle_expired = idle_ms && *idle_ms >= MIN_IDLE_DECAY;
	if (slower_path == SLOWER_PATH_MAYBE && (cur_window_packets > 0 || idle_expired))
		slower_path = SLOWER_PATH_NO;

	if ((cur_window_packets == 0) && ((int)max_window > packet_size)) {
		// we don't have any packets in-flight, even though
		// we could. This implies that the connection is just
		// idling. No need to be aggressive about resetting the
		// congestion window. Just let it decay by a 3:rd.
		// don't set it any lower than the packet size though
		if (idle_expired) {
			max_window = std::max<size_t>(max_window * 2 / 3, size_t(packet_size));
			// Clear the pre-idle peak so an app-limited burst after idle does not grow the window.
			inflight_peak = 0;
		}
	} else {
		// With packets in flight, the oldest is in outbuf (the resend in retransmit_on_timeout()
		// asserts it). Its timed_out bit records a post-sample timeout that already set ssthresh
		// (retransmit_count can't: any ACK, a selective one too, clears it). Before the first RTT
		// sample, timed_out stays unset, so retransmit_count == 0 tells the first timeout of a
		// delay spike from repeats (an MTU probe timeout skips both this function and
		// retransmit_count++).
		OutgoingPacket *oldest_pkt = cur_window_packets > 0
			? oldest_packet() : NULL;
		const bool first_timeout = oldest_pkt != NULL && !oldest_pkt->timed_out;

		// The first timeout of these packets may be spurious: a delay spike, not a
		// loss. Keep the state it replaces, for the first ACK to judge. The timeouts
		// after it, until an ACK, are the same spike's (retransmit_count > 0): the
		// first ACK still judges. Not when a packet waits for a resend already: RACK
		// or an earlier timeout found a loss, which an undo would take back.
		if (first_timeout && retransmit_count == 0) {
			// Judge only if it was resent once before (the tail loss probe, RACK, a
			// selective ACK or an earlier timeout), which restarted the timeout, and
			// measure from that resend: an ACK echoing an earlier copy answers the
			// original. The peer echoes the last packet it took, not the one that filled
			// the gap: measured from the timeout's own resend, a packet of ours reordered
			// behind it would pass a real loss for a delay spike. Resent twice, the first
			// resend's time is gone.
			bool pending = oldest_pkt->transmissions == oldest_pkt->first_sends() + 1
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
				undo.halving_active = halving_active;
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
		// slow start after two. Before the first round trip sample, the round trip
		// may just be longer than the timeout: that shows no loss, so ssthresh
		// stays. cur_window > 0, so there is an oldest packet.
		if (cur_window > 0 && first_timeout && got_rtt) {
			ssthresh = cur_window / 2;
			oldest_pkt->timed_out = true;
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
		halving_active = false;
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
	conn->current_delay_sum += average_delay_sample;
	++conn->current_delay_samples;

	const uint32_t elapsed_ms = uint32_t(std::min<uint64_t>(MAX_DRIFT_WINDOW,
		clock_elapsed(conn->ctx->current_ms, conn->average_sample_time).value_or(0)));
	conn->current_delay_ms_sum += elapsed_ms;
	if (elapsed_ms > AVERAGE_DELAY_SLOT_MS) {

		// The base is the average of the window before, so this average is the change between the
		// two windows. Each sample is in the int32 range, so their average is too.
		const int32_t change = int32_t(conn->current_delay_sum / conn->current_delay_samples);
		conn->average_delay_base += uint32_t(change); // may wrap, as the samples do

		// The time between the two averages. Samples bunch up before or after a pause, so it is not
		// the length of a window.
		const uint32_t mean_ms = uint32_t(conn->current_delay_ms_sum
			/ uint64_t(conn->current_delay_samples));
		const uint32_t span_ms = conn->average_delay_age + mean_ms;
		conn->average_delay_age = elapsed_ms - mean_ms;

		conn->average_sample_time = conn->ctx->current_ms;

		conn->current_delay_sum = 0;
		conn->current_delay_ms_sum = 0;
		conn->current_delay_samples = 0;

		// clock_drift is a rolling average, and each window has the weight of its time. So a late
		// packet after a pause cancels out: its rise over the pause and the fall after it weigh the
		// same. The time is never 0: windows are longer than 5 s.
		const int64_t clock_drift = conn->clock_drift;
		const uint32_t old_ms = uint32_t(uint64_t(conn->clock_drift_time) * 7 / 8);
		const uint32_t time_ms = old_ms + span_ms;
		conn->clock_drift_time = std::min<uint32_t>(time_ms, MAX_DRIFT_TIME);
		const int64_t drift = (clock_drift * old_ms + int64_t(change) * AVERAGE_DELAY_SLOT_MS)
			/ time_ms;
		const int64_t limited = clamp<int64_t>(drift, clock_drift - MAX_DRIFT_CHANGE,
			clock_drift + MAX_DRIFT_CHANGE);
		// a peer that chooses its samples could go past the int32 range
		conn->clock_drift = int32_t(clamp<int64_t>(limited, -INT32_MAX, INT32_MAX));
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
		if (!conn->our_hist.delay_base_initialized) conn->average_delay_base = actual_delay;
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
