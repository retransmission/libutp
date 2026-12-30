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

#ifndef __UTP_DELAY_HIST_H__
#define __UTP_DELAY_HIST_H__

#include <limits.h>
#include <stddef.h>
#include <stdint.h>

#include <algorithm>

#include "utp_packet.h"

#define CUR_DELAY_SIZE 3
// Base delay is the lowest sample across DELAY_BASE_HISTORY one-minute slots; add_sample() steps
// at most one slot per >1 minute gap when a sample arrives. A route change that adds more than
// target_delay to our one-way delay reads as queue and holds max_window to at most two packets
// (one after a timeout) until all slots turn over (about DELAY_BASE_HISTORY minutes of traffic,
// or longer while idle).
// BEP 29 keeps two minutes. Do not shorten the history alone: a queue held for as long as the
// history raises the base delay, and the queue then grows past the target. rtt_hist
// (shortest_rtt()) is also a DelayHist, so a standing queue would raise shortest_rtt() too.
//
// The history also limits error from clock drift: experiments suggest 10 ms per 325 seconds is
// not impossible. Drift is also handled by watching the peer's base delay and shifting ours up
// when theirs keeps falling.
#define DELAY_BASE_HISTORY 13

struct DelayHist {
	uint32_t delay_base;

	// this is the history of delay samples,
	// normalized by using the delay_base. These
	// values are always greater than 0 and measures
	// the queuing delay in microseconds
	uint32_t cur_delay_hist[CUR_DELAY_SIZE];
	size_t cur_delay_idx;

	// this is the history of delay_base. It's
	// a number that doesn't have an absolute meaning
	// only relative. It doesn't make sense to initialize
	// it to anything other than values relative to
	// what's been seen in the real world.
	uint32_t delay_base_hist[DELAY_BASE_HISTORY];
	size_t delay_base_idx;
	// the time when we last stepped the delay_base_idx
	uint64_t delay_base_time;

	bool delay_base_initialized;

	void clear(uint64_t current_ms)
	{
		delay_base_initialized = false;
		delay_base = 0;
		cur_delay_idx = 0;
		delay_base_idx = 0;
		delay_base_time = current_ms;
		for (size_t i = 0; i < CUR_DELAY_SIZE; i++) {
			cur_delay_hist[i] = 0;
		}
		for (size_t i = 0; i < DELAY_BASE_HISTORY; i++) {
			delay_base_hist[i] = 0;
		}
	}

	void shift_cur_delay(const uint32_t offset)
	{
		for (size_t i = 0; i < CUR_DELAY_SIZE; i++) {
			cur_delay_hist[i] = cur_delay_hist[i] > offset ? cur_delay_hist[i] - offset : 0;
		}
	}

	void shift(const uint32_t offset)
	{
		// increase all of our base delays by this amount
		// this is used to take clock skew into account
		// by observing the other side's changes in its base delay
		for (size_t i = 0; i < DELAY_BASE_HISTORY; i++) {
			delay_base_hist[i] += offset;
		}
		delay_base += offset;
		// Keep recent samples relative to the shifted base delay.
		shift_cur_delay(offset);
	}

	uint32_t add_sample(const uint32_t sample, uint64_t current_ms)
	{
		// The two clocks (in the two peers) are assumed not to
		// progress at the exact same rate. They are assumed to be
		// drifting, which causes the delay samples to contain
		// a systematic error, either they are under-
		// estimated or over-estimated. So old samples leave the
		// delay_base history.

		// This means the values will keep drifting and eventually wrap.
		// We can cross the wrapping boundry in two directions, either
		// going up, crossing the highest value, or going down, crossing 0.

		// if the delay_base is close to the max value and sample actually
		// wrapped on the other end we would see something like this:
		// delay_base = 0xffffff00, sample = 0x00000400
		// sample - delay_base = 0x500 which is the correct difference

		// if the delay_base is instead close to 0, and we got an even lower
		// sample (that will eventually update the delay_base), we may see
		// something like this:
		// delay_base = 0x00000400, sample = 0xffffff00
		// sample - delay_base = 0xfffffb00
		// this needs to be interpreted as a negative number and the actual
		// recorded delay should be 0.

		// It is important that all arithmetic that assume wrapping
		// is done with unsigned intergers. Signed integers are not guaranteed
		// to wrap the way unsigned integers do. At least GCC takes advantage
		// of this relaxed rule and won't necessarily wrap signed ints.

		// remove the clock offset and propagation delay.
		// delay base is min of the sample and the current
		// delay base. This min-operation is subject to wrapping
		// and care needs to be taken to correctly choose the
		// true minimum.

		// specifically the problem case is when delay_base is very small
		// and sample is very large (because it wrapped past zero), sample
		// needs to be considered the smaller

		if (!delay_base_initialized) {
			// delay_base being 0 suggests that we haven't initialized
			// it or its history with any real measurements yet. Initialize
			// everything with this sample.
			for (size_t i = 0; i < DELAY_BASE_HISTORY; i++) {
				// if we don't have a value, set it to the current sample
				delay_base_hist[i] = sample;
				continue;
			}
			delay_base = sample;
			delay_base_initialized = true;
		}

		// Rotate the 1-minute bucket before recording cur_delay_hist so the stored
		// delay matches the current delay_base.
		if (current_ms - delay_base_time > 60 * 1000) {
			const uint32_t old_base = delay_base;
			delay_base_time = current_ms;
			delay_base_idx = (delay_base_idx + 1) % DELAY_BASE_HISTORY;
			delay_base_hist[delay_base_idx] = sample;
			delay_base = delay_base_hist[0];
			for (size_t i = 0; i < DELAY_BASE_HISTORY; i++) {
				if (wrapping_compare_less(delay_base_hist[i], delay_base, TIMESTAMP_MASK))
					delay_base = delay_base_hist[i];
			}
			// Keep earlier cur_delay_hist entries relative to a raised base delay.
			if (wrapping_compare_less(old_base, delay_base, TIMESTAMP_MASK))
				shift_cur_delay(delay_base - old_base);
		} else {
			if (wrapping_compare_less(sample, delay_base_hist[delay_base_idx], TIMESTAMP_MASK)) {
				delay_base_hist[delay_base_idx] = sample;
			}

			if (wrapping_compare_less(sample, delay_base, TIMESTAMP_MASK)) {
				delay_base = sample;
			}
		}

		// this operation may wrap, and is supposed to
		const uint32_t delay = sample - delay_base;

		cur_delay_hist[cur_delay_idx] = delay;
		cur_delay_idx = (cur_delay_idx + 1) % CUR_DELAY_SIZE;
		return delay;
	}

	uint32_t get_value()
	{
		uint32_t value = UINT_MAX;
		for (size_t i = 0; i < CUR_DELAY_SIZE; i++) {
			value = std::min(cur_delay_hist[i], value);
		}
		// value could be UINT_MAX if we have no samples yet...
		return value;
	}
};

#endif //__UTP_DELAY_HIST_H__
