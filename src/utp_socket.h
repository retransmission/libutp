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

#ifndef __UTP_SOCKET_H__
#define __UTP_SOCKET_H__

#include <assert.h>
#include <limits.h>
#include <stdio.h>

#include <algorithm>
#include <limits>

#include "utp_internal.h"
#include "utp_clock.h"
#include "utp_utils.h"
#include "utp_packet.h"

// Lower bound of the retransmission timeout, in ms. TCP's is 200 ms (RFC 6298 allows it); the
// margin covers an ACK held until the end of the peer's receive batch.
#define MIN_RTO 250
// A connection is reset after 4 unanswered resends, but not before the backed-off timeout has
// reached this many ms: about 31 s without an ACK, however low the RTO is.
#define MIN_GIVE_UP_TIMEOUT 16000
// A half-open connection gets UTP_ETIMEDOUT this many ms after the SYN, or after the last
// repeated SYN answered.
#define SYN_RECV_TIMEOUT 30000
// The longest wait (ms) between two window probes of a peer that answers them
#define MAX_WINDOW_PROBE_DELAY 15000
// How long, in ms, a socket stays after the peer's FIN: 3 RTOs for ACKs of our DATA in flight or
// a measured slow path, within these limits. A peer that only received has no RTT sample, so its
// first FIN resend after a lost ACK comes after an initial RTO of up to 3 s.
#define MIN_CLOSE_WAIT 4000
#define MAX_CLOSE_WAIT 60000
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
#define MAX_WINDOW_DECAY 100 // ms

#define REORDER_BUFFER_MAX_SIZE 2048
#define OUTGOING_BUFFER_MAX_SIZE 2048

// The most packets in flight: as many as the longest selective ACK libutp writes reports on.
// That is one for each bit, and the packet before the first bit, which is always missing.
// The peer could ACK a packet past them only once ack_nr moves, long after it arrived.
// Its RTT sample would be as long as the recovery, and so would the timeout.
// A peer that writes shorter masks, such as an older libutp, can still cause such samples.
static constexpr int MAX_FLIGHT_PACKETS = int(SACK_MAX_BYTES) * 8 + 1;
static_assert(MAX_FLIGHT_PACKETS < OUTGOING_BUFFER_MAX_SIZE, "room for the FIN");

#define PACKET_SIZE 1435

// if we receive 4 or more duplicate acks, we resend the packet
// that hasn't been acked yet
#define DUPLICATE_ACKS_BEFORE_RESEND 3

// An MTU probe can be lost for a reason other than its size. The search
// lowers its ceiling only when this many probes in a row at one size are
// lost (RFC 8899, MAX_PROBES). The RFC's default is 3; 2 already keeps 1%
// random loss from lowering the ceiling (0 of 300 simulated connections, 3 at
// 3% loss), and each lost probe costs a resend of its data. Every size gets
// this many: the ceiling's first try, and each common or grid size
// (MTU_COMMON_SIZES, MTU_GRID). A probe that may only be late starts the
// count again, up to MTU_PROBE_LATE_MAX times until the next
// mtu_search_update() (mtu.probe_late).
#define MTU_PROBE_TRIES 2

// A path that reorders overtakes probe after probe: once leaves many searches
// below the path's MTU, and 3 finds few more than 2. A bound, so a peer whose
// ACK clock lags cannot keep the search from ending.
#define MTU_PROBE_LATE_MAX 2

// How long a search result stands before the search starts again
#define MTU_SEARCH_RESTART_MS (30 * 60 * 1000)

// The totals are derived from the following data:
//  45: IPv6 address including embedded IPv4 address
//  11: Scope Id
//   2: Brackets around IPv6 address when port is present
//   6: Port (including colon)
//   1: Terminating null byte
extern char addrbuf[65];
#define addrfmt(x, s) x.fmt(s, sizeof(s))

enum CONN_STATE {
	CS_UNINITIALIZED = 0,
	CS_SYN_SENT,
	CS_SYN_RECV,
	CS_CONNECTED,
	CS_CONNECTED_FULL,
	CS_GOT_FIN,
	CS_DESTROY_DELAY,
	CS_FIN_SENT,
	CS_RESET,
	CS_DESTROY
};

#if UTP_DEBUG_LOGGING
static const char *const statenames[] = {
	"UNINITIALIZED", "SYN_SENT", "SYN_RECV", "CONNECTED", "CONNECTED_FULL",
	"GOT_FIN", "DESTROY_DELAY", "FIN_SENT", "RESET", "DESTROY"
};
#endif

// Largest uTP payload at the 1500-byte Ethernet MTU that utp_route_udp_mtu() caps at
// (POOLED_PACKET_DATA less the 20-byte uTP header: 1452 bytes).
static constexpr size_t REORDER_MAX_PACKET_PAYLOAD = POOLED_PACKET_DATA - sizeof(PacketFormatV1);

// The least payload bytes a socket may hold in the reorder buffer, whatever its opt_rcvbuf:
// 1023 packets of Ethernet size, 1,485,396 bytes. reorder_cap() is higher for an opt_rcvbuf
// above 742,698 bytes.
// 1023 is the most data packets upstream libutp has in flight: 1024 slots, one kept for the FIN.
// A sender stops counting SACKed packets toward cur_window, and get_rcv_window() does not
// subtract held bytes, so while a hole persists such a sender can hold this much.
// A floor for all REORDER_BUFFER_MAX_SIZE - 1 slots would double the memory that each peer can
// make a socket hold.
static constexpr size_t REORDER_BUFFER_MIN_CAP = 1023 * REORDER_MAX_PACKET_PAYLOAD;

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

// The path MTU search of one connection
struct MtuSearch {
	// time when we should restart the MTU discovery
	uint64_t discover_time = 0;
	// ceiling and floor of binary search. floor is the largest size known
	// to get through, and the size of every new packet. last is the size
	// of the next probe
	uint32_t ceiling = 0, floor = 0, last = 0;
	// we only ever have a single probe in flight at any given time: this
	// packet, or NULL. mtu_probe_acked() clears it before ack_packet() frees
	// the packet, and utp_write_ref_copy() moves it to the copy that replaces it
	OutgoingPacket *probe = NULL;
	// probes lost in a row at probe_losses_size or less
	uint32_t probe_losses = 0, probe_losses_size = 0;
	// late probes that started probe_losses again since mtu_search_update()
	uint32_t probe_late = 0;
	// the last probe counted lost: an ACK of its padded copy after the
	// resend shows that size (its probe_size) gets through
	uint32_t lost_seq = 0;
	// the ceiling needs no probe before the search ends (mtu_probe_lost())
	bool ceiling_probed = false;
	// with no common size left between floor and ceiling, probe the grid
	// (MTU_GRID) and bisect, instead of ending the search
	bool grid_search = false;
	// the ceiling is the next-hop MTU of an ICMP report: lost, it goes below
	// its probe's size, not kept as at the first try (mtu_probe_lost())
	bool ceiling_reported = false;
};

struct UTPSocket {
	~UTPSocket();

	PackedSockAddr addr;
	// addr as the sockaddr handed to the sendto, MTU and overhead callbacks, converted once when
	// addr is set rather than for every packet.
	PeerSockAddr peer_sockaddr;
	utp_context *ctx;

	static constexpr int ACK_NOT_SCHEDULED = -1;
	int ida; // index in ctx->ack_sockets, or ACK_NOT_SCHEDULED
	socklen_t peer_sockaddr_len; // here rather than beside peer_sockaddr: fills the hole before cur_window

	uint16_t retransmit_count;

	uint16_t reorder_count;
	uint8_t duplicate_ack;

	// the number of packets in the send queue. Packets that haven't
	// yet been sent count as well as packets marked as needing resend
	// the oldest un-acked packet in the send queue is seq_nr - cur_window_packets
	uint16_t cur_window_packets;

	// bytes in flight: sent, unacked payload plus MTU probe padding;
	// unsent packets and packets marked lost (need_resend) do not count
	size_t cur_window;
	// maximum window size, in bytes
	size_t max_window;

	// The part of a byte left over from window decreases above the delay target, in [0, 1).
	double delay_decrease_fraction;
	// The part of a byte left over from window increases below the delay target, in [0, 1).
	// Never reset: a stale remainder is worth less than a byte.
	double delay_increase_fraction;
	// UTP_SNDBUF setting, in bytes
	size_t opt_sndbuf;
	// UTP_RCVBUF setting, in bytes
	size_t opt_rcvbuf;
	// payload bytes held in the reorder buffer (inbuf)
	size_t reorder_bytes;

	// this is the target delay, in microseconds
	// for this socket. defaults to 100000.
	size_t target_delay;

	// Is a FIN packet in the reassembly buffer?
	bool got_fin:1;
	// UTP_ICMP_SOFT: take every ICMP error as soft
	bool icmp_soft:1;
	// UTP_NODELAY: do not hold a last packet that is not full (flush_packets())
	bool nodelay:1;
	// A tail loss probe went out since the peer last acknowledged the oldest packet
	bool probe_sent:1;
	// A timeout has resent since the peer last acknowledged a packet (retransmit_count skips
	// probe timeouts)
	bool timeout_resent:1;
	// The peer has sent a selective ACK: it adds one whenever it holds packets past a hole
	bool peer_sent_sack:1;
	// The peer has sent DATA or a FIN
	bool peer_sent_data:1;
	// A count-rule resend was proved spurious on this connection: selective ACKs outside close
	// wait use only time.
	bool reordering_seen:1;
	// The UTP_ON_ERROR code of the last ICMP report that left the connection
	// open, given when a timeout ends it; -1: none since the peer's last packet
	int8_t icmp_error;

	// max receive window for other end, in bytes
	size_t max_window_user;
	// seq_nr and ack_nr of the packet max_window_user came from
	uint16_t window_seq_nr;
	uint16_t window_ack_nr;
	// the peer's timestamp of the packet max_window_user came from
	uint32_t window_usec;
	CONN_STATE state;
	// TickCount when the last halving for loss began (wraps)
	int64_t last_rwin_decay;
	// The send_nr of the last packet sent, 0 before the first. send_packet() increments it.
	uint64_t next_send_nr;
	// next_send_nr when the window was last cut for loss, or restarted from one packet by a
	// timeout, but not counting what the ACK or timeout that did it resent. A loss of a copy with
	// send_nr <= loss_cut_send_nr belongs to the window already cut (RFC 6675, section 5; RFC
	// 6582, section 4); a copy sent after the cut has a higher send_nr, even within the same
	// held-clock tick.
	// A cut that only completes or shares a halving moves it only up to the last copy sent under at
	// least twice what the cut leaves: copies sent after that still answer for their own losses.
	uint64_t loss_cut_send_nr;
	// next_send_nr when the last halving for loss began, and the least fraction of the window that
	// losses sharing that halving may leave: 0.5 at its start, 1 once all of it is taken. Losses of
	// copies sent up to then share it, and so do all losses for MAX_WINDOW_DECAY.
	uint64_t loss_halving_send_nr;
	double loss_keep_ratio;
	// The send_nr of the copy a tail loss probe replaced, while no later resend or ACK of the
	// oldest packet has settled it; 0 otherwise.
	uint64_t probe_lost_send_nr;
	// That copy's sent_window.
	uint32_t probe_lost_window;

	// the sequence number of the FIN packet. This field is only set
	// when we have received a FIN, and the flag field has the FIN flag set.
	// it is used to know when it is safe to destroy the socket, we must have
	// received all packets up to this sequence number first.
	uint16_t eof_pkt;

	// All sequence numbers up to including this have been properly received
	// by us
	uint16_t ack_nr;
	// Whether UTP_ON_READ has the packet after ack_nr now. ack_nr moves once it returns, so that
	// a later packet that arrives in the callback is held, and read after this one.
	bool reading;
	// This is the sequence number for the next packet to be sent.
	uint16_t seq_nr;

	// The first packet that three duplicate ACKs without a selective ACK may resend, so that
	// they resend each packet once.
	// selective_ack() and resend_lost_packets() do not check it: they go by send_nr and
	// time_sent, and resend a packet again when its resend is lost.
	uint16_t fast_resend_seq_nr;

	uint32_t reply_micro;

	uint64_t last_got_packet;
	// When the peer last acknowledged a packet, in ms
	uint64_t last_acked;
	// The latest send time, in microseconds, of a packet the peer has acknowledged
	uint64_t latest_acked_send_time;
	uint64_t last_sent_packet;
	uint64_t last_measured_delay;

	// timestamp of the last time the cwnd was full
	// this is used to prevent the congestion window
	// from growing when we're not sending at capacity
	mutable uint64_t last_maxed_out_window;

	void *userdata;

	// The smoothed round trip time and its variance in us. In whole ms a LAN's
	// samples read 0 or 1, and an average of them stops moving within a few ms
	// of the samples.
	uint64_t rtt_us;
	uint64_t rtt_var_us;
	// false until the first sample
	bool got_rtt;
	// Round trip timeout
	unsigned rto;
	DelayHist rtt_hist;
	unsigned retransmit_timeout;
	// The RTO timer will timeout here, or the close wait in CS_GOT_FIN and CS_DESTROY_DELAY.
	uint64_t rto_timeout;
	// When a window probe is due: window_probe_delay() after the peer's last ACK that put it off,
	// or the answer timeout after a probe that has no answer yet. A window that releases a held
	// packet sets it to now: the packet may go into a window below a full one (flush_packets()).
	uint64_t zerowindow_time;
	// Window probes sent since the peer last advertised a window
	uint8_t window_probes;
	// Probes the peer answered with a window still too small since it last acked a packet or had
	// room for a full one and the held one, or since utp_close(). Each doubles the time to the
	// next (window_probe_delay()).
	uint8_t window_probe_backoff;

	// Connection IDs are 16 bits, as on the wire. The two IDs of a
	// connection are one apart, so they can be 0xffff and 0.
	uint16_t conn_seed;
	// Connection ID for packets I receive
	uint16_t conn_id_recv;
	// Connection ID for packets I send
	uint16_t conn_id_send;
	// Sentinel for last_rcv_win until the first packet advertises a receive window; exceeds any
	// opt_rcvbuf (int), so utp_read_drained() skips the socket until then.
	static constexpr size_t RCV_WIN_UNADVERTISED = std::numeric_limits<size_t>::max();
	// Last rcv window we advertised, in bytes, or RCV_WIN_UNADVERTISED before the first packet
	size_t last_rcv_win;

	DelayHist our_hist;
	DelayHist their_hist;

	// extension bytes from SYN packet
	uint8_t extensions[8];

	// flush_packets() starts here: every packet in flight before it has been sent and
	// is not waiting to be resent. Outside the window it is ignored.
	uint16_t flush_from;

	// Stream bytes written so far: the stream offset of the next byte written
	uint64_t write_offset;

	// UTP_WRITE_REF: the caller writes only with utp_write_ref() and keeps the bytes
	bool write_ref;

	MtuSearch mtu;

	// this is the average delay samples, as compared to the initial
	// sample. It's averaged over 5 seconds
	int32_t average_delay;
	// this is the sum of all the delay samples
	// we've made recently. The important distinction
	// of these samples is that they are all made compared
	// to the initial sample, this is to deal with
	// wrapping in a simple way.
	int64_t current_delay_sum;
	// number of sample ins current_delay_sum
	int current_delay_samples;
	// initialized to 0, set to the first raw delay sample
	// each sample that's added to current_delay_sum
	// is subtracted from the value first, to make it
	// a delay relative to this sample
	uint32_t average_delay_base;
	// the next time we should add an average delay
	// sample into average_delay_hist
	uint64_t average_sample_time;
	// the estimated clock drift between our computer
	// and the endpoint computer. The unit is microseconds
	// per 5 seconds
	int32_t clock_drift;
	// just used for logging
	int32_t clock_drift_raw;

	SizableCircularBuffer<HeldPacket> inbuf;
	SizableCircularBuffer<OutgoingPacket> outbuf;

	// The seq_nr of the oldest packet in the window, and that packet. seq_nr when it is empty.
	[[nodiscard]] uint16_t oldest_seq() const noexcept
	{ return uint16_t(seq_nr - cur_window_packets); }
	[[nodiscard]] OutgoingPacket *oldest_packet() const { return outbuf.get(oldest_seq()); }

	// A sent packet that is lost takes no room in the window; flush_packets() resends it once
	// the window has room. The callers skip a packet that is not in cur_window.
	void mark_lost(OutgoingPacket *pkt)
	{
		assert(pkt->transmissions > 0 && !pkt->need_resend);
		pkt->need_resend = true;
		assert(cur_window >= pkt->payload + pkt->padding);
		cur_window -= pkt->payload + pkt->padding;
		pkt->padding = 0;
	}

	// Public per-socket statistics, returned by utp_get_stats()
	utp_socket_stats _stats;

	// What holds data back since send_limit_ms, for the *_limited_ms stats.
	// is_full() and is_write_full() set it each time they decide.
	enum SendLimit : uint8_t { SEND_LIMIT_NONE, SEND_LIMIT_APP, SEND_LIMIT_CWND, SEND_LIMIT_RWND };
	SendLimit send_limit;
	uint64_t send_limit_ms;
	// Add the time since send_limit_ms to the stat of send_limit, then switch to `limit`.
	void set_send_limit(SendLimit limit);

	// true if we're in slow-start (exponential growth) phase
	bool slow_start;

	// the slow-start threshold, in bytes
	size_t ssthresh;
	// The most bytes in flight since inflight_peak_ms, about one round trip, as RFC 7661's
	// pipeACK: slow start grows the window only while this is half of it or more.
	size_t inflight_peak;
	uint64_t inflight_peak_ms;

	// The congestion state before the last timeout, restored if it proves spurious
	struct UndoState {
		size_t max_window = 0;
		size_t ssthresh = 0;
		uint64_t loss_cut_bytes = 0;
		uint64_t loss_cut_send_nr = 0;
		// When the oldest packet was resent before the timeout it judges, in microseconds.
		// Later resends move its time_sent.
		uint64_t first_resend = 0;
		uint32_t loss_cuts = 0;
		bool slow_start = false;
		bool pending = false; // waiting for the first ACK to judge the timeout
	};
	UndoState undo;

	void undo_spurious_timeout(bool oldest_acked, uint32_t peer_time, uint32_t peer_reply_micro);

	UTP_PRINTF_FORMAT(3, 4)
	void log(int level, char const *fmt, ...)
	{
		va_list va;
		char buf[4096], buf2[4096];

		// don't bother with vsnprintf() etc calls if we're not going to log.
		if (!ctx->would_log(level)) {
			return;
		}

		va_start(va, fmt);
		vsnprintf(buf, 4096, fmt, va);
		va_end(va);
		buf[4095] = '\0';

		snprintf(buf2, 4096, "%p %s %06u %s", (void*)this, addrfmt(addr, addrbuf), conn_id_recv, buf);
		buf2[4095] = '\0';

		ctx->log_unchecked(level, this, "%s", buf2);
	}

	void schedule_ack();
	// Whether an ACK sent now has a selective ACK: packets are held past a hole. The peer's
	// FIN drops those past eof_pkt, so none are held once ack_nr reaches it.
	[[nodiscard]] bool sends_selective_ack() const noexcept { return reorder_count != 0; }

	// called every time mtu.floor or mtu.ceiling are adjusted
	void mtu_search_update();
	void mtu_probe_lost();
	void mtu_probe_mark_lost();
	// `pkt`, the packet numbered `seq`, was acked: it may show that a probe size gets through
	void mtu_probe_acked(const OutgoingPacket *pkt, uint16_t seq, uint32_t peer_time,
		uint32_t peer_reply_micro);
	void mtu_packet_lost(const OutgoingPacket *pkt, const char *tag);
	void mtu_settle_probe(const OutgoingPacket *pkt, bool acked, bool unacked, const char *tag);
	bool mtu_timeout();
	void packets_after(uint16_t seq, bool &acked, bool &unacked) const;
	void mtu_too_big(uint16_t quoted_seq, uint32_t reported);
	void mtu_reset(uint32_t max_ceiling = UINT32_MAX, uint32_t first_probe = UINT32_MAX);
	void mtu_search_from_ceiling(uint32_t grid_floor, bool reported);
	void mtu_log(const char *tag);
	// Never started (0), or past the deadline: more time left than the whole wait.
	// current_ms may be a wrapping 32-bit counter, and the last check any time ago.
	bool mtu_reset_due() const
	{
		return mtu.discover_time == 0
			|| uint32_t(mtu.discover_time - ctx->current_ms) > MTU_SEARCH_RESTART_MS;
	}
	uint32_t mtu_family_floor() const;
	bool mtu_no_common_size_above(uint32_t floor) const;
	uint32_t mtu_common_size(uint32_t lo, uint32_t hi, bool median) const;
	uint32_t mtu_grid_size(uint32_t lo, uint32_t hi) const;
	size_t mtu_probe_size_wanted(bool &lone) const;
	size_t mtu_probe_size_for(const OutgoingPacket *pkt) const;

	// Give the application the payload of the packet after ack_nr
	void deliver_payload(const uint8_t *data, size_t len);
	// Give the application the held packet after ack_nr and free it. False: it is not held.
	// The caller moves ack_nr.
	[[nodiscard]] bool deliver_held_packet();
	// How many packets past the next one expected packet `seq` is: 0 for that one, and close to
	// SEQ_NR_MASK for one received before.
	[[nodiscard]] unsigned past_expected(uint16_t seq) const noexcept
	{
		return (seq - ack_nr - 1) & SEQ_NR_MASK;
	}
	// The most payload bytes the reorder buffer may hold: one receive window SACKed and
	// another in flight behind the same hole, as get_rcv_window() ignores held bytes.
	[[nodiscard]] size_t reorder_cap() const noexcept { return std::max(2 * opt_rcvbuf, REORDER_BUFFER_MIN_CAP); }
	// What hold_out_of_order() did with a packet
	enum class HoldResult : uint8_t {
		DROPPED, // past the peer's FIN, or held already: send no ACK
		REFUSED, // over reorder_cap(), or no memory: send an ACK, which does not SACK it
		HELD,    // send an ACK
	};
	// Hold the packet `seqnr` past the next one expected, until the ones before it arrive
	[[nodiscard]] HoldResult hold_out_of_order(uint16_t pk_seq_nr, unsigned seqnr, const uint8_t *data,
		size_t len);
	// Free payloads held in the reorder buffer, keeping only sequence markers
	void drop_reorder_payload() noexcept;
	// Free all entries held in the reorder buffer
	void clear_reorder_buffer() noexcept;
	// Free entries in the reorder buffer past eof_pkt
	void drop_reorder_past_eof() noexcept;

	// Calculates the current receive window
	size_t get_rcv_window()
	{
		// Trim window down according to what's already in buffer.
		const size_t numbuf = utp_call_get_read_buffer_size(this->ctx, this);
		assert((int)numbuf >= 0);
		return opt_rcvbuf > numbuf ? opt_rcvbuf - numbuf : 0;
	}

	void resend_lost_packets(uint16_t reported_end, uint64_t cut_send_nr);

	// `seq` was resent or acked: see fast_resend_seq_nr
	void skip_fast_resend_past(const uint16_t seq) noexcept
	{
		const uint16_t next = (seq + 1) & ACK_NR_MASK;
		if (wrapping_compare_less(fast_resend_seq_nr, next, ACK_NR_MASK))
			fast_resend_seq_nr = next;
	}

	// A probe lost the first time was most likely too big: no congestion response for it (RFC
	// 8899, section 3)
	bool probe_lost_first_time(const OutgoingPacket *pkt) const
	{
		return pkt->transmissions == 1 && (pkt == mtu.probe || pkt->lost_for_size);
	}

	// The shortest round trip seen recently, in microseconds
	[[nodiscard]] uint64_t shortest_rtt() const noexcept
	{
		return rtt_hist.delay_base_initialized ? rtt_hist.delay_base : rtt_us;
	}

	// Whether the window already answers for a copy sent at `send_nr` under a window of
	// `sent_window`: a loss cut or a timeout since covers it, or the window is down to half of that.
	[[nodiscard]] bool window_answers(const uint64_t send_nr, const size_t sent_window) const noexcept
	{
		return send_nr <= loss_cut_send_nr || sent_window / 2 >= max_window;
	}

	void maybe_decay_win(uint64_t current_ms, uint64_t lost_send_nr, size_t lost_window,
		uint64_t cut_send_nr) noexcept;

	size_t get_header_size() const
	{
		return sizeof(PacketFormatV1);
	}

	size_t get_udp_mtu()
	{
		return utp_call_get_udp_mtu(this->ctx, this, &peer_sockaddr.sa, peer_sockaddr_len);
	}

	// Not get_udp_overhead(): libutp's default adds Teredo's outer headers for
	// IPv6, and those are not part of a link's MTU
	uint32_t ip_overhead() const { return udp_ip_overhead(addr.get_family() == AF_INET6); }

	size_t get_udp_overhead()
	{
		return utp_call_get_udp_overhead(this->ctx, this, &peer_sockaddr.sa, peer_sockaddr_len);
	}

	size_t get_overhead()
	{
		return get_udp_overhead() + get_header_size();
	}

	void send_data(uint8_t* b, size_t length, bandwidth_type_t type, uint32_t flags = 0, const OutgoingPacket *ref = NULL,
		size_t padding = 0);

	// Send an ST_STATE packet that acks up to `ack`
	void send_state(uint16_t ack);

	void send_ack();

	void send_keep_alive();

	void send_window_probe();

	static void send_rst(utp_context *ctx,
						 const PackedSockAddr &addr, uint32_t conn_id_send,
						 uint16_t ack_nr, uint16_t seq_nr);

	void send_packet(OutgoingPacket *pkt, bool fast_resend = false);

	// Whether to give up on a peer that answered neither a packet nor the `resends` copies after
	// it, the last of which waited `timeout` ms.
	[[nodiscard]] static constexpr bool gives_up(const unsigned resends,
		const unsigned timeout) noexcept
	{ return resends >= 4 && timeout >= MIN_GIVE_UP_TIMEOUT; }
	// Whether the window has no room for `bytes` of payload.
	// `resend`: the packet to send is a resend, which never waits for a lone MTU probe
	bool is_full(size_t bytes, bool resend = false);
	// Whether a write must wait: the window is full, or MAX_FLIGHT_PACKETS are queued
	[[nodiscard]] bool is_write_full(size_t bytes);
	// Mark the socket writable if a write need not wait any more
	void notify_writable();
	// UTP_SNDBUF, or one full packet if that is more: a smaller limit would block every full packet
	[[nodiscard]] size_t send_buffer() const noexcept
	{
		return std::max(opt_sndbuf, get_packet_size());
	}
	// the most bytes in flight: the congestion window, the peer's receive
	// window and send_buffer(). Not std::min() over an initializer list: that puts
	// the values in an array on the stack, and GCC then keeps is_full() out of line.
	// NOLINTNEXTLINE(modernize-min-max-use-initializer-list)
	size_t max_send() const { return std::min(std::min(max_window, send_buffer()), max_window_user); }
	// The smoothed round trip time in ms, rounded, for the RTO and the logs
	[[nodiscard]] unsigned rtt_ms() const noexcept { return (unsigned)((rtt_us + 500) / 1000); }
	[[nodiscard]] bool answers_last_send(const OutgoingPacket *pkt, uint64_t now, uint32_t peer_time, uint32_t peer_reply_micro) const noexcept;
	[[nodiscard]] uint64_t sacked_send_nr(const OutgoingPacket *pkt, uint64_t now, uint32_t peer_time, uint32_t peer_reply_micro) const noexcept;
	[[nodiscard]] unsigned sent_after_past_sack(uint64_t after_send_nr,
		int reported_bits) const noexcept;
	bool flush_packets();
	[[nodiscard]] bool sends_each_new_packet();
	[[nodiscard]] size_t packets_per_flush(size_t bytes, size_t packet_size);
	void write_outgoing_packet(size_t payload, unsigned flags, struct utp_iovec *iovec, size_t num_iovecs, bool flush = true);

	#ifdef _DEBUG
	void check_invariant();
	#endif

	void abort_connection(int err);
	// The steps of check_timeouts(). A false return stops the active-state checks.
	bool probe_closed_window();
	void send_tail_loss_probe();
	void cut_window_on_timeout(int packet_size);
	bool retransmit_on_timeout();
	void check_timeouts();
	// The payload in one ACK whose delay may shrink the window: what the window does not answer
	// for already, less late ACKs of an earlier copy, which say nothing of the last one's window.
	struct DelayCredit {
		size_t bytes = 0;
		size_t sent_window = std::numeric_limits<size_t>::max(); // the lowest of its packets
	};
	int ack_packet(uint16_t seq, uint64_t now, uint32_t peer_time, uint32_t peer_reply_micro, DelayCredit& credit);
	void selective_ack(unsigned base, const uint8_t *mask, uint8_t len, bool dup_ack, uint64_t now,
		uint32_t peer_time, uint32_t peer_reply_micro, uint64_t cut_send_nr, DelayCredit& credit);
	void resend_lost(uint16_t v, OutgoingPacket *pkt, uint64_t cut_send_nr);
	[[nodiscard]] size_t delay_decrease(const DelayCredit& credit, double overshoot) noexcept;
	int apply_ccontrol(size_t bytes_acked, const DelayCredit& credit, size_t prev_peer_window,
		uint32_t actual_delay, int64_t min_rtt);
	// returns the max number of bytes of payload the uTP
	// connection is allowed to send
	size_t get_packet_size() const { return mtu.floor - get_header_size(); }
	// The application's clock may be a 32-bit counter, and wrap (utp_clock_floor()).
	[[nodiscard]] bool window_probe_due() const noexcept
	{
		return cur_window == 0 && (int)(ctx->current_ms - zerowindow_time) >= 0;
	}
	[[nodiscard]] bool ack_scheduled() const noexcept { return ida != ACK_NOT_SCHEDULED; }
	// Waiting out a close delay (CS_GOT_FIN or CS_DESTROY_DELAY); no RTO retransmits run here.
	[[nodiscard]] bool in_close_wait() const noexcept
	{
		return state == CS_GOT_FIN || state == CS_DESTROY_DELAY;
	}
	// Extends the close wait after the peer's FIN to at least `wait` ms from now (capped at
	// MAX_CLOSE_WAIT), never shortening it. Wrap-safe for 32-bit clocks (utp_clock_floor()).
	void extend_close_wait(unsigned wait) noexcept
	{
		if (!got_fin) return;
		const uint64_t deadline = ctx->current_ms + std::min<unsigned>(wait, MAX_CLOSE_WAIT);
		if ((int)(deadline - rto_timeout) > 0) rto_timeout = deadline;
	}
	// How long (ms) a peer window too small for a full packet holds new packets before a window
	// probe goes out. The peer may never announce that the window opened (libtorrent does not), or
	// the ACK that did may be lost. As in TCP (RFC 9293, 3.8.6.1), the first probe goes after one
	// RTO, and later ones back off while the window stays closed. The probe of a half-open peer
	// is a byte past its window, so that one waits the longest.
	[[nodiscard]] unsigned window_probe_delay() const noexcept
	{
		return peer_half_open() ? MAX_WINDOW_PROBE_DELAY
			: std::min<unsigned>(rto << window_probe_backoff, MAX_WINDOW_PROBE_DELAY);
	}
	// The most payload of a new packet. A peer window below a full packet holds new packets, so
	// that they do not shrink to each small opening (RFC 9293, 3.8.6.2.1), until a window probe
	// is due: a packet that fits the window. Only with no packet before it, which would take some
	// of the window.
	[[nodiscard]] size_t new_packet_size() const noexcept
	{
		const size_t packet_size = get_packet_size();
		return cur_window_packets == 0 && max_window_user > 0 && window_probe_due()
			? std::min(packet_size, max_window_user) : packet_size;
	}
	// Whether the peer may still be half open: it accepted this connection, we have written no
	// data, and it has sent none. A copy of the SYN's number does not complete the connection
	// (BEP 29: CS_SYN_RECV).
	[[nodiscard]] bool peer_half_open() const noexcept
	{
		return write_offset == 0 && !peer_sent_data && conn_id_send == (uint16_t)(conn_id_recv + 1);
	}
	// Whether the oldest packet never went out and is larger than the peer's window. Nothing is
	// then in flight.
	[[nodiscard]] bool window_holds_oldest() const noexcept
	{
		const OutgoingPacket *const pkt = cur_window_packets > 0
			? oldest_packet() : NULL;
		return pkt != NULL && pkt->transmissions == 0 && pkt->payload > max_window_user;
	}
	// The payload of the last packet while it waits to go out: the next write joins it if it has room.
	[[nodiscard]] size_t unsent_payload() const noexcept
	{
		const OutgoingPacket *const pkt = cur_window_packets > 0
			? outbuf.get(seq_nr - 1) : NULL;
		return pkt != NULL && pkt->transmissions == 0 ? pkt->payload : 0;
	}
	// The congestion window when the handshake completes: TCP's initial window (RFC 5681, 3.1), the
	// most RFC 6817 allows LEDBAT. One packet if a SYN or a SYN-ACK was resent. The family's floor
	// keeps the packets below the size, over 2190 bytes, for which TCP's window is two.
	[[nodiscard]] size_t initial_window() const noexcept
	{
		constexpr size_t FOUR_PACKETS_MAX_SIZE = 1095;
		const size_t packet_size = get_packet_size();
		if (retransmit_count > 0) return packet_size;
		return (packet_size <= FOUR_PACKETS_MAX_SIZE ? 4 : 3) * packet_size;
	}
};

// Call it before the UTP_SENDTO of the packet that carries the ACK: a packet that the
// application hands to libutp in that callback schedules the next ACK.
static inline void removeSocketFromAckList(UTPSocket *conn)
{
	const auto ida = conn->ida;
	if (!conn->ack_scheduled())
		return;

	auto& acks = conn->ctx->ack_sockets;
	assert(ida >= 0 && acks[ida]->ida == ida);

	// fast-remove `conn` from acks by swapping w/last and resizing.
	// update `ida` index for both swapped sockets.
	// note the steps need to be safe even when conn == acks.back()
	std::swap(acks[ida], acks.back());
	acks[ida]->ida = ida;
	acks.resize(acks.size() - 1U);
	conn->ida = UTPSocket::ACK_NOT_SCHEDULED;
}

void expire_rst_info(utp_context *ctx);
UTPSocket* LookupAdjacent(utp_context *ctx, PackedSockAddr const& addr, uint16_t const id);
bool conn_ids_in_use(utp_context *ctx, PackedSockAddr const& addr, uint16_t const conn_seed);
size_t utp_process_incoming(UTPSocket *conn, const uint8_t *packet, size_t len, bool syn, uint64_t received_us);
void utp_initialize_socket(utp_socket *conn, PackedSockAddr const& psaddr,
	uint16_t conn_seed, uint16_t conn_id_recv, uint16_t conn_id_send, uint16_t seq_nr);

static const uint32_t PROBE_PADDING_MIN = (2 + 8) + 2;

// Whether an ACK says when the packet it answers was sent: not if the peer sends no timestamps, nor
// with a reply_micro of 0 (nothing received yet) or INT_MAX.
[[nodiscard]] static constexpr bool has_timestamps(const uint32_t peer_time, const uint32_t peer_reply_micro) noexcept
{
	return peer_time != 0 && peer_reply_micro != 0 && peer_reply_micro != INT_MAX;
}

// Signed difference (us) between the timestamp the ACK echoes and `send_time`.
// Caller must check has_timestamps(peer_time, peer_reply_micro).
[[nodiscard]] static constexpr int32_t echo_delta(const uint64_t send_time, const uint32_t peer_time,
	const uint32_t peer_reply_micro) noexcept
{
	return int32_t(peer_time - peer_reply_micro - uint32_t(send_time));
}

// The peer's time minus its reply_micro is our timestamp on the packet it last received, plus how
// long it held the ACK: at or after `send_time` means the ACK answers a copy sent then or later.
// Without timestamps: false.
[[nodiscard]] static constexpr bool echoes_send_since(const uint64_t send_time, const uint32_t peer_time, const uint32_t peer_reply_micro) noexcept
{
	return has_timestamps(peer_time, peer_reply_micro)
		&& echo_delta(send_time, peer_time, peer_reply_micro) >= 0;
}

// Whether the ACK's timestamps echo a packet sent more than `margin_us` before `send_time`.
[[nodiscard]] static constexpr bool echoes_earlier_by(const uint64_t send_time,
	const uint64_t margin_us, const uint32_t peer_time, const uint32_t peer_reply_micro) noexcept
{
	if (!has_timestamps(peer_time, peer_reply_micro))
		return false;
	const int32_t delta = echo_delta(send_time, peer_time, peer_reply_micro);
	return delta < 0 && uint64_t(-int64_t(delta)) > margin_us;
}

// Whether the ACK's timestamps echo a packet sent more than half the shortest round trip before
// `pkt`'s last send: then an earlier copy of `pkt` arrived. A younger echo is likely of a packet
// reordered behind that send.
[[nodiscard]] static inline bool echoes_earlier_copy(const UTPSocket *conn,
	const OutgoingPacket *pkt, const uint32_t peer_time, const uint32_t peer_reply_micro) noexcept
{
	return echoes_earlier_by(pkt->time_sent, (conn->shortest_rtt() + 1) / 2,
		peer_time, peer_reply_micro);
}

// Measures how long a packet took, for our next packet to report (BEP 29's timestamp
// difference). Returns the difference, or 0 if the packet has no timestamp.
static inline uint32_t set_reply_micro(UTPSocket *conn, const uint32_t peer_usec,
	const uint64_t time) noexcept
{
	// Wire timestamps are the low 32 bits of microseconds, wrapping modulo 2^32.
	conn->reply_micro = peer_usec == 0 ? 0 : (uint32_t)time - peer_usec;
	return conn->reply_micro;
}

// utp_ccontrol.cpp

uint32_t update_delays(UTPSocket *conn, const PacketFormatV1 *pf1, const uint64_t time,
	const int64_t min_rtt);

#endif //__UTP_SOCKET_H__
