/*
 * What share of a path we get beside other senders, not how: the tests of the single rules are in
 * test_delay_decrease.c, test_exponential_slow_start.c and test_loss_cut_once.c. libutp and
 * simulated rivals all send as fast as their windows allow through one drop-tail queue, in virtual
 * time. The path keeps its speed, and no queue here holds 5 targets of delay: the window cut for a
 * path that gets slower is in test_delay_decrease.c only.
 *
 * Who starts a few ms earlier, or loses a packet more, decides much of one run. So each check takes
 * the mean of many short runs, on paths and with start times that differ.
 */
#include "utp_test.h"

#include <string.h>

enum {
	MTU = 1402,
	ONE_WAY_US = 1000, // what the peer's clock shows of an empty path
	TARGET_US = 100000, // BEP 29's, and libutp's default
	TICK_US = 50000,
	RTO_US = 1000000, // of the rivals
	SYN_SEQ = 0x2001,
	MASK = 252, // the longest selective ACK that libutp writes, in bytes
	HELD = 1 << 12, // more than libutp keeps in flight, in packets
	ON_PATH = 1 << 13, // more than any path here holds, in packets
	MAX_RIVALS = 3
};

enum rival_kind {
	BEP_29, // doubles its window each round trip until the delay is at the target, then the formula
	TCP // Reno: only a loss makes it slower
};

struct check {
	const char *what;
	enum rival_kind rival;
	int rivals, runs;
	unsigned mbit;
	unsigned queue_ms[2], rtt_ms[2]; // from, to; the round trip is without the queue
	unsigned rivals_join_ms; // after us
	unsigned from_ms, to_ms; // the time that counts
	double least, most; // of our share: 1 is as much as each other sender
};

struct packet {
	int sender; // 0: libutp; a rival: its index + 1
	uint32_t number; // libutp's: the seq_nr
	uint32_t stamp_us, queued_us;
	uint64_t acked_us; // when its ACK is back at the sender
};

struct rival {
	enum rival_kind kind;
	int slow_start;
	double window; // in bytes
	uint32_t next, expected, cut_end; // numbers: to send next, to be acked next, first after a cut
	uint64_t last_ack_us;
};

static uint64_t now_us, joined_us;

static struct {
	unsigned mbit;
	uint64_t queue_us, rtt_us;
	uint64_t free_us; // when the queue is empty again
	struct packet packets[ON_PATH]; // a ring, in the order of their ACKs
	size_t head, count;
} path;

static struct rival rivals[MAX_RIVALS];
static struct test_conn ours;
static uint8_t held[HELD]; // by seq_nr: whether the peer has it, but not all before it
static uint16_t newest; // the last seq_nr that the peer has

static void set_time(uint64_t us)
{
	now_us = us;
	uint64_t const clock_us = 1000000 + now_us - joined_us; // test_context() starts at 1000 ms
	test_now_ms = clock_us / 1000;
	test_now_extra_us = clock_us % 1000;
}

static void send_packet(int sender, uint32_t number, uint32_t stamp_us)
{
	uint64_t const start_us = path.free_us > now_us ? path.free_us : now_us;
	uint32_t const queued_us = (uint32_t)(start_us - now_us);
	if (queued_us > path.queue_us || path.count == ON_PATH) return; // lost
	path.free_us = start_us + MTU * 8 / path.mbit;
	struct packet const p = { sender, number, stamp_us, queued_us, path.free_us + path.rtt_us };
	path.packets[(path.head + path.count++) % ON_PATH] = p;
}

static void rival_sends(int i)
{
	struct rival *const r = &rivals[i];
	while ((r->next - r->expected + 1.0) * MTU <= r->window) send_packet(i + 1, r->next++, 0);
}

static void rival_joins(int i, enum rival_kind kind)
{
	struct rival const r = { .kind = kind, .slow_start = 1, .window = MTU, .next = 1,
		.last_ack_us = now_us };
	rivals[i] = r;
	send_packet(i + 1, 0, 0); // the SYN
}

static void rival_gets_ack(int i, const struct packet *p)
{
	struct rival *const r = &rivals[i];
	uint32_t const lost = p->number - r->expected;
	r->expected = p->number + 1;
	r->last_ack_us = now_us;
	if (lost != 0 && p->number > r->cut_end) { // one cut for all the losses of a flight
		r->window /= 2;
		r->cut_end = r->next;
		r->slow_start = 0;
	}
	if (r->kind == BEP_29 && p->queued_us >= TARGET_US) r->slow_start = 0;
	if (r->slow_start) r->window += MTU;
	else if (r->kind == TCP) r->window += MTU * (MTU / r->window);
	else r->window += test_ledbat_gain(MTU, (size_t)r->window, p->queued_us, TARGET_US);
	if (r->window < 2 * MTU) r->window = 2 * MTU;
	rival_sends(i);
}

static void on_sent(utp_callback_arguments *a)
{
	int const seq = test_data_seq(a);
	if (seq >= 0) send_packet(0, (uint32_t)seq, test_tv_usec_of(a->buf));
}

static void we_join(void)
{
	joined_us = now_us;
	ours = test_syn_sent(&test_ipv4, MTU, SYN_SEQ);
	(void)utp_context_set_option(ours.ctx, UTP_LOG_NORMAL, 0); // a line for each ACK is slow
	test_sendto_hook = on_sent;
	ours.peer_ack = newest = SYN_SEQ - 1;
	memset(held, 0, sizeof held);
	send_packet(0, SYN_SEQ, test_tv_usec_of(ours.syn));
}

static void we_send(void)
{
	while (utp_write(ours.s, test_data, sizeof test_data) == (ssize_t)sizeof test_data) {}
}

// The peer acks what it holds: up to the first packet it lacks, and those after it selectively.
static void we_get_ack(const struct packet *p)
{
	uint16_t const seq = (uint16_t)p->number;
	if ((int16_t)(seq - ours.peer_ack) > 0) held[seq % HELD] = 1;
	if ((int16_t)(seq - newest) > 0) newest = seq;
	for (uint16_t next; held[(next = (uint16_t)(ours.peer_ack + 1)) % HELD]; ours.peer_ack = next)
		held[next % HELD] = 0;

	struct test_pkt ack = test_conn_pkt(&ours, TEST_ST_STATE, ours.peer_seq);
	ack.reply_micro = p->queued_us + ONE_WAY_US;
	ack.tv_usec = p->stamp_us + ack.reply_micro;
	uint8_t mask[MASK] = { 0 };
	for (uint16_t i = 0; i < MASK * 8 && (int16_t)(newest - ours.peer_ack - 2 - i) >= 0; ++i) {
		if (!held[(uint16_t)(ours.peer_ack + 2 + i) % HELD]) continue;
		mask[i / 8] |= (uint8_t)(1u << (i % 8));
		ack.sack_len = (i / 32 + 1) * 4;
	}
	ack.mask = mask;
	test_receive_pkt(ours.ctx, ours.peer, &ack);
	we_send();
}

// A draw between range[0] and range[1], from a linear congruential generator.
static double draw(const unsigned range[2], uint32_t *seed)
{
	*seed = *seed * 1664525u + 1013904223u;
	return range[0] + (range[1] - range[0]) * ((*seed >> 16) / 65536.0);
}

struct sent {
	double bytes[2]; // by the rivals, by us
};

// Each sender joins up to a round trip late.
static struct sent run(const struct check *c, uint32_t seed)
{
	path.mbit = c->mbit;
	path.queue_us = (uint64_t)(draw(c->queue_ms, &seed) * 1000);
	path.rtt_us = (uint64_t)(draw(c->rtt_ms, &seed) * 1000);
	path.free_us = path.head = path.count = 0;
	uint64_t joins_us[1 + MAX_RIVALS];
	for (int i = 0; i <= c->rivals; ++i) {
		unsigned const late_us[2] = { 0, (unsigned)path.rtt_us };
		joins_us[i] = (uint64_t)draw(late_us, &seed) + (i != 0 ? c->rivals_join_ms * 1000ULL : 0);
	}
	struct sent sent = { { 0, 0 } };
	int joined[1 + MAX_RIVALS] = { 0 };
	for (uint64_t tick_us = TICK_US;;) {
		uint64_t when_us = tick_us;
		int joining = -1;
		for (int i = 0; i <= c->rivals; ++i) {
			if (joined[i] || joins_us[i] >= when_us) continue;
			when_us = joins_us[i];
			joining = i;
		}
		struct packet const p = path.packets[path.head];
		int const ack = path.count != 0 && p.acked_us <= when_us;
		set_time(ack ? p.acked_us : when_us);
		if (now_us >= c->to_ms * 1000ULL) break;
		if (ack) {
			path.head = (path.head + 1) % ON_PATH;
			--path.count;
			if (now_us >= c->from_ms * 1000ULL) sent.bytes[p.sender == 0] += MTU;
			if (p.sender == 0) we_get_ack(&p);
			else rival_gets_ack(p.sender - 1, &p);
		} else if (joining >= 0) {
			joined[joining] = 1;
			if (joining == 0) we_join();
			else rival_joins(joining - 1, c->rival);
		} else {
			tick_us += TICK_US;
			if (joined[0]) {
				utp_check_timeouts(ours.ctx);
				we_send();
			}
			for (int i = 0; i < c->rivals; ++i)
				if (joined[i + 1] && now_us - rivals[i].last_ack_us > RTO_US)
					rival_joins(i, c->rival);
		}
	}
	test_sendto_hook = NULL;
	utp_destroy(ours.ctx);
	return sent;
}

static void check_share(const struct check *c)
{
	double share = 0, used = 0;
	for (int i = 0; i < c->runs; ++i) {
		struct sent const s = run(c, (uint32_t)i * 2654435769u); // seeds far apart
		double const all = s.bytes[0] + s.bytes[1];
		share += s.bytes[1] / all * (c->rivals + 1) / c->runs;
		used += all * 8 / ((c->to_ms - c->from_ms) * 1000.0 * c->mbit) / c->runs;
	}
	test_expect(share >= c->least && share <= c->most && used > 0.9,
		"%s: we get %.2f of an even share (want %.2f to %.2f), the path is %.0f%% full",
		c->what, share, c->least, c->most, used * 100);
}

int main(void)
{
	enum { ANY = 1 + MAX_RIVALS }; // the whole path
	// Each limit is between our share and what it is with one rule broken. If all uTP senders start
	// at once, we also take no more than about as much as each other one.
	static const struct check checks[] = {
		// 1.0; 0.8 if one overload halves the window twice, 0.6 if slow start ends well below the
		// target, 2.8 if no loss shrinks the window
		{ .what = "a queue that overflows before the delay is at the target", .rival = BEP_29,
			.rivals = 3, .runs = 60, .mbit = 80, .queue_ms = { 50, 95 }, .rtt_ms = { 40, 80 },
			.from_ms = 3000, .to_ms = 5000, .least = 0.88, .most = 1.2 },
		// 0.6; 0.4 if slow start ends well below the target, 0 if the delay shrinks the window in
		// proportion to its size
		{ .what = "a deep queue", .rival = BEP_29,
			.rivals = 3, .runs = 40, .mbit = 80, .queue_ms = { 250, 350 }, .rtt_ms = { 40, 80 },
			.from_ms = 3000, .to_ms = 5000, .least = 0.5, .most = 1.2 },
		// 2.1; 1.2 if the delay shrinks the window in proportion to its size. Our window is at
		// UTP_SNDBUF, 1 MiB by default, when the rivals join: half of that gives 0.8.
		{ .what = "a deep queue, and the rivals join late", .rival = BEP_29,
			.rivals = 3, .runs = 5, .mbit = 80, .queue_ms = { 250, 350 }, .rtt_ms = { 40, 80 },
			.rivals_join_ms = 3000, .from_ms = 8000, .to_ms = 10000, .least = 1.6, .most = ANY },
		// uTP gives way to TCP. Our share falls all the time, faster in a deeper queue: 0.5 after
		// 5 to 10 s, 0.3 in the time that counts here, near 0 after 40 s. In that time it is 0 if
		// the delay shrinks the window in proportion to its size, 0.1 if slow start ends well
		// below the target, and 0.6 or more if the delay does not shrink the window.
		{ .what = "a deep queue and TCP", .rival = TCP,
			.rivals = 1, .runs = 10, .mbit = 40, .queue_ms = { 250, 350 }, .rtt_ms = { 40, 80 },
			.from_ms = 10000, .to_ms = 20000, .least = 0.15, .most = 0.5 },
	};
	for (size_t i = 0; i < sizeof checks / sizeof checks[0]; ++i) check_share(&checks[i]);
	return test_result();
}
