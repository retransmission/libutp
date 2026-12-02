#include "utp_test.h"

#include <string.h>

enum { HEADER = 20, UDP_MTU = 576, DATA_SIZE = UDP_MTU - HEADER, RTT_MS = 20 };

static struct test_conn connect_with_rtt(void)
{
	// A fixed ISN, so every run checks the same seq_nrs. While seq_nrs stay below 0x8000,
	// fast_resend_seq_nr (1 at connect) lets the fast-timeout retry resend packets the spurious
	// timeout tests expect left in flight, until fix/utp-connect-fast-resend (#15) starts it at
	// the ISN.
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, RTT_MS, 0x9000);
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send RTT sample");
	test_now_ms += RTT_MS;
	test_conn_ack(&c, test_seq_of(test_sent));
	return c;
}

// 18 round trips of one packet, each ACKed a round trip later.
static void grow_window(struct test_conn *c)
{
	for (unsigned i = 0; i < 18; ++i) {
		test_expect(utp_write(c->s, test_data, DATA_SIZE) == DATA_SIZE, "grow the send window");
		test_now_ms += RTT_MS;
		test_conn_ack(c, test_seq_of(test_sent));
	}
}

// A connection whose window has grown to `grown` bytes.
static struct test_conn connect_grown(long *grown)
{
	struct test_conn c = connect_with_rtt();
	grow_window(&c);
	*grown = test_max_window;
	return c;
}

static void check_tail_loss(uint64 wait_ms)
{
	struct test_conn c = connect_with_rtt();
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send tail packet");

	size_t const before = test_sent_count;
	uint16 const tail = test_seq_of(test_sent);
	test_now_ms += wait_ms;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == tail,
		"recover the tail after %llu ms", (unsigned long long)wait_ms);

	test_now_ms += RTT_MS;
	test_conn_ack(&c, tail);
	test_now_ms += 300;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before + 1, "ACK stops retransmission");
	utp_destroy(c.ctx);
}

static void check_selective_ack(void)
{
	struct test_conn c = connect_with_rtt();
	uint16 const ack = test_seq_of(test_sent);
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send first packet");
	uint16 const missing = test_seq_of(test_sent);
	test_now_ms += 10; // More than a quarter RTT.
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send later packet");
	uint16 const received = test_seq_of(test_sent);
	test_expect(received == (uint16)(ack + 2), "later DATA is the first SACK bit");

	size_t const before = test_sent_count;
	test_now_ms += RTT_MS;
	test_conn_sack(&c, ack, 1);
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == missing,
		"SACK of one later packet triggers time-based recovery");
	utp_destroy(c.ctx);
}

static void check_spurious_timeout(int repeat_sack)
{
	struct test_conn c = connect_with_rtt();
	if (repeat_sack) {
		// Grow past three packets before leaving a gap and SACKing the tail.
		grow_window(&c);
	}
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send first packet");
	uint16 const first = test_seq_of(test_sent);
	uint64 const first_sent_ms = test_now_ms;
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send second packet");

	uint16 const prior_ack = (uint16)(first - 1);
	uint32 const sack = test_sack_bit(prior_ack, (uint16)(first + 2));
	if (repeat_sack) {
		test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send third packet");
		test_now_ms += RTT_MS;
		test_conn_sack(&c, prior_ack, sack);
	}

	size_t const before = test_sent_count;
	test_now_ms += 300;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == first,
		"tail loss probe resends the first packet");
	test_now_ms += 300;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before + 2 && test_seq_of(test_sent) == first,
		"timeout retransmits the first packet");
	if (repeat_sack)
		test_conn_sack(&c, prior_ack, sack);

	test_now_ms += 1;
	// A delay spike: the original arrived just now. The peer's reply_micro is its delay since we
	// sent it, so the ACK echoes a copy sent before the probe.
	struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	ack.ack_nr = first;
	ack.reply_micro = (uint32)((test_now_ms - first_sent_ms) * 1000);
	test_receive_pkt(c.ctx, c.peer, &ack);
	test_expect(test_sent_count == before + 2,
		"ACK of the original packet leaves the second one in flight");
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE &&
		test_sent_count == before + 3 && test_seq_of(test_sent) == (uint16)(first + 2 + repeat_sack),
		"restored window sends new DATA without resending the second packet");
	utp_destroy(c.ctx);
}

// A tail loss probe, then the timeout, resend the first packet. An ACK just after the timeout's
// resend comes a round trip after the probe's: it answers the probe, the original was lost, and the
// window stays cut.
static void check_probe_then_timeout(void)
{
	long grown;
	struct test_conn c = connect_grown(&grown);
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send first packet");
	uint16 const first = test_seq_of(test_sent);
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send second packet");

	size_t const before = test_sent_count;
	test_now_ms += 100;
	utp_check_timeouts(c.ctx);
	uint64 const probe_sent_ms = test_now_ms;
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == first,
		"tail loss probe resends the first packet");
	test_now_ms += 300; // The probe restarted the 250 ms timeout.
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before + 2 && test_seq_of(test_sent) == first,
		"timeout resends the first packet");

	test_now_ms += 1; // Soon after the timeout's resend, but a round trip after the probe.
	// The probe arrived just now: the peer's reply_micro is its delay since we sent it.
	struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	ack.ack_nr = first;
	ack.reply_micro = (uint32)((test_now_ms - probe_sent_ms) * 1000);
	test_receive_pkt(c.ctx, c.peer, &ack);
	// The timeout left one packet, and slow start doubles that on this ACK. grow_window() sends
	// one packet per round trip, so slow start, which grows only while half the window is in
	// flight, left it at a few packets. An undo would restore exactly that.
	test_expect(test_max_window > 0 && test_max_window < grown,
		"the ACK of the probe keeps the timeout: window %ld, %ld before", test_max_window, grown);
	utp_destroy(c.ctx);
}

// How many packets fill the window after `idle_ms` without an ACK, nothing in flight.
static size_t fill_after_idle(uint64 idle_ms)
{
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, RTT_MS, 1000);
	// Slow start doubles the window each round. After four it still fits in one test_conn_fill()
	// write (64 KiB, 45 packets), so all of it is ACKed and a decay shows in the fill.
	test_conn_grow(&c, 4);
	test_now_ms += idle_ms;
	utp_check_timeouts(c.ctx);
	uint16 first;
	size_t const n = test_conn_fill(&c, &first);
	utp_destroy(c.ctx);
	return n;
}

static void check_idle_decay(void)
{
	size_t const busy = fill_after_idle(0);
	size_t const pause = fill_after_idle(300);
	size_t const idle = fill_after_idle(1100);
	test_expect(pause == busy, "a 300 ms pause keeps the window: %zu packets, %zu before", pause, busy);
	test_expect(idle < busy, "1.1 s idle shrinks the window: %zu packets, %zu before", idle, busy);
}

// GSO sends a burst as one datagram, so the link loses it whole. Of the packets in flight, the
// receiver gets only a tail past its 32-bit selective ACK. The ACK for the timeout's resend comes
// back sooner than the round trips measured while the window was full, as on a host's loopback,
// but its timestamps show it answers the resend: the loss is real, so each ACK resends the next
// lost packet.
static void check_lost_burst(void)
{
	enum { LOST = 64 }; // a GSO batch
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, RTT_MS, 1000);
	test_conn_grow(&c, 40);
	size_t const before_fill = test_sent_count;
	while (utp_write(c.s, test_data, sizeof test_data) == (ssize_t)sizeof test_data) {}
	test_expect(test_sent_count - before_fill > LOST, "fill the window past the lost burst");

	size_t const before_timeout = test_sent_count;
	test_now_ms += 500;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before_timeout + 1, "tail loss probe resends the oldest packet");
	test_now_ms += 300;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before_timeout + 2, "timeout resends the oldest packet");
	uint16 const first = test_seq_of(test_sent);
	size_t const after_timeout = test_sent_count;

	for (uint16 i = 0; i < 4; ++i) {
		size_t const before = test_sent_count;
		test_now_ms += 1;
		// the receiver holds packets past the selective ACK, so it sends one, all zeros
		struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
		p.ack_nr = (uint16)(first + i);
		p.sack_len = 4;
		test_receive_pkt(c.ctx, c.peer, &p);
		// The next packet goes out again by this ACK at the latest. Slow start can open the window
		// for flush_packets() to resend it on an earlier ACK, and then the fast timeout-retry
		// skips it (#19).
		uint16 const next = (uint16)(first + i + 1);
		int resent = 0;
		for (size_t n = after_timeout; n < test_sent_count; ++n)
			if (test_seq_of(test_sent_nth(n)->head) == next) resent = 1;
		test_expect(test_sent_count > before && resent, "ACK %u of the burst resends the next packet", (unsigned)i);
	}
	utp_destroy(c.ctx);
}

// A grown window, all of it lost: the tail loss probe resends the oldest packet. Returns its
// seq_nr, at the probe. lost_window_size holds how many packets the window held.
static size_t lost_window_size;
static uint16 lose_window(struct test_conn *c)
{
	*c = test_connected(&test_ipv4, UDP_MTU, RTT_MS, 0x9000);
	test_conn_grow(c, 4);
	// Slow start doubles the window each round: four leave it at 48 packets, so the window limits
	// the flight. The halved window after the loss holds only part of it, and once a selective ACK
	// of 28 packets drains it, it has room for the packets that ACK reports lost.
	uint16 first, second;
	size_t const n = test_conn_fill(c, &first) + test_conn_fill(c, &second);
	test_expect(n > 40, "fill a window of more than 40 packets (%zu)", n);
	lost_window_size = n;
	size_t const before = test_sent_count;
	test_now_ms += 100;
	utp_check_timeouts(c->ctx);
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_DATA,
		"tail loss probe resends the oldest packet");
	return test_seq_of(test_sent);
}

// The peer's packet `p` acks the probe of `first`. Returns how many DATA packets went out, and in
// `last` the offset from `first` of the latest one.
static size_t resends_after(struct test_conn *c, struct test_pkt *p, uint16 first, unsigned *last)
{
	size_t const before = test_sent_count;
	p->ack_nr = first;
	test_receive_pkt(c->ctx, c->peer, p);
	size_t n = 0;
	*last = 0;
	for (size_t i = before; i < test_sent_count; ++i) {
		const byte *h = test_sent_nth(i)->head;
		if (test_type_of(h) != TEST_ST_DATA) continue;
		++n;
		unsigned const off = (uint16)(test_seq_of(h) - first);
		if (off > *last) *last = off;
	}
	return n;
}

// Which packets an ACK reports on, after a lost window. RACK resends a packet sent before the
// probe only if the ACK says it did not arrive: the first at once, the rest, oldest first, as
// the halved window holds them.
static void check_reported(void)
{
	struct test_conn c;
	unsigned last;

	// An ST_STATE without a selective ACK, a round trip after the probe: nothing past it arrived.
	uint16 first = lose_window(&c);
	test_now_ms += RTT_MS;
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	size_t n = resends_after(&c, &p, first, &last);
	test_expect(n > 16 && n == last && n < lost_window_size, "plain STATE: resend the next packets "
		"within the halved window (%zu of %zu, up to +%u)", n, lost_window_size, last);
	utp_destroy(c.ctx);

	// DATA reports only on the packet after its ack_nr.
	first = lose_window(&c);
	test_now_ms += RTT_MS;
	p = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq);
	p.data = test_data;
	p.len = 10;
	n = resends_after(&c, &p, first, &last);
	test_expect(n == 1 && last == 1, "DATA: resend only the next packet (%zu, up to +%u)", n, last);
	utp_destroy(c.ctx);

	// Once the peer has sent its FIN, its ST_STATE leaves out the selective ACK.
	first = lose_window(&c);
	test_now_ms += RTT_MS;
	p = test_conn_pkt(&c, TEST_ST_FIN, c.peer_seq);
	test_receive_pkt(c.ctx, c.peer, &p);
	p = test_conn_pkt(&c, TEST_ST_STATE, (uint16)(c.peer_seq + 1));
	n = resends_after(&c, &p, first, &last);
	test_expect(n == 1 && last == 1, "STATE after the peer's FIN: resend only the next packet "
		"(%zu, up to +%u)", n, last);
	utp_destroy(c.ctx);

	// A selective ACK reports on 30 packets: +2 to +29 arrived, +1, +30 and +31 did not.
	first = lose_window(&c);
	test_now_ms += RTT_MS;
	p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.sack = (1u << 28) - 1;
	p.sack_len = 4;
	n = resends_after(&c, &p, first, &last);
	test_expect(n == 3 && last == 31, "SACK: resend +1, +30, +31, none past (%zu, up to +%u)", n, last);
	utp_destroy(c.ctx);
}

// An ACK sooner than a round trip after the probe: its timestamps tell which copy it answers.
static void check_soon_ack(void)
{
	struct test_conn c;
	unsigned last;

	// It echoes the probe: the original was lost, and so were the packets sent with it.
	uint16 first = lose_window(&c);
	uint64 const probe_ms = test_now_ms;
	test_now_ms += 1;
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.reply_micro = (uint32)((test_now_ms - probe_ms) * 1000);
	size_t n = resends_after(&c, &p, first, &last);
	test_expect(n > 16 && n == last && n < lost_window_size, "ACK 1 ms after the probe, echoing it: "
		"resend the lost packets the halved window holds (%zu of %zu)", n, lost_window_size);
	utp_destroy(c.ctx);

	// It echoes the original, sent 100 ms before the probe: nothing is known lost.
	first = lose_window(&c);
	test_now_ms += 1;
	p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.reply_micro = 101 * 1000;
	n = resends_after(&c, &p, first, &last);
	test_expect(n == 0, "ACK 1 ms after the probe, echoing the original: resend none (%zu)", n);
	utp_destroy(c.ctx);
}

// One packet in flight, lost, and resent by the tail loss probe: no other packet shows the loss,
// so the probe's ACK has to cut the window. An ACK of the original leaves it.
static void check_probe_repair(int lost)
{
	long grown;
	struct test_conn c = connect_grown(&grown);
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send the tail packet");
	uint16 const tail = test_seq_of(test_sent);
	uint64 const sent_ms = test_now_ms;
	test_now_ms += 100;
	utp_check_timeouts(c.ctx);
	test_expect(test_seq_of(test_sent) == tail, "tail loss probe resends the tail packet");

	// Either way the ACK comes a round trip after the probe: when only the ACK was lost, the
	// duplicate's ACK echoes the original.
	test_now_ms += RTT_MS;
	struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	ack.ack_nr = tail;
	ack.reply_micro = lost ? 1000 : (uint32)((test_now_ms - sent_ms) * 1000);
	test_receive_pkt(c.ctx, c.peer, &ack);
	// libutp logs the window before it handles the acks: read it from the next ACK.
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send a packet after the probe");
	test_now_ms += RTT_MS;
	test_conn_ack(&c, test_seq_of(test_sent));
	if (lost)
		test_expect(test_max_window < grown * 3 / 4, "the probe repaired a loss: window %ld, %ld before",
			test_max_window, grown);
	else
		test_expect(test_max_window >= grown, "the original arrived: window %ld, %ld before",
			test_max_window, grown);
	utp_destroy(c.ctx);
}

// A 150 ms path: once the RTT settles, the timeout is its 250 ms floor, sooner than two round
// trips. The tail loss probe goes when the timeout would, in its place, and leaves the window.
static void check_long_path_probe(void)
{
	enum { LONG_RTT = 150 };
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, LONG_RTT, 0x9000);
	for (int i = 0; i < 8; ++i) {
		uint16 first;
		(void)test_conn_fill(&c, &first);
		test_now_ms += LONG_RTT;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	long const grown = test_max_window;
	// The last ACK opened the window past the rest of the last write, which went out then: the
	// oldest packet in flight is the one after that ACK.
	uint16 const oldest = (uint16)(c.peer_ack + 1);
	uint16 first;
	(void)test_conn_fill(&c, &first);
	size_t const before = test_sent_count;
	while (test_sent_count == before && test_now_ms < 5000) {
		test_now_ms += 100;
		utp_check_timeouts(c.ctx);
	}
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == oldest,
		"long path: the probe resends the oldest packet");
	test_expect(test_max_window == grown, "long path: the probe leaves the window (%ld, %ld before)",
		test_max_window, grown);
	utp_destroy(c.ctx);
}

int main(void)
{
	check_tail_loss(100); // Tail-loss probe after two 20 ms RTTs.
	check_tail_loss(300); // No check before the timeout: the probe goes in its place.
	check_selective_ack();
	check_spurious_timeout(0);
	check_spurious_timeout(1);
	check_probe_then_timeout();
	check_idle_decay();
	check_lost_burst();
	check_reported();
	check_soon_ack();
	check_probe_repair(1);
	check_probe_repair(0);
	check_long_path_probe();
	return test_result();
}
