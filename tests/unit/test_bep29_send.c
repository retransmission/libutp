/*
 * libutp as the sender of BEP 29 DATA: an ack_nr acks every packet up to it;
 * a selective ACK acks packets past it, and three of them past an unacked
 * packet resend it at once, as do three duplicate ACKs; an unacked packet is resent after the timeout,
 * rtt + 4 * rtt_var (at least 1 s; BEP 29 says 500 ms), which doubles on each
 * resend until the fourth fails the connection.
 *
 * A UDP MTU of 576 is also the MTU search's floor: every packet carries 556
 * bytes, and none is an MTU probe.
 */
#include "utp_test.h"

enum { MTU = 576, PAYLOAD = MTU - TEST_HEADER };

// libutp resends on a selective ACK only once its fast_resend_seq_nr has
// caught up with the acks. utp_connect() leaves it at 1 and draws seq_nr at
// random; from a seq_nr of 0x8001 it never catches up before seq_nr wraps.
// BEP 29 starts seq_nr at 1.
enum { SYN_SEQ = 0x1001 };

// Step the clock in 500 ms ticks of utp_check_timeouts() until a packet is
// sent or `limit_ms` passes; returns the time it was sent, or 0.
static uint64 next_resend(utp_context *ctx, uint64 limit_ms)
{
	size_t const before = test_sent_count;
	uint64 const end = test_now_ms + limit_ms;
	while (test_now_ms < end) {
		test_now_ms += 500;
		utp_check_timeouts(ctx);
		if (test_sent_count != before) return test_now_ms;
	}
	return 0;
}

static void check_cumulative_ack(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	test_conn_grow(&c, 3);
	uint16 first;
	size_t const n = test_conn_fill(&c, &first);
	test_expect(n >= 6, "cumulative %s: %zu packets in flight", peer->name, n);
	int const writable = test_on_writable;
	test_conn_ack(&c, (uint16)(first + 1));
	test_expect(test_on_writable == writable + 1, "cumulative %s: acking two makes room to write", peer->name);
	test_conn_ack(&c, (uint16)(first + n - 1));
	test_expect(next_resend(c.ctx, 5000) == 0, "cumulative %s: nothing left to resend", peer->name);
	utp_destroy(c.ctx);
}

// The peer is missing `first`, and has the `sacked` packets after it; the
// oldest it is still missing after `first` is `oldest`.
static void check_sack(const struct test_peer *peer, uint32 sacked, int resend, int oldest_after)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	test_conn_grow(&c, 3);
	uint16 first;
	size_t const n = test_conn_fill(&c, &first);
	size_t const before = test_sent_count;
	// bit i is first + 1 + i (ack_nr + 2 + i)
	test_conn_sack(&c, (uint16)(first - 1), sacked);
	int const resent = test_sent_count == before + 1 && test_seq_of(test_sent) == first;
	test_expect(resent == resend && test_sent_count == before + (size_t)resend,
		"sack %s: 0x%x after the gap: %s (%zu sent)", peer->name, (unsigned)sacked,
		resend ? "resent at once" : "not resent", test_sent_count - before);
	if (!resend) {
		utp_destroy(c.ctx);
		return;
	}
	// once `first` arrives, the next unacked packet is the oldest; those the
	// selective ACK acked are never resent
	test_now_ms += 10;
	test_conn_ack(&c, first);
	uint16 const oldest = (uint16)(first + oldest_after);
	uint64 const at = next_resend(c.ctx, 5000);
	test_expect(at != 0 && test_seq_of(test_sent) == oldest,
		"sack %s: 0x%x: timeout resends %u, past the selectively acked (resent %u, %zu in flight)", peer->name,
		(unsigned)sacked, oldest, test_seq_of(test_sent), n);
	utp_destroy(c.ctx);
}

// The peer acks up to `first - 1` three more times: the third duplicate ACK
// resends `first` once and shrinks the window. With `sack_third`, the third
// also selectively acks the three packets after `first`.
static void check_dup_ack(const struct test_peer *peer, int sack_third)
{
	const char *const what = sack_third ? "dup ack, sack on the third" : "dup ack";
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	test_conn_grow(&c, 3);
	long const grown = test_max_window;
	uint16 first;
	size_t const n = test_conn_fill(&c, &first);
	size_t const before = test_sent_count;
	uint16 const ack = (uint16)(first - 1);
	test_conn_ack(&c, ack);
	test_conn_ack(&c, ack);
	test_expect(test_sent_count == before, "%s %s: two duplicate ACKs resend nothing (%zu sent)", what,
		peer->name, test_sent_count - before);
	test_conn_sack(&c, ack, sack_third ? 0x7 : 0);
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == first,
		"%s %s: the third resends %u (%zu sent, last %u)", what, peer->name, first,
		test_sent_count - before, test_seq_of(test_sent));
	test_conn_ack(&c, ack);
	test_expect(test_sent_count == before + 1, "%s %s: the fourth resends nothing more (%zu sent)", what,
		peer->name, test_sent_count - before);
	// halved, then grown by congestion control, which logs it on this ACK
	test_now_ms += 10;
	test_conn_ack(&c, (uint16)(first + n - 1));
	test_expect(test_max_window > 0 && test_max_window < grown,
		"%s %s: max_window %ld after the loss, %ld before", what, peer->name, test_max_window, grown);
	utp_destroy(c.ctx);
}

// A selective ACK may be longer than 32 bits: 8 bytes reach 33 to 35 past
// the gap. Every packet with three acked after it is lost; libutp resends at
// most 4 per selective ACK, oldest first.
static void check_sack_64(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	test_conn_grow(&c, 8);
	uint16 first;
	size_t const n = test_conn_fill(&c, &first);
	size_t const before = test_sent_count;
	c.peer_ack = (uint16)(first - 1);
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.sack = (uint64)0x7 << 32;
	p.sack_len = 8;
	test_receive_pkt(c.ctx, c.peer, &p);
	int oldest_first = 1;
	for (size_t i = 0; i < 4; i++)
		if (test_seq_of(test_sent_nth(before + i)->head) != (uint16)(first + i)) oldest_first = 0;
	test_expect(n >= 36 && test_sent_count == before + 4 && oldest_first,
		"sack 64 %s: bits 32 to 34 resend %u to %u (%zu in flight, %zu sent)", peer->name, first,
		(uint16)(first + 3), n, test_sent_count - before);
	utp_destroy(c.ctx);
}

// The timeout is at least 1 s and doubles on each resend; the fourth resend
// that times out fails the connection.
static void check_timeout_backoff(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	(void)utp_write(c.s, test_data, 100);
	uint16 const seq = test_seq_of(test_sent);
	static const uint64 want[] = { 2000, 4000, 8000, 16000 };
	for (size_t i = 0; i < sizeof want / sizeof want[0]; i++) {
		uint64 const at = next_resend(c.ctx, 20000);
		test_expect(at == want[i] && test_seq_of(test_sent) == seq, "backoff %s: resend %zu at %u ms (want %u)",
			peer->name, i + 1, (unsigned)at, (unsigned)want[i]);
	}
	while (test_error < 0 && test_now_ms < 40000) {
		test_now_ms += 500;
		utp_check_timeouts(c.ctx);
	}
	test_expect(test_error == UTP_ETIMEDOUT && test_now_ms == 32000, "backoff %s: UTP_ETIMEDOUT at %u ms",
		peer->name, (unsigned)test_now_ms);
	utp_destroy(c.ctx);
}

// A first RTT of 400 ms gives rtt_var 200 ms and a timeout of 1200 ms.
static void check_timeout_from_rtt(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 400, SYN_SEQ);
	uint64 const sent = test_now_ms;
	(void)utp_write(c.s, test_data, 100);
	uint64 const at = next_resend(c.ctx, 5000);
	// the ticks are 500 ms apart: 1500 ms is the first after 1200 ms
	test_expect(at - sent == 1500, "rto %s: resent %u ms after sending (want 1500)", peer->name,
		(unsigned)(at - sent));
	utp_destroy(c.ctx);
}

// A timeout shrinks the window to one packet, so one packet is resent.
static void check_timeout_window(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	test_conn_grow(&c, 3);
	uint16 first;
	size_t const n = test_conn_fill(&c, &first);
	size_t const before = test_sent_count;
	(void)next_resend(c.ctx, 5000);
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == first,
		"timeout window %s: only the oldest of %zu is resent (%zu sent)", peer->name, n, test_sent_count - before);
	test_expect(test_max_window == PAYLOAD, "timeout window %s: max_window %ld (want %d)", peer->name,
		test_max_window, PAYLOAD);
	utp_destroy(c.ctx);
}

// The packets in flight run from 0xfffx past 0: acks and resends wrap too.
static void check_wrap(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, 0xffe8);
	test_conn_grow(&c, 3);
	uint16 first;
	size_t const n = test_conn_fill(&c, &first);
	uint16 const last = (uint16)(first + n - 1);
	test_expect(last < first, "wrap %s: %zu in flight, %u to %u", peer->name, n, first, last);
	test_conn_ack(&c, (uint16)(last - 2));
	uint64 const at = next_resend(c.ctx, 5000);
	test_expect(at != 0 && test_seq_of(test_sent) == (uint16)(last - 1),
		"wrap %s: acked to %u, the timeout resends %u (resent %u)", peer->name, (uint16)(last - 2),
		(uint16)(last - 1), test_seq_of(test_sent));
	test_now_ms += 10;
	test_conn_ack(&c, last);
	test_expect(next_resend(c.ctx, 5000) == 0, "wrap %s: all acked, nothing resent", peer->name);
	utp_destroy(c.ctx);
}

static void check_all(const struct test_peer *peer)
{
	check_cumulative_ack(peer);
	check_sack(peer, 0x7, 1, 4);
	check_sack(peer, 0x3, 0, 0);
	check_sack(peer, 0x15, 1, 2); // three, not in a row
	check_sack_64(peer);
	check_dup_ack(peer, 0);
	check_dup_ack(peer, 1);
	check_timeout_backoff(peer);
	check_timeout_from_rtt(peer);
	check_timeout_window(peer);
	check_wrap(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
