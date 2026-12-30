/*
 * utp_get_stats()'s window cuts: a loss halves the congestion window, a
 * timeout sets it to one packet, and a queuing delay over the target
 * shrinks it a little on each ACK. Each is counted apart. max_window is
 * read from libutp's log.
 */
#include "utp_test.h"

enum { MTU = 576, PAYLOAD = MTU - TEST_HEADER, SYN_SEQ = 0x1001 };

// A connection with a window grown over 8 round trips and full again;
// returns the seq_nr of its first packet in `first` and max_window in `window`.
static struct test_conn full_window(const struct test_peer *peer, uint16_t *first, long *window)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	test_conn_grow(&c, 8);
	(void)test_conn_fill(&c, first);
	*window = test_max_window;
	return c;
}

// A packet lost (three selectively acked past it): one cut, of half the window.
static void check_loss(const struct test_peer *peer)
{
	uint16_t first;
	long before;
	struct test_conn c = full_window(peer, &first, &before);
	test_now_ms += 10;
	test_conn_sack(&c, (uint16_t)(first - 1), 0x7);
	utp_socket_stats const *st = utp_get_stats(c.s);
	// the SACK's ACK grows the window by at most 3000 bytes before the cut
	test_expect(st->loss_cuts == 1 && st->loss_cut_bytes >= (uint64_t)before / 2
		&& st->loss_cut_bytes <= (uint64_t)(before + 3000) / 2 + 1 && st->delay_cut_bytes == 0,
		"loss %s: %u cuts, %llu bytes, %llu for delay (want 1, half of %ld, 0)", peer->name, st->loss_cuts,
		(unsigned long long)st->loss_cut_bytes, (unsigned long long)st->delay_cut_bytes, before);
	utp_destroy(c.ctx);
}

// A timeout with data in flight: one cut, to one packet's payload.
// The first timeout sends a tail loss probe; the second fires the RTO.
// `spurious`: then an ACK of the original first packet shows it was a delay
// spike: the window comes back, and the cut is not counted.
static void check_timeout(const struct test_peer *peer, int spurious)
{
	uint16_t first;
	long before;
	struct test_conn c = full_window(peer, &first, &before);
	uint64_t const sent_ms = test_now_ms;
	test_now_ms += 5000;
	utp_check_timeouts(c.ctx);
	test_now_ms += 5000;
	utp_check_timeouts(c.ctx);
	if (spurious) {
		test_now_ms += 1;
		struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
		ack.ack_nr = first;
		ack.reply_micro = (uint32_t)((test_now_ms - sent_ms) * 1000);
		test_receive_pkt(c.ctx, c.peer, &ack);
	}
	utp_socket_stats const *st = utp_get_stats(c.s);
	long const cut = spurious ? 0 : before - PAYLOAD;
	test_expect(st->loss_cuts == (uint32_t)(cut != 0) && st->loss_cut_bytes == (uint64_t)cut,
		"timeout %s%s: %u cuts, %llu bytes (want %d, %ld)", spurious ? "undone " : "", peer->name,
		st->loss_cuts, (unsigned long long)st->loss_cut_bytes, cut != 0, cut);
	utp_destroy(c.ctx);
}

// Below the target nothing is cut; 150 ms over a 1 ms base delay, every
// drop of the window is counted, and nothing as a loss.
static void check_delay(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	test_conn_grow(&c, 5);
	utp_socket_stats const *st = utp_get_stats(c.s);
	test_expect(st->delay_cut_bytes == 0, "delay %s: below target, %llu bytes cut (want 0)", peer->name,
		(unsigned long long)st->delay_cut_bytes);

	uint64_t drops = 0;
	long w = test_max_window;
	for (int i = 0; i < 6; i++) {
		(void)test_conn_round_trip(&c, 300, 151000);
		if (test_max_window < w) drops += (uint64_t)(w - test_max_window);
		w = test_max_window;
	}
	st = utp_get_stats(c.s);
	test_expect(drops > 0 && st->delay_cut_bytes == drops && st->loss_cuts == 0,
		"delay %s: over target, %llu bytes cut, %u loss cuts (want %llu, 0)", peer->name,
		(unsigned long long)st->delay_cut_bytes, st->loss_cuts, (unsigned long long)drops);
	utp_destroy(c.ctx);
}

// A lower UTP_SNDBUF takes the window down, which counts as neither.
static void check_lowered_sndbuf(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	test_conn_grow(&c, 6);
	long const sndbuf = test_max_window / 2;
	(void)utp_setsockopt(c.s, UTP_SNDBUF, (int)sndbuf);
	test_conn_grow(&c, 1);
	utp_socket_stats const *st = utp_get_stats(c.s);
	test_expect(test_max_window == sndbuf && st->delay_cut_bytes == 0 && st->loss_cuts == 0,
		"UTP_SNDBUF %s: %ld bytes, %llu cut for delay, %u loss cuts (want %ld, 0, 0)", peer->name,
		test_max_window, (unsigned long long)st->delay_cut_bytes, st->loss_cuts, sndbuf);
	utp_destroy(c.ctx);
}

static void check_all(const struct test_peer *peer)
{
	check_loss(peer);
	check_timeout(peer, 0);
	check_timeout(peer, 1);
	check_delay(peer);
	check_lowered_sndbuf(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
