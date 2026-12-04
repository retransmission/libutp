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
static struct test_conn full_window(const struct test_peer *peer, uint16 *first, long *window)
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
	uint16 first;
	long before;
	struct test_conn c = full_window(peer, &first, &before);
	test_now_ms += 10;
	test_conn_sack(&c, (uint16)(first - 1), 0x7);
	utp_socket_stats const *st = utp_get_stats(c.s);
	// the SACK's ACK grows the window by at most 3000 bytes before the cut
	test_expect(st->loss_cuts == 1 && st->loss_cut_bytes >= (uint64)before / 2
		&& st->loss_cut_bytes <= (uint64)(before + 3000) / 2 + 1 && st->delay_cut_bytes == 0,
		"loss %s: %u cuts, %llu bytes, %llu for delay (want 1, half of %ld, 0)", peer->name, st->loss_cuts,
		(unsigned long long)st->loss_cut_bytes, (unsigned long long)st->delay_cut_bytes, before);
	utp_destroy(c.ctx);
}

// A timeout with data in flight: one cut, to one packet's payload.
static void check_timeout(const struct test_peer *peer)
{
	uint16 first;
	long before;
	struct test_conn c = full_window(peer, &first, &before);
	test_now_ms += 5000;
	utp_check_timeouts(c.ctx);
	utp_socket_stats const *st = utp_get_stats(c.s);
	test_expect(st->loss_cuts == 1 && st->loss_cut_bytes == (uint64)(before - PAYLOAD),
		"timeout %s: %u cuts, %llu bytes (want 1, %ld)", peer->name, st->loss_cuts,
		(unsigned long long)st->loss_cut_bytes, before - PAYLOAD);
	utp_destroy(c.ctx);
}

// Below the target nothing is cut; 150 ms over a 1 ms base delay, every
// drop of the window is counted, and nothing as a loss.
static void check_delay(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	for (int i = 0; i < 5; i++) (void)test_conn_round_trip(&c, 10, 1000);
	utp_socket_stats const *st = utp_get_stats(c.s);
	test_expect(st->delay_cut_bytes == 0, "delay %s: below target, %llu bytes cut (want 0)", peer->name,
		(unsigned long long)st->delay_cut_bytes);

	uint64 drops = 0;
	long w = test_max_window;
	for (int i = 0; i < 6; i++) {
		(void)test_conn_round_trip(&c, 300, 151000);
		if (test_max_window < w) drops += (uint64)(w - test_max_window);
		w = test_max_window;
	}
	st = utp_get_stats(c.s);
	test_expect(drops > 0 && st->delay_cut_bytes == drops && st->loss_cuts == 0,
		"delay %s: over target, %llu bytes cut, %u loss cuts (want %llu, 0)", peer->name,
		(unsigned long long)st->delay_cut_bytes, st->loss_cuts, (unsigned long long)drops);
	utp_destroy(c.ctx);
}

static void check_all(const struct test_peer *peer)
{
	check_loss(peer);
	check_timeout(peer);
	check_delay(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
