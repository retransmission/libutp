/*
 * A timeout marks the flight for resending and cuts the window to one packet.
 * Only the selective ACK that shows a loss resends at once. After it, copies and
 * later selective ACKs leave the marked packets to go out as the window opens, or
 * one at a time when nothing is in flight. BEP 29: "A socket may only send a
 * packet if cur_window + packet_size is less than or equal to min(max_window,
 * wnd_size)".
 */
#include "utp_test.h"

enum { UDP_MTU = 576, DATA_SIZE = UDP_MTU - TEST_HEADER, RTT_MS = 20 };
enum { FLIGHT = 28, LOST = 21, LATE = 4, COPIES = 5 };
enum { MAX_RESENDS_PER_SACK = 4 }; // selective_ack() in utp_ack.cpp

// A flight of packets, and which of them the peer holds.
struct flight {
	struct test_conn c;
	uint16_t first; // seq_nr of the oldest
	uint64_t sent_ms;
	int held[FLIGHT];
};

// Sends the flight. The first LOST packets of it are lost.
static struct flight send_flight(void)
{
	struct flight f = { .c = test_connected(&test_ipv4, UDP_MTU, RTT_MS, 0x9000) };
	test_conn_grow(&f.c, 5);
	f.sent_ms = test_now_ms;
	size_t const before = test_sent_count;
	test_expect(utp_write(f.c.s, test_data, FLIGHT * DATA_SIZE) == FLIGHT * DATA_SIZE
		&& test_sent_count == before + FLIGHT, "send %d packets", (int)FLIGHT);
	f.first = test_seq_of(test_sent_nth(before)->head);
	for (int i = LOST; i < FLIGHT; i++) f.held[i] = 1;
	return f;
}

// The oldest packet the peer lacks, counted from the first of the flight; FLIGHT if none.
static int first_missing(const struct flight *f)
{
	int i = 0;
	while (i < FLIGHT && f->held[i]) i++;
	return i;
}

// The peer acks what it holds, and echoes a packet sent at `echo_ms`. Returns how many packets the
// ACK sends.
static size_t receive_ack(struct flight *f, uint64_t echo_ms)
{
	int const missing = first_missing(f);
	struct test_pkt p = test_conn_pkt(&f->c, TEST_ST_STATE, f->c.peer_seq);
	p.ack_nr = (uint16_t)(f->first + missing - 1);
	for (int i = missing + 1; i < FLIGHT; i++)
		if (f->held[i]) p.sack |= test_sack_bit(p.ack_nr, (uint16_t)(f->first + i));
	p.sack_len = p.sack != 0 ? 4 : 0;
	// test_pkt() sets the peer's clock 1 ms ahead
	p.reply_micro = (uint32_t)((test_now_ms + 1 - echo_ms) * 1000);
	size_t const before = test_sent_count;
	test_receive_pkt(f->c.ctx, f->c.peer, &p);
	return test_sent_count - before;
}

// COPIES of the selective ACK of the original flight.
static size_t receive_copies(struct flight *f)
{
	size_t sent = 0;
	for (int i = 0; i < COPIES; i++) {
		test_now_ms += 1;
		sent += receive_ack(f, f->sent_ms);
	}
	return sent;
}

// The oldest packet times out. Unless the socket is closed, a tail loss probe resends it first.
static void time_out(const struct flight *f, int closed)
{
	for (int probe = closed ? 0 : 1; probe >= 0; probe--) {
		size_t const before = test_sent_count;
		test_now_ms += 300;
		utp_check_timeouts(f->c.ctx);
		test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == f->first,
			"the %s resends the oldest packet", probe ? "tail loss probe" : "timeout");
	}
	test_expect(test_timeouts == 1, "one timeout (%zu)", test_timeouts);
}

// Every packet sent from number `next` on arrives, and the peer acks each, until it holds the
// whole flight. Returns the most packets that one of these ACKs sent.
static size_t check_recovery(struct flight *f, size_t next)
{
	size_t const timeouts = test_timeouts;
	size_t most = 0;
	while (next < test_sent_count && first_missing(f) < FLIGHT) {
		test_now_ms += RTT_MS;
		utp_check_timeouts(f->c.ctx);
		for (size_t const end = test_sent_count; next < end; next++) {
			uint16_t const i = (uint16_t)(test_seq_of(test_sent_nth(next)->head) - f->first);
			if (i < FLIGHT) f->held[i] = 1;
			size_t const sent = receive_ack(f, test_now_ms - RTT_MS);
			if (sent > most) most = sent;
		}
	}
	test_expect(first_missing(f) == FLIGHT, "the peer gets the first %d of %d packets",
		first_missing(f), (int)FLIGHT);
	test_expect(test_timeouts == timeouts, "no further timeout (%zu, %zu before)",
		test_timeouts, timeouts);
	return most;
}

// The selective ACK comes before the timeout, and copies of it after.
static void check_sack_before_timeout(void)
{
	struct flight f = send_flight();
	test_now_ms += RTT_MS;
	size_t sent = receive_ack(&f, f.sent_ms);
	test_expect(sent == MAX_RESENDS_PER_SACK, "the selective ACK resends %zu packets", sent);
	time_out(&f, 0);
	size_t const timeout_resend = test_sent_count - 1;

	sent = receive_copies(&f);
	test_expect(sent == 0, "its copies after the timeout resend nothing (%zu packets)", sent);
	(void)check_recovery(&f, timeout_resend);
	utp_destroy(f.c.ctx);
}

// The first selective ACK comes after the timeout. It shows the losses; its copies do not.
static void check_sack_after_timeout(void)
{
	struct flight f = send_flight();
	time_out(&f, 0);
	size_t const timeout_resend = test_sent_count - 1;

	size_t sent = receive_ack(&f, f.sent_ms);
	test_expect(sent == MAX_RESENDS_PER_SACK,
		"the first selective ACK, after the timeout, resends %zu packets", sent);
	sent = receive_copies(&f);
	test_expect(sent == 0, "its copies resend nothing (%zu packets)", sent);
	(void)check_recovery(&f, timeout_resend);
	utp_destroy(f.c.ctx);
}

// The selective ACK before the timeout shows the losses. After the timeout, the ACKs of the last
// LATE packets come one by one: each reports a new packet, but no new loss.
static void check_late_sacks(void)
{
	struct flight f = send_flight();
	for (int i = FLIGHT - LATE; i < FLIGHT; i++) f.held[i] = 0;
	test_now_ms += RTT_MS;
	size_t const sent = receive_ack(&f, f.sent_ms);
	test_expect(sent == MAX_RESENDS_PER_SACK, "the selective ACK resends %zu packets", sent);
	time_out(&f, 0);
	size_t const timeout_resend = test_sent_count - 1;

	size_t resends = 0;
	for (int i = FLIGHT - LATE; i < FLIGHT; i++) {
		f.held[i] = 1;
		test_now_ms += 1;
		size_t const resent = receive_ack(&f, f.sent_ms);
		resends += resent;
		// What was sent since the timeout is in flight, and nothing else. The delay that the later
		// ACKs report shrinks the window below that: then they send nothing.
		long const in_flight = (long)(test_sent_count - timeout_resend) * DATA_SIZE;
		test_expect(resent == 0 || in_flight <= test_max_window,
			"late selective ACK of %d resends %zu packets: %ld bytes in flight of a window of %ld",
			i, resent, in_flight, test_max_window);
	}
	test_expect(resends > 0, "the late selective ACKs resend %zu packets", resends);
	(void)check_recovery(&f, timeout_resend);
	utp_destroy(f.c.ctx);
}

// The peer's window falls below one packet, so the lost packets never fit in it. They still go out,
// one at a time once nothing is in flight. With `fin`, the peer's FIN came first: then no timeout
// resends anything.
static void check_small_peer_window(int fin)
{
	struct flight f = send_flight();
	if (fin) {
		struct test_pkt p = test_conn_pkt(&f.c, TEST_ST_FIN, f.c.peer_seq++);
		p.ack_nr = (uint16_t)(f.first - 1);
		test_receive_pkt(f.c.ctx, f.c.peer, &p);
	}
	test_peer_window = DATA_SIZE - 1;
	test_now_ms += RTT_MS;
	size_t const next = test_sent_count;
	size_t const sent = receive_ack(&f, f.sent_ms);
	test_expect(sent == MAX_RESENDS_PER_SACK, "fin=%d: the selective ACK resends %zu packets",
		fin, sent);
	size_t const most = check_recovery(&f, next);
	// selective_ack()'s, and the one resend_lost_packets() sends at once
	test_expect(most <= MAX_RESENDS_PER_SACK + 1, "fin=%d: no ACK resends the rest in a burst (%zu)",
		fin, most);
	test_expect(test_error == -1, "fin=%d: no error (%d)", fin, test_error);
	utp_destroy(f.c.ctx);
}

// The timeout was a delay spike: the undo puts the packets it marked back in flight. The selective
// ACK before it showed them lost, so the next one resends them, with the same packets in its mask.
static void check_undo(void)
{
	struct flight f = send_flight();
	// No tail loss probe goes out: an undo needs exactly one resend before the timeout, and the
	// selective ACK makes it.
	utp_close(f.c.s);
	test_now_ms += RTT_MS;
	size_t sent = receive_ack(&f, f.sent_ms);
	test_expect(sent == MAX_RESENDS_PER_SACK, "the selective ACK resends %zu packets", sent);
	long const window = test_max_window;
	time_out(&f, 1);
	sent = receive_copies(&f);
	test_expect(sent == 0, "its copies after the timeout resend nothing (%zu packets)", sent);

	size_t const before = test_sent_count;
	test_now_ms += 1;
	f.held[0] = 1; // the original
	sent = receive_ack(&f, f.sent_ms);
	test_expect(test_max_window >= window, "the undo restores the window: %ld, %ld before",
		test_max_window, window);
	test_expect(sent == MAX_RESENDS_PER_SACK
		&& test_seq_of(test_sent_nth(before)->head) == (uint16_t)(f.first + MAX_RESENDS_PER_SACK),
		"after the undo, a selective ACK resends the next lost packets (%zu)", sent);
	utp_destroy(f.c.ctx);
}

int main(void)
{
	check_sack_before_timeout();
	check_sack_after_timeout();
	check_late_sacks();
	check_small_peer_window(0);
	check_small_peer_window(1);
	check_undo();
	return test_result();
}
