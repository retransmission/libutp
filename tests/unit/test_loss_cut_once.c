/*
 * Losses in one window cut the congestion window once, as TCP's do (RFC 6675,
 * RFC 6582): a later loss of a packet sent before the cut, found more than
 * MAX_WINDOW_DECAY (100 ms) after it on a long path, answers the same congestion.
 * So does the loss of a resend that went out within a round trip of the cut: the
 * queue was still full. The loss of any other packet sent after the cut cuts again.
 * A timeout counts as the cut, and undoing a spurious timeout restores the
 * pre-timeout cut boundary. Losses after the delay shrank the window are in
 * test_shared_flight_decrease.c.
 */
#include "utp_test.h"

#include <string.h>

enum { SYN_SEQ = 0x2001 };

static size_t peer_payload(const struct test_peer *peer)
{
	return (size_t)test_family_floor(peer) - TEST_HEADER;
}

// A connection with a window grown over `rounds` round trips and full again;
// returns the seq_nr of its first packet in `first` and (if non-NULL) how many
// packets are in flight in `n`.
static struct test_conn grown_full_window(const struct test_peer *peer, int rounds, uint16 *first, size_t *n)
{
	struct test_conn c = test_connected(peer, (uint64)test_family_floor(peer), 0, SYN_SEQ);
	test_conn_grow(&c, rounds);
	size_t const sent = test_conn_fill(&c, first);
	if (n != NULL)
		*n = sent;
	return c;
}

// grown_full_window() after 2 rounds, checked to be 6..24 packets, and 10 ms later.
static struct test_conn checked_full_window(const struct test_peer *peer, uint16 *first, size_t *n)
{
	struct test_conn c = grown_full_window(peer, 2, first, n);
	test_expect(*n >= 6 && *n <= 24, "%s: %zu packets in flight (want 6..24)", peer->name, *n);
	test_now_ms += 10;
	return c;
}

static struct test_conn full_window(const struct test_peer *peer, uint16 *first, size_t *n)
{
	return grown_full_window(peer, 4, first, n);
}

// Write `n` full packets, all of which must go out; returns the seq_nr of the first.
static uint16 send_full(struct test_conn *c, size_t n)
{
	size_t const len = n * peer_payload(c->peer);
	size_t const before = test_sent_count;
	ssize_t const wrote = utp_write(c->s, test_data, len);
	test_expect(wrote == (ssize_t)len && test_sent_count == before + n, "%s: send %zu full packet(s)", c->peer->name, n);
	return (uint16)(test_seq_of(test_sent) - (n - 1));
}

// `wait_ms` later the timer (a tail loss probe or the timeout) resends `seq` and nothing else.
static void expect_timer_resend(const struct test_conn *c, uint64 wait_ms, uint16 seq, const char *what)
{
	size_t const before = test_sent_count;
	test_now_ms += wait_ms;
	utp_check_timeouts(c->ctx);
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == seq, "%s: %s resends %u",
		c->peer->name, what, seq);
}

// Receive `p` `n` times.
static void receive_times(const struct test_conn *c, const struct test_pkt *p, int n)
{
	for (int i = 0; i < n; i++)
		test_receive_pkt(c->ctx, c->peer, p);
}

// A STATE packet that acks up to `ack_nr` with a 4-byte selective ACK of `sack`, which may be 0.
static struct test_pkt sack_pkt(const struct test_conn *c, uint16 ack_nr, uint32 sack)
{
	struct test_pkt p = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	p.ack_nr = ack_nr;
	p.sack_len = 4;
	p.sack = sack;
	return p;
}

static void receive_empty_sacks(const struct test_conn *c, uint16 ack_nr, int n)
{
	struct test_pkt const p = sack_pkt(c, ack_nr, 0);
	receive_times(c, &p, n);
}

// How often `seq` went out since the first `before` packets sent.
static size_t times_sent_since(size_t before, uint16 seq)
{
	size_t n = 0;
	for (size_t i = before; i < test_sent_count; i++)
		n += test_seq_of(test_sent_nth(i)->head) == seq;
	return n;
}

// Establish an initial loss cut on a connection while leaving `pre_count` packets sent before that
// cut unacked in flight (sent 1 ms before the cut's resend, which RACK's reorder window, a quarter
// of the round trip, tolerates when the first four packets are ACKed).
static struct test_conn pre_cut_in_flight(const struct test_peer *peer, int rounds, size_t pre_count,
	uint16 *pre0, uint64 *pre_sent_ms)
{
	struct test_conn c = test_connected(peer, (uint64)test_family_floor(peer), 20, SYN_SEQ);
	test_conn_grow(&c, rounds);

	uint16 const c0 = send_full(&c, 4);
	test_now_ms += 19;
	if (pre_sent_ms != NULL)
		*pre_sent_ms = test_now_ms;
	*pre0 = send_full(&c, pre_count);

	test_now_ms += 1;
	test_conn_sack_lost(&c, c0);
	test_expect(utp_get_stats(c.s)->loss_cuts == 1, "%s: initial cut (%u cuts)",
		peer->name, utp_get_stats(c.s)->loss_cuts);

	test_now_ms += 20;
	test_conn_ack(&c, (uint16)(c0 + 3));
	return c;
}

// SACK every packet after `lost` through `last_sent` so only `lost`'s resend remains in flight,
// send one new packet past RACK's reorder window, and > MAX_WINDOW_DECAY later SACK that packet
// so RACK declares `lost`'s resend lost too. That cuts nothing: the resend went out with the cut.
static void lose_resend_via_rack(struct test_conn *c, const struct test_peer *peer, uint16 lost,
	uint16 last_sent)
{
	uint16 const before = (uint16)(lost - 1);
	uint32 rest = 0;
	for (uint16 s = (uint16)(lost + 1); s != (uint16)(last_sent + 1); s++)
		rest |= test_sack_bit(before, s);
	test_conn_sack(c, before, rest);

	test_now_ms += 20;
	uint16 const later = send_full(c, 1);
	test_expect(later == (uint16)(last_sent + 1), "%s: new packet follows last_sent", peer->name);

	test_now_ms += 150;
	utp_socket_stats const *st = utp_get_stats(c->s);
	size_t const rexmit = st->rexmit;
	uint32 const cuts = st->loss_cuts;
	uint64 const cut_bytes = st->loss_cut_bytes;
	test_conn_sack(c, before, test_sack_bit(before, later));
	test_expect(st->rexmit == rexmit + 1 && test_seq_of(test_sent) == lost,
		"%s: RACK resends lost resend of %u", peer->name, lost);
	test_expect(st->loss_cuts == cuts && st->loss_cut_bytes == cut_bytes,
		"%s: losing the resend cuts nothing (%u cuts, %u before)", peer->name, st->loss_cuts, cuts);
}

static void check(const struct test_peer *peer)
{
	uint16 first;
	size_t n;
	struct test_conn c = full_window(peer, &first, &n);
	test_expect(n >= 16, "%s: %zu packets in flight (want 16 or more)", peer->name, n);

	test_now_ms += 10;
	test_conn_sack_lost(&c, first);
	test_expect(utp_get_stats(c.s)->loss_cuts == 1, "%s: the first loss cuts the window (%u cuts)", peer->name,
		utp_get_stats(c.s)->loss_cuts);

	// a round trip of 150 ms: the peer reports a second hole in the same window
	test_now_ms += 150;
	size_t const before_second = test_sent_count;
	test_conn_sack_lost(&c, (uint16)(first + 10));
	test_expect(times_sent_since(before_second, (uint16)(first + 10)) == 1 && utp_get_stats(c.s)->loss_cuts == 1,
		"%s: a second loss in the same window is resent and keeps it (%u cuts)",
		peer->name, utp_get_stats(c.s)->loss_cuts);

	// the peer gets every packet of that window, and then a hole in the next one is a new loss
	test_now_ms += 150;
	test_conn_ack(&c, (uint16)(first + n - 1));
	uint16 next;
	size_t const sent = test_conn_fill(&c, &next);
	test_expect(sent >= 4 && next == (uint16)(first + n),
		"%s: %zu packets in the next window starting at %u", peer->name, sent, next);
	test_now_ms += 150;
	test_conn_sack_lost(&c, next);
	test_expect(utp_get_stats(c.s)->loss_cuts == 2, "%s: a loss in the next window cuts it (%u cuts)", peer->name,
		utp_get_stats(c.s)->loss_cuts);
	utp_destroy(c.ctx);
}

// A burst overflows the queue, which loses the first packets of a flight. It is still full when
// they are resent, and loses the first resend too: the window is halved once.
static void check_burst_and_resend_lost(const struct test_peer *peer)
{
	enum { LOST = 3 };
	uint16 first;
	size_t n;
	struct test_conn c = checked_full_window(peer, &first, &n);
	uint64 const window = (uint64)test_max_window;
	uint16 const before = (uint16)(first - 1), arrived = (uint16)(first + LOST);
	size_t const sent = test_sent_count;
	test_conn_sack(&c, before, 7 * test_sack_bit(before, arrived)); // that and the next two
	utp_socket_stats const *st = utp_get_stats(c.s);
	test_expect(test_sent_count == sent + LOST && times_sent_since(sent, first) == 1
		&& st->loss_cuts == 1,
		"%s: a selective ACK resends the %d lost packets and cuts once (%u cuts)",
		peer->name, (int)LOST, st->loss_cuts);

	lose_resend_via_rack(&c, peer, first, (uint16)(first + n - 1));
	test_expect(st->loss_cuts == 1 && st->loss_cut_bytes == window - window / 2,
		"%s: a burst and a resend lost take half of %llu bytes (%u cuts, %llu bytes)", peer->name,
		(unsigned long long)window, st->loss_cuts, (unsigned long long)st->loss_cut_bytes);
	utp_destroy(c.ctx);
}

// One incoming SACK resends pre-cut hole(s) before a post-cut hole triggers the cut, either within
// selective_ack() (via_rack == 0) or across selective_ack()'s 4-packet cap into
// resend_lost_packets() (via_rack == 1). It cuts once. The loss of a resend that it sent with the
// cut takes nothing, though the resend is above the new cut boundary.
static void check_mixed_sack_cuts_once(const struct test_peer *peer, int via_rack)
{
	size_t const pre_holes = via_rack ? 4 : 1;
	uint16 pre0;
	struct test_conn c = pre_cut_in_flight(peer, 4, pre_holes, &pre0, NULL);
	utp_socket_stats const *st = utp_get_stats(c.s);

	uint16 const post = send_full(&c, 1);
	test_now_ms += 20;
	send_full(&c, 3);

	test_now_ms += 150;
	uint16 const before = (uint16)(pre0 - 1);
	size_t const before_mix = test_sent_count;
	test_conn_sack(&c, before, test_sack_bit(before, (uint16)(post + 1))
		| test_sack_bit(before, (uint16)(post + 2)) | test_sack_bit(before, (uint16)(post + 3)));
	test_expect(test_sent_count == before_mix + pre_holes + 1 && st->loss_cuts == 2,
		"%s (via_rack=%d): mixed SACK resends pre-cut and post-cut holes and cuts once (%u cuts)",
		peer->name, via_rack, st->loss_cuts);

	// the last pre-cut hole: SACKs of three later resends would resend an earlier one at once
	lose_resend_via_rack(&c, peer, (uint16)(pre0 + pre_holes - 1), (uint16)(post + 3));
	utp_destroy(c.ctx);
}

struct writable_write {
	size_t payload;
	int wrote;
};

static void write_one_on_writable(utp_socket *s, int state)
{
	struct writable_write *w = (struct writable_write *)utp_get_userdata(s);
	if (state == UTP_STATE_WRITABLE && w != NULL && !w->wrote) {
		if (utp_write(s, test_data, w->payload) == (ssize_t)w->payload)
			w->wrote = 1;
	}
}

// Held-clock batching (utp_context_hold_time()): packet #1 in the batch ACKs data and triggers a
// send `p_new` at held timestamp T; packet #2 in the same batch (still at T) reports loss of an
// earlier packet, cutting the window and resending it at T. Later (> MAX_WINDOW_DECAY), losing
// `p_new`, sent before the cut with the timestamp of the resend, does not cut again.
static void check_held_clock_batch(const struct test_peer *peer)
{
	size_t const payload = peer_payload(peer);
	uint16 first;
	size_t n;
	struct test_conn c = checked_full_window(peer, &first, &n);
	test_expect(utp_context_hold_time(c.ctx) == 1, "%s: hold clock for batch", peer->name);

	// Packet #1 in the held batch: ACKs `first`, opens the window, and UTP_STATE_WRITABLE writes `p_new` at T.
	struct writable_write w = { payload, 0 };
	size_t const before_ack = test_sent_count;
	utp_set_userdata(c.s, &w);
	test_on_state = write_one_on_writable;
	test_conn_ack(&c, first);
	test_on_state = NULL;
	utp_set_userdata(c.s, NULL);
	uint16 const p_new = test_seq_of(test_sent);
	uint32 const p_new_tv_usec = test_be32(test_sent + 4);
	test_expect(w.wrote && test_sent_count == before_ack + 1 && p_new == (uint16)(first + n),
		"%s: held batch packet #1 sent p_new=%u", peer->name, p_new);

	// Advance the underlying test clock while held to confirm libutp uses the held timestamp T.
	test_now_ms += 5;

	// Packet #2 in the same held batch (still at T): SACK reports `first + 1` lost, cutting and resending at T.
	uint16 const lost1 = (uint16)(first + 1);
	size_t const before_cut = test_sent_count;
	test_conn_sack_lost(&c, lost1);
	test_expect(test_sent_count == before_cut + 1 && test_seq_of(test_sent) == lost1,
		"%s: held batch packet #2 resent %u", peer->name, lost1);
	uint32 const resend_tv_usec = test_be32(test_sent + 4);
	test_expect(resend_tv_usec == p_new_tv_usec,
		"%s: p_new and resend share held timestamp (%u vs %u)",
		peer->name, p_new_tv_usec, resend_tv_usec);

	utp_socket_stats const *st = utp_get_stats(c.s);
	test_expect(st->loss_cuts == 1, "%s: held batch cut once (%u cuts)", peer->name, st->loss_cuts);
	utp_context_clear_time(c.ctx);

	// ACK everything before `p_new` and send a few packets after it, so a SACK can report it lost.
	test_now_ms += 10;
	test_conn_ack(&c, (uint16)(p_new - 1));
	uint16 after;
	size_t const added = test_conn_fill(&c, &after);
	test_expect(added >= 4 && after == (uint16)(p_new + 1),
		"%s: sent %zu packets after p_new", peer->name, added);

	test_now_ms += 150;
	size_t const rexmit = st->rexmit;
	test_conn_sack_lost(&c, p_new);
	test_expect(st->rexmit == rexmit + 1 && test_seq_of(test_sent) == p_new,
		"%s: p_new is resent", peer->name);
	test_expect(st->loss_cuts == 1,
		"%s: p_new sent before cut in same held-clock tick does not cut again (%u cuts, want 1)",
		peer->name, st->loss_cuts);
	utp_destroy(c.ctx);
}

static size_t lost_lines; // "Packet <n> lost" lines count_lost() saw

static void count_lost(utp_callback_arguments *a)
{
	if (strstr((const char *)a->buf, "lost. Resending") != NULL) lost_lines++;
}

// A timeout sets the window to one packet. Once the ACK of its resend grows the window above the
// one-packet floor in slow start, a later SACK reporting holes among the unresent packets that
// timed out cuts nothing more: the timeout already answered their loss.
static void check_after_timeout(const struct test_peer *peer)
{
	uint16 first;
	struct test_conn c = full_window(peer, &first, NULL);
	// the first expiry sends a tail loss probe, the second is the timeout
	test_now_ms += 5000;
	utp_check_timeouts(c.ctx);
	test_now_ms += 5000;
	utp_check_timeouts(c.ctx);
	utp_socket_stats const *st = utp_get_stats(c.s);
	uint32 const cuts = st->loss_cuts;
	uint64 const cut_bytes = st->loss_cut_bytes;
	test_expect(cuts == 1, "%s: the timeout cuts the window (%u cuts)", peer->name, cuts);

	// ACK the timeout's resend first so post-RTO slow start grows max_window above one packet
	// (resending first + 1 and first + 2.., while later packets remain at their pre-RTO send_nr).
	test_now_ms += 20;
	test_conn_ack(&c, first);
	test_expect(test_max_window > (long)peer_payload(peer),
		"%s: slow start grows max_window above one packet (%ld)", peer->name, test_max_window);

	test_now_ms += 150;
	lost_lines = 0;
	test_log_hook = count_lost;
	uint16 const acked = (uint16)(first + 2);
	// On IPv4 first + 3..6 were already flushed after the timeout (send_nr > loss_cut_send_nr) while
	// first + 10..12 are still unresent from before the timeout (send_nr <= loss_cut_send_nr): pre-timeout
	// SACK bits must neither accuse first + 3..6 nor cut when selective_ack() resends first + 10..12.
	test_conn_sack(&c, acked, test_sack_bit(acked, (uint16)(first + 7))
		| test_sack_bit(acked, (uint16)(first + 8)) | test_sack_bit(acked, (uint16)(first + 9))
		| test_sack_bit(acked, (uint16)(first + 13)) | test_sack_bit(acked, (uint16)(first + 14))
		| test_sack_bit(acked, (uint16)(first + 15)));
	test_log_hook = NULL;
	test_expect(lost_lines >= 3, "%s: the selective ACK reports the holes lost (%zu)", peer->name, lost_lines);
	test_expect(st->loss_cuts == cuts && st->loss_cut_bytes == cut_bytes,
		"%s: holes in the timed-out window cut nothing more (%u cuts, %llu bytes; want %u, %llu)",
		peer->name, st->loss_cuts, (unsigned long long)st->loss_cut_bytes, cuts,
		(unsigned long long)cut_bytes);
	utp_destroy(c.ctx);
}

// Packets blindly flushed after a timeout without ever having been reported missing (including those
// in trailing zero padding bits of a pre-RTO SACK) keep last_send_reported_missing == false, so a
// later SACK echoing a post-flush timestamp cannot use pre-RTO copies of them to accuse an earlier
// post-RTO resend or cut again.
static void check_unreported_timeout_flush_ignores_post_flush_sack(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, (uint64)test_family_floor(peer), 20, SYN_SEQ);
	test_conn_grow(&c, 4);

	uint64 const t0_ms = test_now_ms;
	uint16 const p0 = send_full(&c, 8);
	uint16 const before = (uint16)(p0 - 1);
	expect_timer_resend(&c, 100, p0, "TLP");
	expect_timer_resend(&c, 300, p0, "timeout");
	utp_socket_stats const *st = utp_get_stats(c.s);
	test_expect(st->loss_cuts == 1, "%s: timeout cuts once (%u cuts)", peer->name, st->loss_cuts);

	// Delayed pre-RTO SACK {p1} (trailing zero bits on p2..p7) and then delayed pre-RTO ACK(p3)
	// open slow start and flush p4..p7 with last_send_reported_missing == false.
	test_now_ms += 1;
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.ack_nr = before;
	p.tv_usec = (uint32)((t0_ms + 1) * 1000);
	p.reply_micro = 1000;
	p.sack_len = 4;
	p.sack = test_sack_bit(before, (uint16)(p0 + 1));
	test_receive_pkt(c.ctx, c.peer, &p);

	test_now_ms += 1;
	p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.ack_nr = (uint16)(p0 + 3);
	p.tv_usec = (uint32)((t0_ms + 1) * 1000);
	p.reply_micro = 1000;
	test_receive_pkt(c.ctx, c.peer, &p);

	test_now_ms += 150;
	size_t const sent = test_sent_count;
	test_conn_sack_lost(&c, (uint16)(p0 + 4));
	test_expect(test_sent_count == sent && st->loss_cuts == 1,
		"%s: SACK of unreported timeout resends neither retransmits (%zu vs %zu) nor cuts (%u cuts)",
		peer->name, test_sent_count, sent, st->loss_cuts);
	utp_destroy(c.ctx);
}

// After a timeout the peer acks on ST_DATA, which reports on no packet past ack_nr + 1, so a burst
// goes out that the peer never reported missing. Three selective ACKs, each acking one more packet of
// the burst and echoing a packet sent since, show its first packet lost. With `old_echo` they answer
// copies sent before the timeout and show nothing.
static void check_loss_in_unreported_timeout_flush(const struct test_peer *peer, int old_echo)
{
	struct test_conn c = test_connected(peer, (uint64)test_family_floor(peer), 20, SYN_SEQ);
	test_conn_grow(&c, 4);
	uint32 const old_tv_usec = (uint32)((test_now_ms + 1) * 1000);
	uint16 const p0 = send_full(&c, 12);
	expect_timer_resend(&c, 100, p0, "TLP");
	expect_timer_resend(&c, 300, p0, "timeout");

	// ack the timeout's resend, then all that this ACK let out, which lets out the burst
	size_t burst = 0;
	for (int i = 0; i < 2; i++) {
		test_now_ms += 20;
		c.peer_ack = test_seq_of(test_sent);
		burst = test_sent_count;
		struct test_pkt p = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq++);
		p.data = test_data;
		p.len = 1;
		test_receive_pkt(c.ctx, c.peer, &p);
	}
	uint16 const lost = (uint16)(c.peer_ack + 1);
	test_expect(test_sent_count >= burst + 4 && test_seq_of(test_sent_nth(burst)->head) == lost,
		"%s: the ACK lets out 4 or more packets (%zu)", peer->name, test_sent_count - burst);

	test_now_ms += 20;
	size_t const sent = test_sent_count;
	uint32 sack = 0;
	for (int i = 1; i <= 3; i++) {
		test_expect(times_sent_since(sent, lost) == 0, "%s: no resend before the third selective ACK", peer->name);
		sack |= test_sack_bit(c.peer_ack, (uint16)(lost + i));
		struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
		p.sack = sack;
		p.sack_len = 4;
		if (old_echo)
			p.tv_usec = old_tv_usec;
		test_receive_pkt(c.ctx, c.peer, &p);
	}
	test_expect(times_sent_since(sent, lost) == (old_echo ? 0u : 1u), "%s: three selective ACKs (old_echo=%d) resend %u %zu time(s)",
		peer->name, old_echo, lost, times_sent_since(sent, lost));
	utp_destroy(c.ctx);
}

// When RACK cuts the window and leaves a lost packet queued for room, and flush_packets() sends
// that queued resend on a second pre-cut SACK (stamping send_nr > loss_cut_send_nr and clearing
// sacked_after), a third pre-cut SACK bit arriving > MAX_WINDOW_DECAY after the cut must not
// falsely retransmit that resend or cut again.
static void check_rack_flushed_resend_ignores_pre_cut_sack(const struct test_peer *peer)
{
	size_t const payload = peer_payload(peer);
	struct test_conn c = test_connected(peer, (uint64)test_family_floor(peer), 150, SYN_SEQ);
	test_expect(utp_setsockopt(c.s, UTP_SNDBUF, (int)(20 * payload)) == 0,
		"%s: cap sndbuf to 20 packets", peer->name);
	test_conn_grow(&c, 4);

	// Pre-cut flight: 8 lost packets at T0, two packets at T0 + 60 ms, and two tail packets at T0 + 170 ms.
	// With max_window capped at 20 packets, Cut #1 halves max_window to 10 packets, leaving first + 7 queued.
	uint16 const first = send_full(&c, 8);
	uint16 const before = (uint16)(first - 1);
	test_now_ms += 60;
	uint16 const s1 = send_full(&c, 2);
	uint16 const s2 = (uint16)(s1 + 1);
	test_now_ms += 110;
	uint16 const tail_first = send_full(&c, 2);

	// SACK {s1} triggers RACK: cuts once, resends first..first + 6, and leaves first + 7 queued.
	test_now_ms += 90;
	test_conn_sack(&c, before, test_sack_bit(before, s1));
	utp_socket_stats const *st = utp_get_stats(c.s);
	test_expect(st->loss_cuts == 1 && st->rexmit == 7,
		"%s: RACK cuts once (%u cuts) and leaves 8th resend queued (%u resends)",
		peer->name, st->loss_cuts, st->rexmit);

	// SACK {s1, s2} frees a slot so flush_packets() sends queued first + 7 (stamping send_nr > loss_cut_send_nr).
	test_now_ms += 5;
	test_conn_sack(&c, before, test_sack_bit(before, s1) | test_sack_bit(before, s2));
	test_expect(st->rexmit == 8 && test_seq_of(test_sent) == (uint16)(first + 7),
		"%s: second SACK flushes queued resend %u (%u resends)",
		peer->name, (uint16)(first + 7), st->rexmit);

	// > MAX_WINDOW_DECAY after Cut #1: pre-cut packet tail_first arrives (3rd SACK bit). None of the
	// post-cut resends was overtaken by a post-resend packet, so zero resends or cuts occur.
	test_now_ms += 110;
	uint32 const rexmit = st->rexmit;
	test_conn_sack(&c, before, test_sack_bit(before, s1) | test_sack_bit(before, s2)
		| test_sack_bit(before, tail_first));
	test_expect(st->rexmit == rexmit && st->loss_cuts == 1,
		"%s: pre-cut 3rd SACK neither resends (%u vs %u) nor cuts (%u cuts)",
		peer->name, st->rexmit, rexmit, st->loss_cuts);
	utp_destroy(c.ctx);
}

// When the oldest packet is resent after 3 empty 4-byte SACKs (packets past the 30-bit mask) and
// that resend is also lost, 3 new packets sent after the resend producing 3 more empty SACKs
// > MAX_WINDOW_DECAY later resend oldest again, without a second cut, as the lost resend went out
// with the first (while a 4th does not repeat).
static void check_empty_sack_resends_lost_oldest_resend(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, (uint64)test_family_floor(peer), 10, SYN_SEQ);
	test_conn_grow(&c, 5);

	uint16 const first = send_full(&c, 35);
	uint16 const before = (uint16)(first - 1);

	test_now_ms += 10;
	size_t sent = test_sent_count;
	receive_empty_sacks(&c, before, 3);
	utp_socket_stats const *st = utp_get_stats(c.s);
	test_expect(test_sent_count == sent + 1 && test_seq_of(test_sent) == first && st->loss_cuts == 1,
		"%s: 3 empty SACKs resend %u and cut once (%u cuts)", peer->name, first, st->loss_cuts);

	// With nothing sent since the resend, more of them say nothing of it.
	test_now_ms += 10;
	sent = test_sent_count;
	receive_empty_sacks(&c, before, 3);
	test_expect(test_sent_count == sent, "%s: 3 more empty SACKs do not resend %u again", peer->name, first);

	send_full(&c, 3);
	test_now_ms += 150;
	sent = test_sent_count;
	receive_empty_sacks(&c, before, 4);
	test_expect(test_sent_count == sent + 1 && test_seq_of(test_sent) == first
		&& st->loss_cuts == 1,
		"%s: post-resend empty SACKs resend lost resend of %u once and cut nothing (%u cuts)",
		peer->name, first, st->loss_cuts);
	utp_destroy(c.ctx);
}

// A peer that sends no timestamps, though it may send a timestamp difference: empty selective ACKs that
// come less than a round trip after the oldest packet's resend left the peer before the resend
// arrived, and do not resend it again.
static void check_old_empty_sacks_without_timestamps(const struct test_peer *peer, uint32 reply_micro)
{
	struct test_conn c = test_connected(peer, (uint64)test_family_floor(peer), 50, SYN_SEQ);
	test_conn_grow(&c, 5);
	uint16 const first = send_full(&c, 40);
	struct test_pkt p = sack_pkt(&c, (uint16)(first - 1), 0);
	p.tv_usec = 0;
	p.reply_micro = reply_micro;

	test_now_ms += 50;
	size_t const sent = test_sent_count;
	receive_times(&c, &p, 3);
	test_expect(times_sent_since(sent, first) == 1, "%s: 3 empty SACKs without timestamps (reply_micro %u) resend %u",
		peer->name, reply_micro, first);
	send_full(&c, 3);
	test_now_ms += 5;
	receive_times(&c, &p, 3);
	test_expect(times_sent_since(sent, first) == 1, "%s: 3 old ones do not resend it again", peer->name);

	test_now_ms += 50;
	receive_times(&c, &p, 3);
	test_expect(times_sent_since(sent, first) == 2, "%s: 3 more, a round trip later, do", peer->name);
	utp_destroy(c.ctx);
}

// Three empty selective ACKs while only one packet sent is past the mask are not for three packets,
// and do not resend the oldest.
static void check_empty_sacks_need_packets_past_mask(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, (uint64)test_family_floor(peer), 10, SYN_SEQ);
	test_conn_grow(&c, 5);
	uint16 const first = send_full(&c, 32); // the oldest, the 30 the mask reports on, and one more
	test_now_ms += 10;
	size_t const sent = test_sent_count;
	receive_empty_sacks(&c, (uint16)(first - 1), 3);
	test_expect(test_sent_count == sent, "%s: 3 empty SACKs with one packet past the mask resend nothing", peer->name);
	utp_destroy(c.ctx);
}

// A peer without selective ACKs or timestamps: three duplicate ACKs that left it before the tail loss
// probe arrived do not resend the packet the probe resent.
static void check_old_duplicate_acks_after_probe(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, (uint64)test_family_floor(peer), 20, SYN_SEQ);
	test_conn_grow(&c, 3);
	uint16 const first = send_full(&c, 5);
	expect_timer_resend(&c, 100, first, "TLP");

	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.ack_nr = (uint16)(first - 1);
	p.tv_usec = p.reply_micro = 0;
	size_t const sent = test_sent_count;
	receive_times(&c, &p, 3);
	test_expect(test_sent_count == sent && utp_get_stats(c.s)->loss_cuts == 0,
		"%s: 3 old duplicate ACKs do not resend %u again (%u cuts)", peer->name, first, utp_get_stats(c.s)->loss_cuts);
	utp_destroy(c.ctx);
}

// A packet sent before a cut and later repaired by a tail loss probe sent after the cut still
// belongs to the window that cut answered (probe_lost_send_nr <= loss_cut_send_nr < pkt->send_nr).
static void check_probe_repair(const struct test_peer *peer)
{
	uint16 tail;
	struct test_conn c = pre_cut_in_flight(peer, 3, 1, &tail, NULL);
	utp_socket_stats const *st = utp_get_stats(c.s);

	// Tail loss probe resends `tail` after the cut (stamping tail->send_nr > loss_cut_send_nr).
	expect_timer_resend(&c, 200, tail, "TLP");

	test_now_ms += 20;
	size_t const repairs = test_tlp_repairs;
	test_conn_ack(&c, tail);
	test_expect(test_tlp_repairs == repairs + 1, "%s: the ACK repairs the probed packet", peer->name);
	test_expect(st->loss_cuts == 1,
		"%s: probe repair of a packet originally sent before the cut keeps it (%u cuts)",
		peer->name, st->loss_cuts);
	utp_destroy(c.ctx);
}

// The last packet of a flight is lost, and so is the tail loss probe that resends it. The probe left
// the window alone, so the loss of the probe is the first that the window answers.
static void check_lost_tail_and_probe(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, (uint64)test_family_floor(peer), 20, SYN_SEQ);
	test_conn_grow(&c, 3);
	uint16 const tail = send_full(&c, 1);
	uint64 const window = (uint64)test_max_window;
	expect_timer_resend(&c, 100, tail, "TLP");
	(void)send_full(&c, 3);
	test_now_ms += 20;
	test_conn_sack_lost(&c, tail);
	utp_socket_stats const *st = utp_get_stats(c.s);
	test_expect(test_seq_of(test_sent) == tail && st->loss_cuts == 1
		&& st->loss_cut_bytes == window - window / 2,
		"%s: a tail and its probe lost halve %llu bytes once (%u cuts, %llu bytes)", peer->name,
		(unsigned long long)window, st->loss_cuts, (unsigned long long)st->loss_cut_bytes);
	utp_destroy(c.ctx);
}

// A loss cuts the window, and its resend, sent with the cut, is lost too. A tail loss probe repairs
// it more than MAX_WINDOW_DECAY after the cut, and cuts nothing.
static void check_probe_after_lost_resend(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, (uint64)test_family_floor(peer), 20, SYN_SEQ);
	test_conn_grow(&c, 3);
	uint16 const lost = send_full(&c, 4);
	test_now_ms += 20;
	test_conn_sack_lost(&c, lost);
	utp_socket_stats const *st = utp_get_stats(c.s);
	uint64 const cut_bytes = st->loss_cut_bytes;
	test_expect(test_seq_of(test_sent) == lost && st->loss_cuts == 1, "%s: the loss cuts once (%u cuts)",
		peer->name, st->loss_cuts);
	expect_timer_resend(&c, 100, lost, "TLP");
	test_now_ms += 20;
	size_t const repairs = test_tlp_repairs;
	test_conn_ack(&c, (uint16)(lost + 3));
	test_expect(st->loss_cuts == 1 && st->loss_cut_bytes == cut_bytes,
		"%s: a probe that repairs a lost resend cuts nothing (%zu repairs, %u cuts, %llu bytes, %llu before)",
		peer->name, test_tlp_repairs - repairs, st->loss_cuts, (unsigned long long)st->loss_cut_bytes,
		(unsigned long long)cut_bytes);
	utp_destroy(c.ctx);
}

// A loss halves the window. A packet sent just after that is lost, and resent `age_ms` after the
// halving, too soon for another cut. The resend is lost too: later packets show it, or a tail loss
// probe repairs it. That cuts the window again only if the resend went out more than a smoothed
// round trip after the halving: until then, the queue that dropped the packets is still full.
static void check_age_of_lost_resend(const struct test_peer *peer, uint64 age_ms, int by_probe)
{
	// The connect alone takes the shortest round trip.
	enum { SHORTEST_MS = 20, SMOOTHED_MS = 40 };
	uint64 const mtu = (uint64)test_family_floor(peer);
	struct test_conn c = test_connected(peer, mtu, SHORTEST_MS, SYN_SEQ);
	for (int i = 0; i < 8; ++i)
		(void)test_conn_round_trip(&c, SMOOTHED_MS, 1000);
	uint16 const first = send_full(&c, 4);
	test_now_ms += SMOOTHED_MS;
	test_conn_sack_lost(&c, first);
	utp_socket_stats const *st = utp_get_stats(c.s);
	test_expect(st->loss_cuts == 1 && test_seq_of(test_sent) == first,
		"%s: the first loss halves the window (%u cuts)", peer->name, st->loss_cuts);

	test_now_ms += age_ms - SMOOTHED_MS;
	uint16 const second = send_full(&c, 4);
	test_now_ms += SMOOTHED_MS;
	size_t sent = test_sent_count;
	test_conn_sack_lost(&c, second);
	uint32 rtt_us = 0;
	(void)utp_get_rtt(c.s, &rtt_us);
	test_expect(st->loss_cuts == 1 && times_sent_since(sent, second) == 1
		&& rtt_us == SMOOTHED_MS * 1000,
		"%s: %u is resent %u ms after the halving, with a smoothed round trip of %u us",
		peer->name, second, (unsigned)age_ms, rtt_us);

	if (by_probe) {
		expect_timer_resend(&c, 100, second, "TLP");
		test_now_ms += SMOOTHED_MS;
		test_conn_ack(&c, (uint16)(second + 3));
	} else {
		test_now_ms += 100;
		uint16 const later = send_full(&c, 3), before = (uint16)(second - 1);
		test_now_ms += SMOOTHED_MS;
		sent = test_sent_count;
		test_conn_sack(&c, before, 7 * test_sack_bit(before, later));
		test_expect(times_sent_since(sent, second) == 1, "%s: %u is resent again",
			peer->name, second);
	}
	uint32 const want = age_ms > SMOOTHED_MS ? 2 : 1;
	test_expect(st->loss_cuts == want,
		"%s: a resend %u ms after the halving is lost, which %s: %u cuts (want %u)", peer->name,
		(unsigned)age_ms, by_probe ? "a probe repairs" : "later packets show", st->loss_cuts, want);
	utp_destroy(c.ctx);
}

// On a new connection a tail loss probe resends a lost packet, and the probe is lost too. The round
// trip is by then longer than the connection's age at the probe. No loss has cut the window yet, so
// this one does.
static void check_lost_probe_on_new_connection(const struct test_peer *peer)
{
	enum { LONG_RTT_MS = 400 };
	struct test_conn c = test_connected(peer, (uint64)test_family_floor(peer), 1, SYN_SEQ);
	uint16 lost, next;
	size_t const n = test_conn_fill(&c, &lost);
	uint16 const before = (uint16)(lost - 1);
	expect_timer_resend(&c, 12, lost, "TLP");

	// the rest of the flight arrives, and lets out more packets
	test_now_ms += 1;
	uint32 sack = 0;
	for (size_t i = 1; i < n; ++i)
		sack |= test_sack_bit(before, (uint16)(lost + i));
	test_conn_sack(&c, before, sack);
	size_t const more = test_conn_fill(&c, &next);
	utp_socket_stats const *st = utp_get_stats(c.s);
	test_expect(more >= 3 && st->loss_cuts == 0, "%s: %zu packets go out after the probe (%u cuts)",
		peer->name, more, st->loss_cuts);

	test_now_ms += LONG_RTT_MS;
	size_t const sent = test_sent_count;
	for (size_t i = 0; i < more; ++i)
		sack |= test_sack_bit(before, (uint16)(next + i));
	test_conn_sack(&c, before, sack);
	uint32 rtt_us = 0;
	(void)utp_get_rtt(c.s, &rtt_us);
	test_expect(times_sent_since(sent, lost) == 1 && st->loss_cuts == 1,
		"%s: the first loss of a connection cuts (%u cuts, round trip %u us)", peer->name,
		st->loss_cuts, rtt_us);
	utp_destroy(c.ctx);
}

// If a tail loss probe is itself lost and RACK supersedes it by resending the oldest packet
// (< MAX_WINDOW_DECAY after an earlier cut), ACKing RACK's resend >= MAX_WINDOW_DECAY later is
// not a TLP repair and does not trigger a delayed cut.
static void check_lost_probe_superseded_by_rack(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, (uint64)test_family_floor(peer), 10, SYN_SEQ);
	test_conn_grow(&c, 3);

	uint16 first;
	size_t const n = test_conn_fill(&c, &first);
	test_expect(n >= 8, "%s: %zu packets in flight", peer->name, n);
	test_now_ms += 10;
	test_conn_sack_lost(&c, first);
	utp_socket_stats const *st = utp_get_stats(c.s);
	test_expect(st->loss_cuts == 1, "%s: initial cut (%u cuts)", peer->name, st->loss_cuts);

	test_now_ms += 10;
	test_conn_ack(&c, (uint16)(first + n - 1));
	uint16 const p1 = send_full(&c, 1);

	// 60 ms after Cut #1: TLP resends p1, and that TLP copy is also lost.
	expect_timer_resend(&c, 50, p1, "TLP");

	// 90 ms after Cut #1 (< MAX_WINDOW_DECAY): SACKing p2 makes RACK resend p1 while MAX_WINDOW_DECAY suppresses a cut.
	test_now_ms += 20;
	uint16 const p2 = send_full(&c, 1);
	test_now_ms += 10;
	size_t const sent = test_sent_count;
	uint16 const before = (uint16)(p1 - 1);
	test_conn_sack(&c, before, test_sack_bit(before, p2));
	test_expect(test_sent_count == sent + 1 && test_seq_of(test_sent) == p1 && st->loss_cuts == 1,
		"%s: RACK resends %u within MAX_WINDOW_DECAY without cutting (%u cuts)",
		peer->name, p1, st->loss_cuts);

	// 110 ms after Cut #1 (>= MAX_WINDOW_DECAY): clean ACK of RACK's resend must not count as TLP repair or cut.
	test_now_ms += 20;
	size_t const repairs = test_tlp_repairs;
	test_conn_ack(&c, p2);
	test_expect(test_tlp_repairs == repairs && st->loss_cuts == 1,
		"%s: ACK of RACK's resend neither logs TLP repair (%zu vs %zu) nor cuts (%u cuts)",
		peer->name, test_tlp_repairs, repairs, st->loss_cuts);
	utp_destroy(c.ctx);
}

// Undoing a spurious timeout (even after a repeated timeout) restores a non-zero pre-first-timeout
// cut boundary: a pre-cut packet still does not cut again, while a post-cut packet sent before the
// undone timeout does.
static void check_undo_restores_cut_boundary(const struct test_peer *peer)
{
	uint16 c4;
	uint64 c4_sent_ms;
	struct test_conn c = pre_cut_in_flight(peer, 5, 2, &c4, &c4_sent_ms);
	uint16 const c5 = (uint16)(c4 + 1);
	utp_socket_stats const *st = utp_get_stats(c.s);

	uint16 const post0 = send_full(&c, 7);

	// Tail loss probe on c4, followed by two consecutive timeouts: the second must preserve pre-first-timeout undo state.
	expect_timer_resend(&c, 100, c4, "TLP");
	expect_timer_resend(&c, 300, c4, "first timeout");
	expect_timer_resend(&c, 600, c4, "second timeout");
	test_expect(st->loss_cuts == 2, "%s: timeout added one cut (%u cuts)", peer->name, st->loss_cuts);

	// Spurious timeout: peer ACKs `c4` echoing the original sent before the TLP.
	test_now_ms += 1;
	struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	ack.ack_nr = c4;
	ack.reply_micro = (uint32)((test_now_ms - c4_sent_ms) * 1000);
	test_receive_pkt(c.ctx, c.peer, &ack);
	test_expect(st->loss_cuts == 1, "%s: spurious timeout undo restores cuts (%u cuts, want 1)",
		peer->name, st->loss_cuts);

	// Pre-cut c5 (send_nr <= K) must NOT cut again, whereas post-cut post3 (send_nr > K) MUST cut.
	test_now_ms += 150;
	size_t const sent = test_sent_count;
	test_conn_sack_lost(&c, c5);
	test_expect(times_sent_since(sent, c5) == 1 && st->loss_cuts == 1,
		"%s: loss of pre-cut packet is resent and does not cut after undo (%u cuts, want 1)",
		peer->name, st->loss_cuts);
	test_now_ms += 20;
	test_conn_sack_lost(&c, (uint16)(post0 + 3));
	test_expect(st->loss_cuts == 2, "%s: loss of post-cut pre-timeout packet cuts after undo (%u cuts, want 2)",
		peer->name, st->loss_cuts);
	utp_destroy(c.ctx);
}

// Undoing a spurious timeout preserves last_send_reported_missing on packets already resent once
// before the timeout, so SACKing three of those resends > MAX_WINDOW_DECAY later still fast-retransmits
// an earlier lost resend of the same batch, without another cut.
static void check_undo_preserves_resend_missing_provenance(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, (uint64)test_family_floor(peer), 20, SYN_SEQ);
	test_conn_grow(&c, 4);

	uint64 const p0_sent_ms = test_now_ms;
	uint16 const p0 = send_full(&c, 8);
	uint16 const before = (uint16)(p0 - 1);

	// TLP resends p0 (p0->transmissions == 2, p0->send_nr > p7->send_nr).
	expect_timer_resend(&c, 100, p0, "TLP");

	// Pre-TLP SACK {p5, p6, p7} echoes p0_sent_ms: skips p0 (p0->send_nr > p5..p7) and resends p1..p4 together, cutting once.
	test_now_ms += 1;
	size_t sent = test_sent_count;
	struct test_pkt sack1 = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	sack1.ack_nr = before;
	sack1.reply_micro = (uint32)((test_now_ms - p0_sent_ms) * 1000);
	sack1.sack_len = 4;
	sack1.sack = test_sack_bit(before, (uint16)(p0 + 5)) | test_sack_bit(before, (uint16)(p0 + 6))
		| test_sack_bit(before, (uint16)(p0 + 7));
	test_receive_pkt(c.ctx, c.peer, &sack1);
	utp_socket_stats const *st = utp_get_stats(c.s);
	test_expect(test_sent_count == sent + 4 && st->loss_cuts == 1,
		"%s: SACK resends p1..p4 together and cuts once (%u cuts)", peer->name, st->loss_cuts);

	// Spurious RTO on p0, then delayed ACK of original p0 undoes the RTO without having resent p1..p4.
	expect_timer_resend(&c, 300, p0, "timeout");
	test_expect(st->loss_cuts == 2, "%s: the timeout cuts (%u cuts)", peer->name, st->loss_cuts);
	test_now_ms += 1;
	struct test_pkt ack = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	ack.ack_nr = p0;
	ack.reply_micro = (uint32)((test_now_ms - p0_sent_ms) * 1000);
	test_receive_pkt(c.ctx, c.peer, &ack);
	test_expect(st->loss_cuts == 1, "%s: undo restores cuts (%u cuts)", peer->name, st->loss_cuts);

	// p1's resend was lost while p2..p4's arrived: SACK {p2, p3, p4} must fast-retransmit p1.
	test_now_ms += 150;
	sent = test_sent_count;
	test_conn_sack_lost(&c, (uint16)(p0 + 1));
	test_expect(test_sent_count == sent + 1 && test_seq_of(test_sent) == (uint16)(p0 + 1)
		&& st->loss_cuts == 1,
		"%s: SACK of preserved resends fast-retransmits %u and cuts nothing (%u cuts, want 1)",
		peer->name, (uint16)(p0 + 1), st->loss_cuts);
	utp_destroy(c.ctx);
}

// RACK finds three packets lost within MAX_WINDOW_DECAY of a cut, which cuts nothing, and two of
// them wait for room in the window. A selective ACK that later shows the same copies lost resends
// them without a cut: their loss was judged already.
static void check_queued_loss_judged_once(const struct test_peer *peer)
{
	uint16 pre;
	struct test_conn c = pre_cut_in_flight(peer, 4, 1, &pre, NULL);
	test_conn_ack(&c, pre);
	utp_socket_stats const *st = utp_get_stats(c.s);

	uint16 const lost = send_full(&c, 3), before = (uint16)(lost - 1);
	test_now_ms += 10; // past RACK's reordering window
	uint16 const later = send_full(&c, 3);

	// 50 ms after the cut: a later packet arrives. The peer's window has no room, so only the
	// first resend goes out.
	test_now_ms += 20;
	test_peer_window = (uint32)peer_payload(peer);
	size_t sent = test_sent_count;
	test_conn_sack(&c, before, test_sack_bit(before, later));
	test_expect(test_sent_count == sent + 1 && test_seq_of(test_sent) == lost && st->loss_cuts == 1,
		"%s: RACK resends %u and queues the rest without a cut (%u cuts)",
		peer->name, lost, st->loss_cuts);

	// 120 ms after the cut: two more later packets arrive, three in all.
	test_now_ms += 70;
	sent = test_sent_count;
	test_conn_sack(&c, before, 7 * test_sack_bit(before, later));
	test_expect(times_sent_since(sent, (uint16)(lost + 1)) == 1
		&& times_sent_since(sent, (uint16)(lost + 2)) == 1 && st->loss_cuts == 1,
		"%s: the queued packets are resent without a cut (%u cuts)", peer->name, st->loss_cuts);
	utp_destroy(c.ctx);
}

// Three selective ACKs show the oldest packet lost, and it is resent. Four more, each of a packet
// sent before that resend, say nothing of it. They carry no timestamps, which would tell as much.
static void check_sacks_sent_before_resend(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, (uint64)test_family_floor(peer), 20, SYN_SEQ);
	test_conn_grow(&c, 4);
	uint16 const first = send_full(&c, 8);
	uint16 const before = (uint16)(first - 1);

	test_now_ms += 20;
	size_t const sent = test_sent_count;
	uint32 sack = 0;
	for (int i = 1; i <= 7; i++) {
		sack |= test_sack_bit(before, (uint16)(first + i));
		struct test_pkt p = sack_pkt(&c, before, sack);
		p.tv_usec = p.reply_micro = 0;
		receive_times(&c, &p, 1);
		test_now_ms += 1;
		test_expect(times_sent_since(sent, first) == (i < 3 ? 0u : 1u), "%s: %u resent %zu time(s) after %d selective ACKs",
			peer->name, first, times_sent_since(sent, first), i);
	}
	utp_destroy(c.ctx);
}

// Two empty selective ACKs, for packets past the mask, and one with a bit set count together.
static void check_empty_and_set_sacks_count_together(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, (uint64)test_family_floor(peer), 20, SYN_SEQ);
	test_conn_grow(&c, 5);
	uint16 const first = send_full(&c, 34);
	uint16 const before = (uint16)(first - 1);

	test_now_ms += 20;
	size_t const sent = test_sent_count;
	receive_empty_sacks(&c, before, 2);
	test_expect(test_sent_count == sent, "%s: two empty selective ACKs resend nothing", peer->name);
	test_conn_sack(&c, before, test_sack_bit(before, (uint16)(first + 6)));
	test_expect(times_sent_since(sent, first) == 1, "%s: the third selective ACK resends %u", peer->name, first);
	utp_destroy(c.ctx);
}

static void check_family(const struct test_peer *peer)
{
	check(peer);
	check_burst_and_resend_lost(peer);
	check_mixed_sack_cuts_once(peer, 0);
	check_mixed_sack_cuts_once(peer, 1);
	check_held_clock_batch(peer);
	check_after_timeout(peer);
	check_unreported_timeout_flush_ignores_post_flush_sack(peer);
	check_loss_in_unreported_timeout_flush(peer, 0);
	check_loss_in_unreported_timeout_flush(peer, 1);
	check_rack_flushed_resend_ignores_pre_cut_sack(peer);
	check_empty_sack_resends_lost_oldest_resend(peer);
	check_old_empty_sacks_without_timestamps(peer, 0);
	check_old_empty_sacks_without_timestamps(peer, 1000);
	check_empty_sacks_need_packets_past_mask(peer);
	check_old_duplicate_acks_after_probe(peer);
	check_probe_repair(peer);
	check_lost_tail_and_probe(peer);
	check_probe_after_lost_resend(peer);
	for (uint64 age_ms = 40; age_ms <= 41; ++age_ms) {
		check_age_of_lost_resend(peer, age_ms, 0);
		check_age_of_lost_resend(peer, age_ms, 1);
	}
	check_lost_probe_on_new_connection(peer);
	check_lost_probe_superseded_by_rack(peer);
	check_undo_restores_cut_boundary(peer);
	check_undo_preserves_resend_missing_provenance(peer);
	check_queued_loss_judged_once(peer);
	check_sacks_sent_before_resend(peer);
	check_empty_and_set_sacks_count_together(peer);
}

int main(void)
{
	return test_each_family(check_family);
}
