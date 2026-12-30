/*
 * The end of a BEP 29 connection. A FIN's seq_nr is the last of the stream:
 * EOF is reported once every packet before it is read, and packets past it
 * are dropped. utp_close() queues a FIN after the data written; once the
 * peer acks it, the socket is destroyed. The packet that acks it is acked
 * too, if it is the peer's FIN or DATA. A RESET ends the connection at once.
 */
#include "utp_test.h"

#include <string.h>

enum { ID = 0x2000, MTU = 576, SYN_SEQ = 0x1001 };

static int read_is(const char *want)
{
	return test_read_len == strlen(want) && memcmp(test_read, want, test_read_len) == 0;
}

// FIN after the data: EOF, and an ACK of the FIN at once. An extension on the
// FIN changes nothing: libtorrent puts its reason for closing in one of type 3.
static void check_fin(const struct test_peer *peer, int ext)
{
	struct test_conn c = test_accept(peer, ID, 1000);
	test_send_str(&c, TEST_ST_DATA, 1001, "abc");
	size_t const before = test_sent_count;
	struct test_pkt fin = test_conn_pkt(&c, TEST_ST_FIN, 1002);
	fin.ext = ext;
	test_receive_pkt(c.ctx, c.peer, &fin);
	test_expect(read_is("abc") && test_on_eof == 1, "fin %s, extension %d: data read, then EOF", peer->name, ext);
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_STATE
		&& test_ack_of(test_sent) == 1002, "fin %s, extension %d: the FIN is acked at once", peer->name, ext);
	test_send_str(&c, TEST_ST_DATA, 1003, "late");
	test_expect(read_is("abc"), "fin %s, extension %d: DATA after EOF is dropped", peer->name, ext);
	utp_destroy(c.ctx);
}

// The FIN overtakes the data before it, and DATA past the FIN arrives too.
static void check_fin_out_of_order(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, 1000);
	test_send_str(&c, TEST_ST_DATA, 1001, "ab");
	test_send_str(&c, TEST_ST_FIN, 1003, NULL);
	test_send_str(&c, TEST_ST_DATA, 1004, "past");
	test_expect(read_is("ab") && test_on_eof == 0, "fin out of order %s: no EOF while 1002 is missing",
		peer->name);
	// held: the FIN alone, bit 0 of the selective ACK (ack_nr + 2)
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_ack_of(test_sent) == 1001 && test_sent[1] == 1 && test_be32(test_sent + TEST_HEADER + 2) == 0x01000000,
		"fin out of order %s: 1004, past the FIN, is not held", peer->name);
	test_send_str(&c, TEST_ST_DATA, 1002, "cd");
	test_expect(read_is("abcd") && test_on_eof == 1, "fin out of order %s: 1002 read, then EOF; 1004 dropped",
		peer->name);
	utp_destroy(c.ctx);
}

// As above, across the seq_nr wrap: 0xffff is before a FIN at 0, and 0 is past a FIN at 0xffff.
static void check_fin_wrap(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, 0xfffc);
	test_send_str(&c, TEST_ST_DATA, 0xfffd, "ab");
	test_send_str(&c, TEST_ST_FIN, 0x0000, NULL);
	test_send_str(&c, TEST_ST_DATA, 0xffff, "ef");
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_on_eof == 0 && test_ack_of(test_sent) == 0xfffd && test_sent[1] == 1 && test_be32(test_sent + TEST_HEADER + 2) == 0x03000000,
		"fin wrap %s: no EOF, and 0xffff, before the FIN at 0, is held", peer->name);
	test_send_str(&c, TEST_ST_DATA, 0xfffe, "cd");
	test_expect(read_is("abcdef") && test_on_eof == 1, "fin wrap %s: 0xfffe read, then 0xffff, then EOF", peer->name);
	utp_destroy(c.ctx);

	c = test_accept(peer, ID, 0xfffc);
	test_send_str(&c, TEST_ST_DATA, 0xfffd, "ab");
	test_send_str(&c, TEST_ST_FIN, 0xffff, NULL);
	test_send_str(&c, TEST_ST_DATA, 0x0000, "past");
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_ack_of(test_sent) == 0xfffd && test_sent[1] == 1 && test_be32(test_sent + TEST_HEADER + 2) == 0x01000000,
		"fin wrap %s: 0, past the FIN at 0xffff, is not held", peer->name);
	test_send_str(&c, TEST_ST_DATA, 0xfffe, "cd");
	test_expect(read_is("abcd") && test_on_eof == 1, "fin wrap %s: 0xfffe read, then EOF", peer->name);
	utp_destroy(c.ctx);
}

// Step the clock by `ms` in 100 ms timeout ticks.
static void step_timeouts(utp_context *ctx, int ms)
{
	for (int t = 0; t < ms; t += 100) {
		test_now_ms += 100;
		utp_check_timeouts(ctx);
	}
}

// Peer resends its FIN `fin`: expect a deferred ACK for it and nothing sent before the flush.
static void expect_fin_acked(struct test_conn *c, uint16_t fin, const char *what)
{
	size_t const before = test_sent_count;
	test_send_str(c, TEST_ST_FIN, fin, NULL);
	test_expect(test_flush_ack(c) && test_sent_count == before + 1
		&& test_ack_of(test_sent) == fin,
		"%s %s: the FIN again is acked (type %d)", what, c->peer->name,
		test_type_of(test_sent));
}

// Closing after EOF destroys the socket without a FIN of libutp's own. With no
// RTT sample and nothing in flight, it stays for 4 s so a resent FIN gets an ACK.
static void check_close_after_fin(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, 1000);
	test_send_str(&c, TEST_ST_DATA, 1001, "ab");
	test_send_str(&c, TEST_ST_FIN, 1002, NULL);
	utp_issue_deferred_acks(c.ctx);
	size_t before = test_sent_count;
	utp_close(c.s);
	step_timeouts(c.ctx, 3100);
	test_expect(test_on_destroying == 0 && test_sent_count == before,
		"close after fin %s: open after 3.1 s, %zu sent", peer->name,
		test_sent_count - before);
	expect_fin_acked(&c, 1002, "close after fin");
	before = test_sent_count;
	test_now_ms += 900;
	utp_check_timeouts(c.ctx);
	test_expect(test_on_destroying == 1 && test_sent_count == before,
		"close after fin %s: destroyed at 4 s, %zu sent", peer->name,
		test_sent_count - before);
	utp_destroy(c.ctx);
}

// The peer sent only its FIN, so it has no round trip sample, and resends the
// FIN after 3 s when the ACK of it is lost: the closed socket still acks it, on a
// short round trip too. An ACK of libutp's DATA that comes after the FIN
// (`late_ack`) does not end the wait sooner.
static void check_late_fin_resend(const struct test_peer *peer, int late_ack)
{
	enum { RTT = 40, FIN_RESEND = 3100 };
	struct test_conn c = test_connected(peer, MTU, RTT, SYN_SEQ);
	test_expect(utp_write(c.s, test_data, 100) == 100,
		"late FIN resend %s: write", peer->name);
	uint16_t const data = test_seq_of(test_sent);
	if (!late_ack) test_conn_ack(&c, data);
	uint16_t const fin = c.peer_seq++;
	test_send_str(&c, TEST_ST_FIN, fin, NULL);
	utp_issue_deferred_acks(c.ctx);
	utp_close(c.s);
	if (late_ack) test_conn_ack(&c, data);
	step_timeouts(c.ctx, FIN_RESEND);
	expect_fin_acked(&c, fin, late_ack ? "late FIN resend (late ACK)" : "late FIN resend");
	utp_destroy(c.ctx);
}

// A selective ACK after the peer's FIN makes libutp resend a lost packet. That
// does not shorten the wait: an ACK of the resend 400 ms later is in time, and
// the FIN that the peer resends after 3 s is acked.
static void check_resend_after_fin(const struct test_peer *peer)
{
	enum { RTT = 40, ACK_DELAY = 400, FIN_RESEND = 3100 };
	struct test_conn c = test_connected(peer, MTU, RTT, SYN_SEQ);
	test_conn_grow(&c, 4);
	uint16_t first;
	size_t const n = test_conn_fill(&c, &first);
	uint16_t const fin = c.peer_seq++;
	test_send_str(&c, TEST_ST_FIN, fin, NULL);
	utp_issue_deferred_acks(c.ctx);
	utp_close(c.s);
	size_t const before = test_sent_count;
	test_now_ms += RTT;
	test_conn_sack_lost(&c, first);
	test_expect(n > 3 && test_sent_count > before && test_seq_of(test_sent) == first,
		"resend after FIN %s: the lost packet is resent (%zu in flight)", peer->name, n);
	step_timeouts(c.ctx, ACK_DELAY);
	test_conn_ack(&c, (uint16_t)(first + n - 1));
	step_timeouts(c.ctx, FIN_RESEND - ACK_DELAY);
	test_expect(test_error < 0, "resend after FIN %s: no error (%d)", peer->name, test_error);
	expect_fin_acked(&c, fin, "resend after FIN");
	utp_destroy(c.ctx);
}

// Three plain duplicate ACKs (no SACK) near the end of the close wait resend
// the lost packet and extend the wait so its ACK has time to come back.
static void check_dupack_resend_extends_wait(const struct test_peer *peer)
{
	enum { RTT = 200, RESEND_AT = 3900 };
	struct test_conn c = test_connected(peer, MTU, RTT, SYN_SEQ);
	test_conn_grow(&c, 2);
	uint16_t first;
	size_t const n = test_conn_fill(&c, &first);
	test_send_str(&c, TEST_ST_FIN, c.peer_seq++, NULL);
	utp_issue_deferred_acks(c.ctx);
	utp_close(c.s);
	step_timeouts(c.ctx, RESEND_AT);
	size_t const before = test_sent_count;
	for (int i = 0; i < 3; i++)
		test_conn_ack(&c, (uint16_t)(first - 1));
	test_expect(n > 3 && test_sent_count == before + 1 && test_seq_of(test_sent) == first,
		"dup-ACK resend %s: oldest resent near close expiry", peer->name);
	step_timeouts(c.ctx, RTT);
	test_expect(test_error < 0 && test_on_destroying == 0,
		"dup-ACK resend %s: stays open a round trip later (error %d)",
		peer->name, test_error);
	test_conn_ack(&c, (uint16_t)(first + n - 1));
	test_now_ms += 60 * 1000;
	utp_check_timeouts(c.ctx);
	test_expect(test_error < 0 && test_on_destroying == 1,
		"dup-ACK resend %s: ends cleanly (%d)", peer->name, test_error);
	utp_destroy(c.ctx);
}

// The peer still takes libutp's DATA after its own FIN, for longer than the 4 s
// wait: each ACK extends the wait, so the socket stays until all is acked,
// including across a 32-bit millisecond clock wrap (`wrap`).
static void check_acks_extend_wait(const struct test_peer *peer, int wrap)
{
	enum { RTT = 40, ACKS = 60 };
	struct test_conn c = test_connected(peer, MTU, RTT, SYN_SEQ);
	if (wrap) test_now_ms = 0xfffffc00U;
	test_conn_grow(&c, 4);
	uint16_t first;
	size_t const n = test_conn_fill(&c, &first);
	test_send_str(&c, TEST_ST_FIN, c.peer_seq++, NULL);
	utp_close(c.s);
	for (int i = 0; i < ACKS; i++) {
		test_now_ms = wrap ? (uint32_t)(test_now_ms + 100) : test_now_ms + 100;
		test_conn_ack(&c, (uint16_t)(first + i));
		utp_check_timeouts(c.ctx);
	}
	test_expect(n > ACKS && test_error < 0 && test_on_destroying == 0,
		"ACKs after FIN %s, wrap %d: open after %d of %zu ACKs (error %d)",
		peer->name, wrap, ACKS, n, test_error);
	utp_destroy(c.ctx);
}

// Close-wait scaling and 60 s cap: a measured slow RTT waits 3 RTOs (above 4 s),
// a very slow RTT caps at 60 s, and slow ACKs after FIN cannot extend past 60 s.
static void check_close_wait_bounds(const struct test_peer *peer)
{
	// RTT 2000 ms -> first sample rtt=2000, var=1000, rto=6000 -> 3 * rto = 18000 ms
	struct test_conn c = test_connected(peer, MTU, 2000, SYN_SEQ);
	test_send_str(&c, TEST_ST_FIN, c.peer_seq++, NULL);
	utp_close(c.s);
	test_now_ms += 17000;
	utp_check_timeouts(c.ctx);
	test_expect(test_on_destroying == 0,
		"close wait 3*RTO %s: still open at 17 s", peer->name);
	test_now_ms += 1000;
	utp_check_timeouts(c.ctx);
	test_expect(test_on_destroying == 1,
		"close wait 3*RTO %s: destroyed at 18 s", peer->name);
	utp_destroy(c.ctx);

	// RTT 25000 ms -> rto=75000 -> 3 * rto clamped to MAX_CLOSE_WAIT (60000 ms)
	c = test_connected(peer, MTU, 25000, SYN_SEQ);
	test_send_str(&c, TEST_ST_FIN, c.peer_seq++, NULL);
	utp_close(c.s);
	test_now_ms += 59000;
	utp_check_timeouts(c.ctx);
	test_expect(test_on_destroying == 0,
		"close wait cap %s: still open at 59 s", peer->name);
	test_now_ms += 1000;
	utp_check_timeouts(c.ctx);
	test_expect(test_on_destroying == 1,
		"close wait cap %s: capped at 60 s", peer->name);
	utp_destroy(c.ctx);

	// Slow ACKs inflating rto > 60 s still cap each extension at 60 s
	c = test_connected(peer, MTU, 40, SYN_SEQ);
	test_conn_grow(&c, 2);
	uint16_t first;
	size_t const n = test_conn_fill(&c, &first);
	test_send_str(&c, TEST_ST_FIN, c.peer_seq++, NULL);
	utp_close(c.s);
	int const steps[] = { 3900, 8000, 20000, 50000 };
	for (size_t i = 0; i < sizeof steps / sizeof steps[0]; i++) {
		test_now_ms += (uint64_t)steps[i];
		test_conn_ack(&c, (uint16_t)(first + i));
		utp_check_timeouts(c.ctx);
	}
	test_expect(n > 4 && test_error < 0 && test_on_destroying == 0,
		"slow ACK cap %s: still open before final cap", peer->name);
	test_now_ms += 60000;
	utp_check_timeouts(c.ctx);
	test_expect(test_error == UTP_ECONNRESET && test_on_destroying == 1,
		"slow ACK cap %s: capped at 60 s after last ACK (err %d, gone %d)",
		peer->name, test_error, test_on_destroying);
	utp_destroy(c.ctx);
}

static struct test_conn *probe_fin_conn;
static int probe_fin_sent_data;

static uint64_t on_probe_sendto(utp_callback_arguments *a)
{
	test_on_sendto(a);
	if (probe_fin_conn) {
		struct test_conn *const c = probe_fin_conn;
		probe_fin_conn = NULL;
		test_send_str(c, TEST_ST_FIN, c->peer_seq++, NULL);
		utp_close(c->s);
	} else if (test_type_of(a->buf) == TEST_ST_DATA) {
		probe_fin_sent_data = 1;
	}
	return 0;
}

// A peer FIN delivered during a window probe's UTP_SENDTO stops the 1-byte
// probe and keeps the 4 s close wait instead of overwriting it with one RTO.
static void check_fin_in_window_probe(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 40, SYN_SEQ);
	uint32_t const window = test_peer_window;
	test_expect(utp_write(c.s, test_data, 100) == 100,
		"fin in probe %s: write first", peer->name);
	uint16_t const first = test_seq_of(test_sent);
	test_expect(utp_write(c.s, test_data, 50) == 50,
		"fin in probe %s: write held", peer->name);
	test_now_ms += 40;
	test_peer_window = 0;
	test_conn_ack(&c, first);
	probe_fin_conn = &c;
	probe_fin_sent_data = 0;
	utp_set_callback(c.ctx, UTP_SENDTO, on_probe_sendto);
	test_now_ms += 250;
	utp_check_timeouts(c.ctx);
	utp_set_callback(c.ctx, UTP_SENDTO, test_on_sendto);
	test_expect(probe_fin_conn == NULL && !probe_fin_sent_data,
		"fin in probe %s: FIN arrived and no 1-byte probe followed", peer->name);
	step_timeouts(c.ctx, 500);
	test_expect(test_error < 0 && test_on_destroying == 0,
		"fin in probe %s: close wait kept past one RTO (err %d, gone %d)",
		peer->name, test_error, test_on_destroying);
	test_peer_window = window;
	utp_destroy(c.ctx);
}

static struct test_conn *answered_conn;
static int answer_inside, answer_due, probes_sent;

static void answer_window_probe(utp_callback_arguments *a)
{
	if (test_type_of(a->buf) != TEST_ST_DATA || a->len != TEST_HEADER + 1) return;
	probes_sent++;
	if (answer_inside) test_conn_ack(answered_conn, answered_conn->peer_ack);
	else answer_due = 1;
}

// A closed socket behind a window of 0 gives up after the same probes, at the
// same time, if the peer's answer is processed inside the probe's UTP_SENDTO,
// as over an in-memory link, or after it.
static void check_answer_in_window_probe(const struct test_peer *peer)
{
	uint32_t const window = test_peer_window;
	int probes[2];
	uint64_t freed[2];
	for (answer_inside = 0; answer_inside < 2; answer_inside++) {
		struct test_conn c = test_connected(peer, MTU, 10, SYN_SEQ);
		test_expect(utp_write(c.s, test_data, 1) == 1,
			"answer in probe %s: write first", peer->name);
		c.peer_ack = test_seq_of(test_sent);
		test_expect(utp_write(c.s, test_data, 50) == 50,
			"answer in probe %s: write held", peer->name);
		test_now_ms += 10;
		test_peer_window = 0;
		test_conn_ack(&c, c.peer_ack);
		answered_conn = &c;
		answer_due = probes_sent = 0;
		test_sendto_hook = answer_window_probe;
		utp_close(c.s);
		uint64_t const start = test_now_ms;
		while (test_on_destroying == 0 && test_now_ms < start + 60000) {
			test_now_ms += 100;
			utp_check_timeouts(c.ctx);
			if (answer_due) {
				answer_due = 0;
				test_conn_ack(&c, c.peer_ack);
			}
		}
		test_expect(test_on_destroying == 1 && test_error == UTP_ETIMEDOUT,
			"answer in probe %s, inside %d: gave up (err %d, gone %d)",
			peer->name, answer_inside, test_error, test_on_destroying);
		probes[answer_inside] = probes_sent;
		freed[answer_inside] = test_now_ms - start;
		test_sendto_hook = NULL;
		test_peer_window = window;
		utp_destroy(c.ctx);
	}
	test_expect(probes[1] == probes[0] && freed[1] == freed[0],
		"answer in probe %s: %d probes, %u ms; answered after the send: %d, %u ms",
		peer->name, probes[1], (unsigned)freed[1], probes[0], (unsigned)freed[0]);
}

// On the tick the close wait expires, check_timeouts() aborts without flushing
// a newly eligible queued packet onto the wire.
static void check_flush_not_on_expiry(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 40, SYN_SEQ);
	uint32_t const window = test_peer_window;
	test_expect(utp_write(c.s, test_data, 100) == 100,
		"flush on expiry %s: write first", peer->name);
	uint16_t const first = test_seq_of(test_sent);
	test_now_ms += 40;
	test_peer_window = 100;
	test_conn_ack(&c, first);
	size_t before = test_sent_count;
	test_expect(utp_write(c.s, test_data, 100) == 100 && test_sent_count == before,
		"flush on expiry %s: small-window write is held", peer->name);
	test_send_str(&c, TEST_ST_FIN, c.peer_seq++, NULL);
	utp_issue_deferred_acks(c.ctx);
	utp_close(c.s);
	before = test_sent_count;
	test_now_ms += 4000;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before && test_error == UTP_ECONNRESET
		&& test_on_destroying == 1,
		"flush on expiry %s: aborted without sending (%zu sent, err %d)",
		peer->name, test_sent_count - before, test_error);
	test_peer_window = window;
	utp_destroy(c.ctx);
}

// The peer sends its FIN with a window of 0 while libutp holds a packet, and
// opens the window at the end of the 4 s wait: the packet goes out, and the
// socket waits a round trip more for the ACK of it.
static void check_window_opens_late(const struct test_peer *peer)
{
	enum { RTT = 200, OPENS = 3900 };
	struct test_conn c = test_connected(peer, MTU, RTT, SYN_SEQ);
	uint32_t const window = test_peer_window;
	test_expect(utp_write(c.s, test_data, 100) == 100,
		"late window %s: write", peer->name);
	uint16_t const first = test_seq_of(test_sent);
	test_expect(utp_write(c.s, test_data, 50) == 50,
		"late window %s: write a held packet", peer->name);
	test_now_ms += RTT;
	test_peer_window = 0;
	test_conn_ack(&c, first);
	test_send_str(&c, TEST_ST_FIN, c.peer_seq++, NULL);
	utp_issue_deferred_acks(c.ctx);
	utp_close(c.s);
	size_t const before = test_sent_count;
	step_timeouts(c.ctx, OPENS);
	test_expect(test_sent_count == before,
		"late window %s: held while the window is 0", peer->name);
	test_peer_window = window;
	test_conn_ack(&c, first);
	uint16_t const held = (uint16_t)(first + 1);
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_DATA
		&& test_seq_of(test_sent) == held,
		"late window %s: the held packet goes out", peer->name);
	step_timeouts(c.ctx, RTT);
	test_expect(test_error < 0 && test_on_destroying == 0,
		"late window %s: open a round trip later (error %d)", peer->name, test_error);
	test_conn_ack(&c, held);
	test_now_ms += 60 * 1000;
	utp_check_timeouts(c.ctx);
	test_expect(test_error < 0 && test_on_destroying == 1,
		"late window %s: ends without an error (%d)", peer->name, test_error);
	utp_destroy(c.ctx);
}

// The peer's FIN can overtake its ACK of libutp's DATA: the socket, closed by
// the application or not, waits more than a round trip for the ACK. DATA that
// is never acked still ends the connection with UTP_ECONNRESET.
static void check_fin_before_ack(const struct test_peer *peer, int closes, int acked)
{
	enum { RTT = 200 };
	struct test_conn c = test_connected(peer, MTU, RTT, SYN_SEQ);
	test_expect(utp_write(c.s, test_data, 100) == 100,
		"fin before ack %s: write", peer->name);
	uint16_t const data = test_seq_of(test_sent);
	test_send_str(&c, TEST_ST_FIN, c.peer_seq++, NULL);
	if (closes) utp_close(c.s);
	test_now_ms += RTT;
	utp_check_timeouts(c.ctx);
	test_expect(test_error < 0 && test_on_destroying == 0,
		"fin before ack %s, closes %d: open after a round trip (err %d, gone %d)",
		peer->name, closes, test_error, test_on_destroying);
	if (acked) test_conn_ack(&c, data);
	test_now_ms += 60 * 1000;
	utp_check_timeouts(c.ctx);
	test_expect(test_error == (acked ? -1 : UTP_ECONNRESET)
		&& test_on_destroying == closes,
		"fin before ack %s, closes %d, acked %d: err %d, gone %d",
		peer->name, closes, acked, test_error, test_on_destroying);
	utp_destroy(c.ctx);
}

// utp_close() with DATA in flight: the FIN waits for it to be acked, follows
// it in seq_nr, and the socket goes once the FIN is acked.
static void check_close(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	(void)utp_write(c.s, test_data, 100);
	uint16_t const data = test_seq_of(test_sent);
	size_t const before = test_sent_count;
	utp_close(c.s);
	test_expect(test_sent_count == before, "close %s: the FIN waits for the DATA's ACK", peer->name);
	test_now_ms += 10;
	test_conn_ack(&c, data);
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_FIN
		&& test_seq_of(test_sent) == (uint16_t)(data + 1) && test_sent_len == TEST_HEADER,
		"close %s: then FIN, seq_nr %u, no payload", peer->name, test_seq_of(test_sent));
	test_now_ms += 10;
	test_conn_ack(&c, (uint16_t)(data + 1));
	test_now_ms += 500;
	utp_check_timeouts(c.ctx);
	test_expect(test_on_destroying == 1 && test_error < 0, "close %s: destroyed once the FIN is acked", peer->name);
	utp_destroy(c.ctx);
}

// A connection whose application has closed it: libutp's FIN is out, and every
// packet from the peer that test_conn_pkt() builds from now on acks it.
static struct test_conn closed_conn(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	utp_close(c.s);
	c.peer_ack = test_seq_of(test_sent);
	return c;
}

// The application hears nothing after its utp_close(), and the socket goes at
// the next utp_check_timeouts().
static void expect_gone(const struct test_conn *c, const char *what)
{
	test_expect(test_on_destroying == 0, "%s %s: not destroyed yet", what, c->peer->name);
	test_now_ms += 500;
	utp_check_timeouts(c->ctx);
	test_expect(test_on_destroying == 1, "%s %s: destroyed at the next check", what, c->peer->name);
	test_expect(test_read_len == 0 && test_on_eof == 0 && test_error < 0,
		"%s %s: nothing reported (%zu bytes read, %d EOF, error %d)", what, c->peer->name,
		test_read_len, test_on_eof, test_error);
	utp_destroy(c->ctx);
}

// The peer's FIN is the packet that acks libutp's FIN: it is acked at once,
// with a payload or without. Else the peer resends it, and gets a RESET.
static void check_fin_acks_fin(const struct test_peer *peer, const char *payload)
{
	const char *const what = payload ? "FIN with a payload acks FIN" : "FIN acks FIN";
	struct test_conn c = closed_conn(peer);
	size_t const before = test_sent_count;
	test_send_str(&c, TEST_ST_FIN, c.peer_seq, payload);
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_STATE
		&& test_ack_of(test_sent) == c.peer_seq, "%s %s: acked at once", what, peer->name);
	expect_gone(&c, what);
}

// The peer's DATA acks libutp's FIN: it is acked, though nobody reads it.
static void check_data_acks_fin(const struct test_peer *peer)
{
	struct test_conn c = closed_conn(peer);
	test_send_str(&c, TEST_ST_DATA, c.peer_seq, "ab");
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_type_of(test_sent) == TEST_ST_STATE && test_ack_of(test_sent) == c.peer_seq,
		"DATA acks FIN %s: acked", peer->name);
	expect_gone(&c, "DATA acks FIN");
}

// The peer's FIN is held for the DATA before it, and that DATA acks libutp's
// FIN: the ACK covers both.
static void check_data_before_held_fin_acks_fin(const struct test_peer *peer)
{
	struct test_conn c = closed_conn(peer);
	uint16_t const our_fin = c.peer_ack;
	uint16_t const fin = (uint16_t)(c.peer_seq + 1);
	c.peer_ack = (uint16_t)(our_fin - 1);
	test_send_str(&c, TEST_ST_FIN, fin, NULL);
	c.peer_ack = our_fin;
	size_t const before = test_sent_count;
	test_send_str(&c, TEST_ST_DATA, c.peer_seq, "ab");
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_STATE
		&& test_ack_of(test_sent) == fin,
		"DATA before a held FIN acks FIN %s: the held FIN is acked at once", peer->name);
	expect_gone(&c, "DATA before a held FIN acks FIN");
}

// The peer's FIN acks libutp's FIN, but overtook the DATA before it: a selective
// ACK reports it. The socket does not wait for the DATA. `arrives`: the DATA
// comes before the socket goes, and the FIN is acked.
static void check_early_fin_acks_fin(const struct test_peer *peer, int arrives)
{
	const char *const what = arrives
		? "early FIN acks FIN, then DATA" : "early FIN acks FIN, no DATA";
	struct test_conn c = closed_conn(peer);
	uint16_t const fin = (uint16_t)(c.peer_seq + 1);
	test_send_str(&c, TEST_ST_FIN, fin, NULL);
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_type_of(test_sent) == TEST_ST_STATE
		&& test_ack_of(test_sent) == (uint16_t)(fin - 2)
		&& test_sent[1] == 1 && test_be32(test_sent + TEST_HEADER + 2) == 0x01000000,
		"%s %s: a selective ACK of the FIN", what, peer->name);
	if (arrives) {
		test_send_str(&c, TEST_ST_DATA, c.peer_seq, "ab");
		test_expect(test_type_of(test_sent) == TEST_ST_STATE && test_ack_of(test_sent) == fin,
			"%s %s: the FIN is acked", what, peer->name);
	}
	expect_gone(&c, what);
}

// The peer is gone once both FINs are acked: a RESET, or an ICMP error on
// libutp's last ACK, is no error of a connection that ended well.
static void check_error_after_fins(const struct test_peer *peer, int icmp)
{
	struct test_conn c = closed_conn(peer);
	test_send_str(&c, TEST_ST_FIN, c.peer_seq, NULL);
	if (icmp)
		test_expect(utp_process_icmp_error(c.ctx, test_sent, test_sent_len,
			(const struct sockaddr *)&peer->ss, peer->len) == 1,
			"ICMP error after both FINs %s: recognised", peer->name);
	else
		test_send_str(&c, TEST_ST_RESET, (uint16_t)(c.peer_seq + 1), NULL);
	expect_gone(&c, icmp ? "ICMP error after both FINs" : "RESET after both FINs");
}

// An unacked FIN is resent like DATA.
static void check_fin_resent(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	utp_close(c.s);
	test_expect(test_type_of(test_sent) == TEST_ST_FIN, "fin resent %s: an idle socket sends FIN at once",
		peer->name);
	uint16_t const fin = test_seq_of(test_sent);
	size_t const before = test_sent_count;
	for (int i = 0; i < 4 && test_sent_count == before; i++) {
		test_now_ms += 500;
		utp_check_timeouts(c.ctx);
	}
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_FIN && test_seq_of(test_sent) == fin,
		"fin resent %s: the FIN again after the timeout", peer->name);
	utp_destroy(c.ctx);
}

// RESET on the receive id ends the connection with UTP_ECONNRESET; from
// another port, on another id, or with a broken extension chain, it is
// ignored.
static void check_reset(const struct test_peer *peer, int ext)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	struct test_pkt rst = test_conn_pkt(&c, TEST_ST_RESET, c.peer_seq);
	rst.ext = ext;
	struct test_peer const elsewhere = test_other_port(peer);
	test_receive_pkt(c.ctx, &elsewhere, &rst);
	rst.conn_id = (uint16_t)(c.conn_id + 7);
	test_receive_pkt(c.ctx, c.peer, &rst);
	uint8_t truncated[TEST_HEADER] = {
		TEST_ST_RESET << 4 | 1, 3, (uint8_t)(c.conn_id >> 8), (uint8_t)c.conn_id,
	};
	int const taken = utp_process_udp(c.ctx, truncated, sizeof truncated,
		(const struct sockaddr *)&peer->ss, peer->len);
	test_expect(taken == 0 && test_error < 0 && utp_write(c.s, test_data, 10) == 10,
		"reset %s, extension %d: stray or broken RESET is ignored (taken %d)", peer->name, ext, taken);
	rst.conn_id = c.conn_id;
	test_receive_pkt(c.ctx, c.peer, &rst);
	test_expect(test_error == UTP_ECONNRESET, "reset %s, extension %d: UTP_ECONNRESET (%d)",
		peer->name, ext, test_error);
	test_expect(utp_write(c.s, test_data, 10) == 0, "reset %s, extension %d: no more writes", peer->name, ext);
	test_error = -1;
	test_receive_pkt(c.ctx, c.peer, &rst);
	test_expect(test_error < 0, "reset %s, extension %d: a second RESET reports no error (%d)",
		peer->name, ext, test_error);
	utp_destroy(c.ctx);
}

// Closed while connecting, and the SYN is never answered: no RESET came, so no
// error is reported, and the socket is freed.
static void check_close_while_connecting(const struct test_peer *peer)
{
	utp_context *ctx = test_context(MTU);
	test_track(ctx);
	utp_close(test_connect(ctx, peer));
	test_now_ms += 60 * 1000;
	utp_check_timeouts(ctx);
	test_expect(test_error < 0, "close while connecting %s: no error (%d)", peer->name, test_error);
	test_expect(test_on_destroying == 1, "close while connecting %s: freed %d times, want 1", peer->name,
		test_on_destroying);
	utp_destroy(ctx);
}

// Closed while connecting, then a RESET: no error, and the socket is freed.
static void check_reset_after_close(const struct test_peer *peer)
{
	utp_context *ctx = test_context(MTU);
	test_track(ctx);
	utp_socket *s = test_connect(ctx, peer);
	struct test_pkt const rst = test_pkt(TEST_ST_RESET, test_conn_id_of(test_sent), 300, test_seq_of(test_sent));
	utp_close(s);
	test_receive_pkt(ctx, peer, &rst);
	test_expect(test_error < 0, "reset after close %s: no error (%d)", peer->name, test_error);
	test_now_ms += 60 * 1000;
	utp_check_timeouts(ctx);
	test_expect(test_on_destroying == 1, "reset after close %s: freed %d times, want 1", peer->name,
		test_on_destroying);
	utp_destroy(ctx);
}

// A receive-only connection with no RTT sample whose handshake timed out raises
// its fallback RTO: close wait scales to 3 * fallback_rto so a peer's resent
// FIN is still acked instead of answered with ST_RESET.
static void check_close_wait_fallback_rto(const struct test_peer *peer)
{
	struct test_conn c = test_syn_sent(peer, MTU, SYN_SEQ);
	// 2 SYN resends (at +1 s and +3 s) back retransmit_timeout to 4 s.
	step_timeouts(c.ctx, 3500);
	test_conn_ack(&c, SYN_SEQ);
	test_expect(test_on_connect == 1 && utp_get_rtt(c.s, NULL) == -1,
		"close wait fallback %s: connected without an RTT sample", peer->name);
	uint16_t const fin = c.peer_seq++;
	test_send_str(&c, TEST_ST_FIN, fin, NULL);
	utp_issue_deferred_acks(c.ctx);
	utp_close(c.s);
	// Fallback RTO 4 s -> close wait is 3 * 4 s = 12 s, above the 4 s floor.
	step_timeouts(c.ctx, 11000);
	test_expect(test_on_destroying == 0,
		"close wait fallback %s: still open at 11 s", peer->name);
	expect_fin_acked(&c, fin, "close wait fallback");
	test_now_ms += 1000;
	utp_check_timeouts(c.ctx);
	test_expect(test_on_destroying == 1,
		"close wait fallback %s: destroyed at 12 s", peer->name);
	utp_destroy(c.ctx);
}

static void check_all(const struct test_peer *peer)
{
	check_fin(peer, 0);
	check_fin(peer, 3);
	check_fin_out_of_order(peer);
	check_fin_wrap(peer);
	check_close_after_fin(peer);
	check_close(peer);
	check_late_fin_resend(peer, 0);
	check_late_fin_resend(peer, 1);
	check_resend_after_fin(peer);
	check_dupack_resend_extends_wait(peer);
	check_acks_extend_wait(peer, 0);
	check_acks_extend_wait(peer, 1);
	check_close_wait_bounds(peer);
	check_close_wait_fallback_rto(peer);
	check_fin_in_window_probe(peer);
	check_answer_in_window_probe(peer);
	check_flush_not_on_expiry(peer);
	check_window_opens_late(peer);
	for (int closes = 0; closes < 2; closes++)
		for (int acked = 0; acked < 2; acked++)
			check_fin_before_ack(peer, closes, acked);
	check_fin_acks_fin(peer, NULL);
	check_fin_acks_fin(peer, "ab");
	check_data_acks_fin(peer);
	check_data_before_held_fin_acks_fin(peer);
	check_early_fin_acks_fin(peer, 0);
	check_early_fin_acks_fin(peer, 1);
	check_error_after_fins(peer, 0);
	check_error_after_fins(peer, 1);
	check_fin_resent(peer);
	check_reset(peer, 0);
	check_reset(peer, 3);
	check_close_while_connecting(peer);
	check_reset_after_close(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
