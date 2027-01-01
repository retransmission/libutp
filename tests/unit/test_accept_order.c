/*
 * UTP_ON_ACCEPT gives the application the socket of a connection a peer opens
 * before the SYN-ACK goes out. So whatever happens while UTP_SENDTO has the
 * SYN-ACK is about a socket the application holds, and has to close.
 */
#include "utp_test.h"

#include <string.h>

// SYN_ACK_SEQ: the seq_nr of the SYN-ACK; WINDOW: more than UTP_RCVBUF's default, 1 MiB
enum { ID = 0x2000, SYN_SEQ = 300, SYN_ACK_SEQ = 1000, WINDOW = 2 << 20 };

// The callbacks about the socket, in order: Accept, Error, Read, UTP_STATE_EOF (F),
// UTP_STATE_DESTROYING (D)
static char events[8];
static const struct test_peer *the_peer;
// Called in UTP_ON_ACCEPT and UTP_ON_ERROR, if set; open_from() clears them
static void (*in_accept)(utp_callback_arguments *a), (*in_error)(utp_callback_arguments *a);
// UTP_ON_OVERHEAD_STATISTICS for a socket the application holds, and for any other
static int overhead_received, overhead_sent, overhead_unknown;

static void add_event(char event)
{
	size_t const len = strlen(events);
	if (len + 1 < sizeof events) events[len] = event;
}

static uint64_t on_accept(utp_callback_arguments *a)
{
	add_event('A');
	test_accepted = a->socket;
	if (in_accept != NULL) in_accept(a);
	return 0;
}

static uint64_t on_error(utp_callback_arguments *a)
{
	add_event('E');
	test_error = a->error_code;
	if (in_error != NULL) in_error(a);
	return 0;
}

static uint64_t on_read(utp_callback_arguments *a)
{
	(void)a;
	add_event('R');
	return 0;
}

static uint64_t on_state_change(utp_callback_arguments *a)
{
	if (a->state == UTP_STATE_EOF) add_event('F');
	if (a->state == UTP_STATE_DESTROYING) add_event('D');
	return 0;
}

static uint64_t on_overhead(utp_callback_arguments *a)
{
	if (a->socket != test_accepted) ++overhead_unknown;
	else if (a->send) ++overhead_sent;
	else ++overhead_received;
	return 0;
}

// The peer's DATA, `ahead` packets past its first.
static void receive_data(utp_context *ctx, uint16_t ahead)
{
	struct test_pkt data = test_pkt(TEST_ST_DATA, ID + 1, (uint16_t)(SYN_SEQ + 1 + ahead),
		SYN_ACK_SEQ - 1);
	data.data = test_data;
	data.len = 5;
	test_receive_pkt(ctx, the_peer, &data);
}

static void icmp_on_syn_ack(utp_callback_arguments *a)
{
	test_sendto_hook = NULL;
	int const recognised = utp_process_icmp_error(a->context, a->buf, a->len,
		(const struct sockaddr *)&the_peer->ss, the_peer->len);
	test_expect(test_type_of(a->buf) == TEST_ST_STATE && recognised == 1,
		"%s: an ICMP error about the SYN-ACK", the_peer->name);
}

static void data_on_syn_ack(utp_callback_arguments *a)
{
	test_sendto_hook = NULL;
	receive_data(a->context, 0);
}

static void fin_on_syn_ack(utp_callback_arguments *a)
{
	test_sendto_hook = NULL;
	struct test_pkt const fin = test_pkt(TEST_ST_FIN, ID + 1, SYN_SEQ + 1, SYN_ACK_SEQ - 1);
	test_receive_pkt(a->context, the_peer, &fin);
}

static void data_past_a_hole(utp_callback_arguments *a) { receive_data(a->context, 1); }
static void close_socket(utp_callback_arguments *a) { utp_close(a->socket); }
static void raise_window(utp_callback_arguments *a)
{
	utp_setsockopt(a->socket, UTP_RCVBUF, WINDOW);
	utp_read_drained(a->socket);
}

// `peer` opens a connection to libutp; `on_syn_ack` runs in UTP_SENDTO of the SYN-ACK.
static utp_context *open_from(const struct test_peer *peer,
	void (*on_syn_ack)(utp_callback_arguments *a))
{
	utp_context *ctx = test_context(1452);
	utp_set_callback(ctx, UTP_ON_ACCEPT, on_accept);
	utp_set_callback(ctx, UTP_ON_ERROR, on_error);
	utp_set_callback(ctx, UTP_ON_READ, on_read);
	utp_set_callback(ctx, UTP_ON_STATE_CHANGE, on_state_change);
	utp_set_callback(ctx, UTP_ON_OVERHEAD_STATISTICS, on_overhead);
	test_set_random(ctx, SYN_ACK_SEQ);
	memset(events, 0, sizeof events);
	overhead_received = overhead_sent = overhead_unknown = 0;
	the_peer = peer;
	test_sendto_hook = on_syn_ack;
	struct test_pkt const syn = test_pkt(TEST_ST_SYN, ID, SYN_SEQ, 0);
	test_receive_pkt(ctx, peer, &syn);
	in_accept = in_error = NULL;
	return ctx;
}

static void expect_events(const char *what, const char *want)
{
	test_expect(strcmp(events, want) == 0, "%s %s: callbacks %s, want %s", what, the_peer->name,
		events, want);
}

static void expect_syn_ack(const char *what)
{
	test_expect(test_sent_count == 1 && test_type_of(test_sent) == TEST_ST_STATE
		&& test_ack_of(test_sent) == SYN_SEQ, "%s %s: one packet goes out, the SYN-ACK", what,
		the_peer->name);
}

static void check_timeouts(utp_context *ctx)
{
	test_now_ms += 1000;
	utp_check_timeouts(ctx);
}

// The application closes the socket some time after the error.
static void check_error(const struct test_peer *peer)
{
	utp_context *ctx = open_from(peer, icmp_on_syn_ack);
	expect_events("error", "AE");
	test_expect(test_error == UTP_ECONNRESET, "error %s: error %d, want ECONNRESET", peer->name,
		test_error);
	check_timeouts(ctx);
	expect_events("error, still open", "AE");
	utp_close(test_accepted);
	check_timeouts(ctx);
	expect_events("error, closed", "AED");
	utp_destroy(ctx);
}

// The application closes the socket in UTP_ON_ERROR.
static void check_close_on_error(const struct test_peer *peer)
{
	in_error = close_socket;
	utp_context *ctx = open_from(peer, icmp_on_syn_ack);
	check_timeouts(ctx);
	expect_events("close on error", "AED");
	utp_destroy(ctx);
}

// The application closes the socket in UTP_ON_ACCEPT: the peer still gets its
// SYN-ACK, and an error about it is not reported.
static void check_close_on_accept(const struct test_peer *peer)
{
	in_accept = close_socket;
	utp_context *ctx = open_from(peer, icmp_on_syn_ack);
	expect_syn_ack("close on accept");
	check_timeouts(ctx);
	expect_events("close on accept", "AD");
	utp_destroy(ctx);
}

// The peer answers the SYN-ACK before UTP_SENDTO returns, as over an in-memory link.
static void check_answer(const struct test_peer *peer)
{
	utp_context *ctx = open_from(peer, data_on_syn_ack);
	expect_events("data", "AR");
	utp_destroy(ctx);
	ctx = open_from(peer, fin_on_syn_ack);
	expect_events("fin", "AF");
	utp_destroy(ctx);
}

// The application receives in UTP_ON_ACCEPT: DATA past a hole is held before the
// SYN-ACK goes out, so the SYN-ACK has a selective ACK of it.
static void check_hole(const struct test_peer *peer)
{
	in_accept = data_past_a_hole;
	utp_context *ctx = open_from(peer, NULL);
	expect_events("hole", "A");
	expect_syn_ack("hole");
	test_expect(test_sent_len == TEST_HEADER + 6 && test_sent[1] == 1
		&& test_sent[TEST_HEADER + 2] == 1, "hole %s: the SYN-ACK selectively acks the DATA held",
		peer->name);
	receive_data(ctx, 0);
	expect_events("hole, filled", "ARR");
	utp_destroy(ctx);
}

// The application raises the receive window in UTP_ON_ACCEPT: the SYN-ACK
// advertises it, and is the only packet sent.
static void check_window(const struct test_peer *peer)
{
	in_accept = raise_window;
	utp_context *ctx = open_from(peer, NULL);
	utp_issue_deferred_acks(ctx);
	expect_syn_ack("window");
	test_expect(test_wnd_size_of(test_sent) == WINDOW, "window %s: the SYN-ACK advertises it",
		peer->name);
	utp_destroy(ctx);
}

// The overhead of the SYN and of the SYN-ACK is reported once each, for a socket
// the application holds.
static void check_overhead(const struct test_peer *peer)
{
	utp_context *ctx = open_from(peer, NULL);
	test_expect(overhead_received == 1 && overhead_sent == 1 && overhead_unknown == 0,
		"overhead %s: %d reports of the SYN, %d of the SYN-ACK, %d without the socket", peer->name,
		overhead_received, overhead_sent, overhead_unknown);
	utp_destroy(ctx);
}

static void checks(const struct test_peer *peer)
{
	check_error(peer);
	check_close_on_error(peer);
	check_close_on_accept(peer);
	check_answer(peer);
	check_hole(peer);
	check_window(peer);
	check_overhead(peer);
}

int main(void)
{
	return test_each_family(checks);
}
