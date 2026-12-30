#include "utp_test.h"

#include <string.h>

// A callback may connect while libutp walks the socket map:
// - in utp_check_timeouts(), the sweep still reaches each socket that was there, once;
// - in UTP_STATE_DESTROYING during a sweep, the dying socket is detached from utp_sockets,
//   last_utp_socket and ack_sockets before the callback runs;
// - in utp_destroy(), any sockets opened in UTP_STATE_DESTROYING are deleted too.

enum { SOCKETS = 16, ADDED = 128, ID = 0x2000 };

static uint16_t ids[SOCKETS];
static int resends[SOCKETS];
static int added;
static utp_socket *dying;

static void connect_many(utp_context *ctx)
{
	void (*const saved)(utp_callback_arguments *) = test_sendto_hook;
	test_sendto_hook = NULL;
	for (int i = 0; i < ADDED; i++)
		(void)test_connect(ctx, &test_ipv4);
	test_sendto_hook = saved;
}

static void on_resent_syn(utp_callback_arguments *a)
{
	if (test_type_of(a->buf) != TEST_ST_SYN)
		return;
	for (int i = 0; i < SOCKETS; i++)
		if (test_conn_id_of(a->buf) == ids[i])
			resends[i]++;
	if (added)
		return;
	added = 1;
	connect_many(a->context);
}

static void on_sweep_destroying(utp_socket *s, int state)
{
	if (state != UTP_STATE_DESTROYING || s != dying)
		return;
	test_on_state = NULL;
	utp_context *ctx = utp_get_context(s);

	size_t const before_acks = test_sent_count;
	utp_issue_deferred_acks(ctx);
	test_expect(test_sent_count == before_acks,
		"deferred ACKs during UTP_STATE_DESTROYING: %zu, want 0",
		test_sent_count - before_acks);

	// Reuse the dying socket's receive id, then deliver its SYN-ACK: must not hit last_utp_socket.
	test_set_random(ctx, ID + 1);
	(void)test_connect(ctx, &test_ipv4);
	struct test_pkt const synack = test_pkt(TEST_ST_STATE, ID + 1, 500, test_seq_of(test_sent));
	test_receive_pkt(ctx, &test_ipv4, &synack);

	connect_many(ctx);
}

static void on_destroy_all(utp_socket *s, int state)
{
	if (state != UTP_STATE_DESTROYING)
		return;
	test_on_state = NULL;
	connect_many(utp_get_context(s));
}

static void sweep_with_syns(utp_context *ctx, const char *what, int add_on_resend)
{
	test_set_random(ctx, 1);
	memset(resends, 0, sizeof resends);
	added = !add_on_resend;
	for (int i = 0; i < SOCKETS; i++) {
		(void)test_connect(ctx, &test_ipv4);
		ids[i] = test_conn_id_of(test_sent);
	}

	// past the SYN's timeout of 1 s
	test_sendto_hook = on_resent_syn;
	test_now_ms += 1500;
	utp_check_timeouts(ctx);
	test_sendto_hook = NULL;

	test_expect(added, "%s: a SYN was resent", what);
	for (int i = 0; i < SOCKETS; i++)
		test_expect(resends[i] == 1, "%s: socket %d resent %d times, not once",
			what, i, resends[i]);
}

static void check_connect_in_timeout_sweep(void)
{
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	sweep_with_syns(ctx, "timeout sweep", 1);
	utp_destroy(ctx);
}

static void check_connect_in_destroy_sweep(void)
{
	struct test_conn c = test_accept(&test_ipv4, ID, 300);
	// Puts c.s in last_utp_socket and ack_sockets before closing it to CS_DESTROY.
	test_send_seq(&c, c.peer_seq++, 5);
	test_conn_icmp(&c, c.syn);
	utp_close(c.s);

	dying = c.s;
	test_on_state = on_sweep_destroying;
	sweep_with_syns(c.ctx, "destroy sweep", 0);
	test_on_state = NULL;

	test_expect(test_on_connect == 1,
		"new socket reusing id connected: %d, want 1", test_on_connect);
	test_expect(test_on_destroying == 1, "destroyed %d sockets in sweep", test_on_destroying);
	utp_destroy(c.ctx);
}

static void check_connect_in_utp_destroy(void)
{
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	test_set_random(ctx, 1);
	(void)test_connect(ctx, &test_ipv4);
	(void)test_connect(ctx, &test_ipv4);

	test_on_state = on_destroy_all;
	utp_destroy(ctx);
	test_on_state = NULL;
	test_expect(test_on_destroying == 2 + ADDED,
		"utp_destroy destroyed %d sockets, want %d", test_on_destroying, 2 + ADDED);
}

int main(void)
{
	check_connect_in_timeout_sweep();
	check_connect_in_destroy_sweep();
	check_connect_in_utp_destroy();
	return test_result();
}
