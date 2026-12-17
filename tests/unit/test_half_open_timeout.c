/*
 * An accepted connection is half open until the peer shows that it got the
 * SYN-ACK. libutp reports UTP_ETIMEDOUT 30 s after the SYN, or after the last
 * repeated SYN it answered. The application holds the socket since
 * UTP_ON_ACCEPT: it may close it before, during or after that error.
 */
#include "utp_test.h"

enum { ID = 0x2000, SYN_SEQ = 300, TIMEOUT_MS = 30000 };

// utp_check_timeouts() every 100 ms for `ms` ms
static void idle(utp_context *ctx, uint64 ms)
{
	for (uint64 const end = test_now_ms + ms; test_now_ms < end;) {
		test_now_ms += 100;
		utp_check_timeouts(ctx);
	}
}

// The application closes the socket after the error.
static void check_timeout(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, SYN_SEQ);
	size_t const sent = test_sent_count;
	idle(c.ctx, TIMEOUT_MS - 100);
	test_expect(test_error < 0, "timeout %s: no error before the timeout", peer->name);
	idle(c.ctx, 100);
	test_expect(test_error == UTP_ETIMEDOUT && test_sent_count == sent,
		"timeout %s: UTP_ETIMEDOUT at the timeout, nothing sent (%d)", peer->name, test_error);
	test_error = -1;
	idle(c.ctx, TIMEOUT_MS);
	test_expect(test_error < 0 && test_on_destroying == 0, "timeout %s: one error, the socket kept for utp_close()",
		peer->name);
	utp_close(c.s);
	idle(c.ctx, 100);
	test_expect(test_on_destroying == 1, "timeout %s: utp_close() after the error frees the socket", peer->name);
	utp_destroy(c.ctx);
}

static uint64 close_on_error(utp_callback_arguments *a)
{
	test_error = a->error_code;
	utp_close(a->socket);
	return 0;
}

// The application closes the socket in UTP_ON_ERROR.
static void check_close_on_error(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, SYN_SEQ);
	utp_set_callback(c.ctx, UTP_ON_ERROR, close_on_error);
	idle(c.ctx, TIMEOUT_MS);
	test_expect(test_error == UTP_ETIMEDOUT && test_on_destroying == 1,
		"close on error %s: the socket is freed at the error (%d, %d freed)", peer->name, test_error,
		test_on_destroying);
	utp_destroy(c.ctx);
}

// The application closes the socket before the timeout.
static void check_close_before(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, SYN_SEQ);
	idle(c.ctx, TIMEOUT_MS / 2);
	utp_close(c.s);
	idle(c.ctx, TIMEOUT_MS);
	test_expect(test_error < 0 && test_on_destroying == 1, "close before %s: freed, no error (%d)", peer->name,
		test_error);
	utp_destroy(c.ctx);
}

// Each repeated SYN libutp answers, at most 4, starts the timeout again.
static void check_repeated_syn(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, SYN_SEQ);
	struct test_pkt const syn = test_pkt(TEST_ST_SYN, ID, SYN_SEQ, 0);
	for (int i = 0; i < 5; i++) {
		idle(c.ctx, TIMEOUT_MS - 1000);
		size_t const sent = test_sent_count;
		test_receive_pkt(c.ctx, peer, &syn);
		test_expect(test_error < 0 && test_sent_count == sent + (i < 4),
			"repeated syn %s: no error at SYN %d, %s", peer->name, i + 1, i < 4 ? "answered" : "not answered");
	}
	// the fifth SYN is not answered: the timeout counts from the fourth
	idle(c.ctx, 900);
	test_expect(test_error < 0, "repeated syn %s: no error 100 ms before the timeout", peer->name);
	idle(c.ctx, 100);
	test_expect(test_error == UTP_ETIMEDOUT, "repeated syn %s: UTP_ETIMEDOUT at the timeout", peer->name);
	utp_close(c.s);
	utp_destroy(c.ctx);
}

// The peer's DATA connects: the half-open timeout is gone.
static void check_connected(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, SYN_SEQ);
	idle(c.ctx, TIMEOUT_MS / 2);
	struct test_pkt data = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq);
	data.data = (const byte *)"hello";
	data.len = 5;
	test_receive_pkt(c.ctx, peer, &data);
	test_expect(test_read_len == 5, "connected %s: DATA connects", peer->name);
	idle(c.ctx, 2 * TIMEOUT_MS);
	test_expect(test_error < 0 && !test_last_mtu("TIMEOUT").seen, "connected %s: no timeout while idle (%d)",
		peer->name, test_error);
	size_t const sent = test_sent_count;
	test_expect(utp_write(c.s, test_data, 100) == 100 && test_sent_count == sent + 1
		&& test_type_of(test_sent) == TEST_ST_DATA, "connected %s: a write goes out", peer->name);
	utp_destroy(c.ctx);
}

static void checks(const struct test_peer *peer)
{
	check_timeout(peer);
	check_close_on_error(peer);
	check_close_before(peer);
	check_repeated_syn(peer);
	check_connected(peer);
}

int main(void)
{
	return test_each_family(checks);
}
