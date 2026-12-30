/*
 * The congestion window (max_window) stops growing at twice the peer's window, in slow start and
 * after it. One loss cut then does not take it below the peer's window, and it grows again once
 * that window opens.
 */
#include "utp_test.h"

enum {
	MTU = 576, SYN_SEQ = 0x1001, RTT_MS = 10, PEER_WINDOW = 20000,
	EXIT_DELAY_US = 81000, // 80 ms over the base delay, more than three quarters of the target
	EXIT_RTT_MS = 90, // libutp takes no delay longer than the round trip
	EXIT_ROUNDS = 3 // CUR_DELAY_SIZE in utp_socket.h: libutp takes the lowest of so many delays
};

static void check_growth(const struct test_peer *peer, int slow_start)
{
	const char *const what = slow_start ? "from slow start" : "after slow start";
	struct test_conn c = test_connected(peer, MTU, RTT_MS, SYN_SEQ);
	test_peer_window = PEER_WINDOW;
	if (!slow_start) {
		for (int i = 0; i < EXIT_ROUNDS; ++i)
			(void)test_conn_round_trip(&c, EXIT_RTT_MS, EXIT_DELAY_US);
		long const before = test_max_window;
		test_conn_grow(&c, 1);
		test_expect(before > 3000 && test_max_window <= before + 3000,
			"%s %s: max_window no longer doubles, %ld to %ld",
			what, peer->name, before, test_max_window);
	}

	test_conn_grow(&c, 100);
	test_expect(test_max_window == 2 * PEER_WINDOW,
		"%s %s: max_window grows to twice the peer's window, now %ld",
		what, peer->name, test_max_window);

	uint16_t first;
	(void)test_conn_fill(&c, &first);
	test_now_ms += RTT_MS;
	test_conn_sack_lost(&c, first);
	test_expect(test_max_window < 2 * PEER_WINDOW && test_max_window >= PEER_WINDOW,
		"%s %s: a loss cuts max_window to %ld, not below the peer's window",
		what, peer->name, test_max_window);

	test_peer_window = 1024 * 1024;
	test_conn_grow(&c, 100);
	test_expect(test_max_window > 3 * PEER_WINDOW,
		"%s %s: once the peer's window opens, max_window grows to %ld",
		what, peer->name, test_max_window);
	utp_destroy(c.ctx);
}

// One ACK for each flight shows what the flight left of the peer's window. A window update follows
// once the peer's application has read the flight.
static void check_one_ack(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, RTT_MS, SYN_SEQ);
	for (int i = 0; i < 100; ++i) {
		uint16_t first;
		size_t const packets = test_conn_fill(&c, &first);
		uint16_t const last = test_seq_of(test_sent);
		test_now_ms += RTT_MS;
		test_peer_window = PEER_WINDOW - (uint32_t)packets * (MTU - TEST_HEADER);
		test_conn_ack(&c, last);
		test_peer_window = PEER_WINDOW;
		test_conn_ack(&c, last);
	}
	test_expect(test_max_window == 2 * PEER_WINDOW,
		"one ACK %s: max_window grows to twice the peer's window, now %ld",
		peer->name, test_max_window);
	utp_destroy(c.ctx);
}

// The peer's window shrinks under a flight in slow start. The first ACK that shows the smaller
// window can still add what it acks, here one packet. Later ACKs add nothing.
static void check_shrink(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, RTT_MS, SYN_SEQ);
	test_conn_grow(&c, 5);
	long const before = test_max_window;
	test_expect(before > 2 * PEER_WINDOW, "shrink %s: max_window starts at %ld", peer->name, before);

	uint16_t first;
	(void)test_conn_fill(&c, &first);
	uint16_t const end = (uint16_t)(test_seq_of(test_sent) + 1);
	test_now_ms += RTT_MS;
	test_peer_window = PEER_WINDOW;
	for (uint16_t seq = first; seq != end; ++seq)
		test_conn_ack(&c, seq);
	test_expect(test_max_window >= before && test_max_window <= before + MTU,
		"shrink %s: max_window stays near %ld, now %ld", peer->name, before, test_max_window);
	utp_destroy(c.ctx);
}

static void check_all(const struct test_peer *peer)
{
	check_growth(peer, 1);
	check_growth(peer, 0);
	check_one_ack(peer);
	check_shrink(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
