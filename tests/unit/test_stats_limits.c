/*
 * utp_get_stats()'s *_limited_ms: where a sender's time went. Data waits
 * for the congestion window or for the peer's receive window, or the
 * window has room and the app has nothing more to send.
 */
#include "utp_test.h"

enum { MTU = 576, SYN_SEQ = 0x1001 };

struct limits {
	uint32_t cwnd, rwnd, app;
};

// The *_limited_ms stats now, up to the clock at test_now_ms.
static struct limits limits_now(struct test_conn *c)
{
	utp_check_timeouts(c->ctx);
	utp_socket_stats const *st = utp_get_stats(c->s);
	struct limits l = { st->cwnd_limited_ms, st->rwnd_limited_ms, st->app_limited_ms };
	return l;
}

// What 100 ms after `before` added to each stat.
static struct limits after_100ms(struct test_conn *c, struct limits before)
{
	test_now_ms += 100;
	struct limits l = limits_now(c);
	struct limits d = { l.cwnd - before.cwnd, l.rwnd - before.rwnd, l.app - before.app };
	return d;
}

static void expect(const struct test_peer *peer, const char *what, struct limits d, uint32_t cwnd, uint32_t rwnd,
	uint32_t app)
{
	test_expect(d.cwnd == cwnd && d.rwnd == rwnd && d.app == app,
		"%s %s: %u ms by cwnd, %u by peer window, %u by app (want %u, %u, %u)", what, peer->name, d.cwnd,
		d.rwnd, d.app, cwnd, rwnd, app);
}

static void check_limits(const struct test_peer *peer)
{
	// Nothing is counted before the first write.
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	struct limits const zero = { 0, 0, 0 };
	expect(peer, "before a write", after_100ms(&c, zero), 0, 0, 0);

	// Data waits for the congestion window.
	uint16_t first;
	(void)test_conn_fill(&c, &first);
	uint16_t const last = test_seq_of(test_sent);
	expect(peer, "window full", after_100ms(&c, limits_now(&c)), 100, 0, 0);

	// All acked, and the app has nothing more.
	test_conn_ack(&c, last);
	expect(peer, "all acked", after_100ms(&c, limits_now(&c)), 0, 0, 100);

	// One small packet in flight, with room for more.
	(void)utp_write(c.s, test_data, 100);
	expect(peer, "room left", after_100ms(&c, limits_now(&c)), 0, 0, 100);
	test_conn_ack(&c, test_seq_of(test_sent));

	// The congestion window grows past the 3000 bytes the peer advertises.
	test_conn_grow(&c, 5);
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.window = 3000;
	test_receive_pkt(c.ctx, c.peer, &p);
	(void)test_conn_fill(&c, &first);
	expect(peer, "peer window", after_100ms(&c, limits_now(&c)), 0, 100, 0);
	utp_destroy(c.ctx);
}

// The peer's window has room for the write, but not for the packet that Nagle holds as well.
static void check_held_packet(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, 0, SYN_SEQ);
	test_expect(utp_write(c.s, test_data, 300) == 300 && utp_write(c.s, test_data, 100) == 100,
		"held packet %s: 300 bytes in flight, 100 held", peer->name);
	test_peer_window = 500;
	test_conn_ack(&c, c.peer_ack);
	struct limits const before = limits_now(&c);
	test_expect(utp_write(c.s, test_data, 150) == 0, "held packet %s: 150 more wait", peer->name);
	expect(peer, "held packet", after_100ms(&c, before), 0, 100, 0);
	utp_destroy(c.ctx);
}

static void check_family(const struct test_peer *peer)
{
	check_limits(peer);
	check_held_packet(peer);
}

int main(void)
{
	return test_each_family(check_family);
}
