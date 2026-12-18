/*
 * utp_deferred_ack_count() and utp_ack_delay_budget_us(): what a caller
 * that delays reading packets needs to know about the ACKs it holds back.
 */
#include "utp_test.h"

enum { MTU = 1452, SYN_SEQ = 0x2001, RTT_MS = 50 };

// Long enough that no window limits a budget below it.
#define MAX_US 10000000ULL

static void check_count(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, RTT_MS, SYN_SEQ);
	test_expect(utp_deferred_ack_count(c.ctx) == 0, "connected %s: %zu deferred ACKs (want 0)", peer->name,
		utp_deferred_ack_count(c.ctx));

	struct test_pkt p = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq++);
	p.data = test_data;
	p.len = 10;
	test_receive_pkt(c.ctx, c.peer, &p);
	test_expect(utp_deferred_ack_count(c.ctx) == 1, "DATA %s: %zu deferred ACKs (want 1)", peer->name,
		utp_deferred_ack_count(c.ctx));

	utp_issue_deferred_acks(c.ctx);
	test_expect(utp_deferred_ack_count(c.ctx) == 0, "issued %s: %zu deferred ACKs (want 0)", peer->name,
		utp_deferred_ack_count(c.ctx));
	utp_destroy(c.ctx);
}

static void check_budget(const struct test_peer *peer)
{
	utp_context *ctx = test_context(MTU);
	uint64 b = utp_ack_delay_budget_us(ctx, 0, MAX_US);
	test_expect(b == MAX_US, "no socket %s: budget %llu (want max)", peer->name, (unsigned long long)b);
	(void)test_connect(ctx, peer);
	b = utp_ack_delay_budget_us(ctx, 0, MAX_US);
	test_expect(b == 0, "connecting %s: budget %llu (want 0)", peer->name, (unsigned long long)b);
	utp_destroy(ctx);

	struct test_conn a = test_accept(peer, 0x3001, 500);
	b = utp_ack_delay_budget_us(a.ctx, 0, MAX_US);
	test_expect(b == 0, "accepted %s, before its first DATA: budget %llu (want 0)", peer->name,
		(unsigned long long)b);
	utp_destroy(a.ctx);

	struct test_conn c = test_connected(peer, MTU, RTT_MS, SYN_SEQ);
	b = utp_ack_delay_budget_us(c.ctx, 0, MAX_US);
	test_expect(b == MAX_US, "idle %s: budget %llu (want max)", peer->name, (unsigned long long)b);

	// A window of two packets, one in flight (the small write goes out padded, as an MTU
	// probe): no room for the next one.
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.window = 2 * MTU;
	test_receive_pkt(c.ctx, c.peer, &p);
	(void)utp_write(c.s, test_data, 100);
	b = utp_ack_delay_budget_us(c.ctx, 0, MAX_US);
	test_expect(b == 0, "two-packet window %s: budget %llu (want 0)", peer->name, (unsigned long long)b);
	test_conn_ack(&c, test_seq_of(test_sent));

	// One small packet in a grown window: room to wait, more while a wait already stretches
	// the cycle.
	test_conn_grow(&c, 5);
	(void)utp_write(c.s, test_data, 100);
	uint64 const now = utp_ack_delay_budget_us(c.ctx, 0, MAX_US);
	uint64 const waiting = utp_ack_delay_budget_us(c.ctx, 10000, MAX_US);
	test_expect(now > 0 && now < MAX_US, "one packet %s: budget %llu (want 0 < b < max)", peer->name,
		(unsigned long long)now);
	test_expect(waiting > now, "one packet %s: budget %llu while waiting 10 ms, %llu not (want more)", peer->name,
		(unsigned long long)waiting, (unsigned long long)now);
	b = utp_ack_delay_budget_us(c.ctx, 0, 1);
	test_expect(b == 1, "one packet %s: budget %llu with max 1 (want 1)", peer->name, (unsigned long long)b);
	test_conn_ack(&c, test_seq_of(test_sent));

	// A closed peer window: the packet that opens it is among those to read.
	p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.window = 0;
	test_receive_pkt(c.ctx, c.peer, &p);
	b = utp_ack_delay_budget_us(c.ctx, 0, MAX_US);
	test_expect(b == 0, "peer window 0 %s: budget %llu (want 0)", peer->name, (unsigned long long)b);
	p.window = test_peer_window;
	test_receive_pkt(c.ctx, c.peer, &p);

	// A full window has no room for a wait. The grown window can be larger than test_data:
	// the second write fills it.
	uint16 first;
	(void)test_conn_fill(&c, &first);
	(void)utp_write(c.s, test_data, sizeof test_data);
	b = utp_ack_delay_budget_us(c.ctx, 0, MAX_US);
	test_expect(b == 0, "window full %s: budget %llu (want 0)", peer->name, (unsigned long long)b);
	utp_destroy(c.ctx);
}

static void check(const struct test_peer *peer)
{
	check_count(peer);
	check_budget(peer);
}

int main(void)
{
	return test_each_family(check);
}
