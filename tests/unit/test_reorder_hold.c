/*
 * What libutp does with each out-of-order packet: hold it and ACK it, drop it, or refuse it past
 * the reorder buffer's cap. The overhead statistics tell how much of a packet libutp kept.
 */
#include "utp_test.h"

enum { ID = 0x2000, SEQ = 1000, LEN = 100, BIG = 60000, FIT = 1023 * 1452 / BIG };

static size_t overhead; // of the last packet received
static int reads;

static uint64_t on_overhead(utp_callback_arguments *a)
{
	if (!a->send) overhead = a->len;
	return 0;
}

static uint64_t on_read(utp_callback_arguments *a)
{
	(void)a;
	reads++;
	return 0;
}

static struct test_conn accept_counted(const struct test_peer *peer)
{
	struct test_conn c = test_accept(peer, ID, SEQ);
	utp_setsockopt(c.s, UTP_RCVBUF, BIG);
	utp_set_callback(c.ctx, UTP_ON_OVERHEAD_STATISTICS, on_overhead);
	utp_set_callback(c.ctx, UTP_ON_READ, on_read);
	reads = 0;
	return c;
}

// A held packet is ACKed and its payload is not overhead. A copy of it is all overhead, and not
// ACKed.
static void check_held_and_copy(const struct test_peer *peer)
{
	struct test_conn c = accept_counted(peer);
	test_send_seq(&c, SEQ + 2, LEN);
	size_t const held = overhead;
	test_expect(test_flush_ack(&c), "hold %s: a held packet is ACKed", peer->name);
	test_send_seq(&c, SEQ + 2, LEN);
	test_expect(!test_flush_ack(&c), "hold %s: a copy of a held packet is not ACKed", peer->name);
	test_expect(overhead == held + LEN, "hold %s: overhead %zu held, %zu for the copy", peer->name,
		held, overhead);
	utp_destroy(c.ctx);
}

// Nothing past the FIN is held: no ACK answers it.
static void check_past_eof(const struct test_peer *peer)
{
	struct test_conn c = accept_counted(peer);
	test_send_str(&c, TEST_ST_FIN, SEQ + 3, NULL);
	(void)test_flush_ack(&c);
	test_send_seq(&c, SEQ + 4, LEN);
	test_expect(!test_flush_ack(&c), "hold %s: a packet past the FIN is not ACKed", peer->name);
	utp_destroy(c.ctx);
}

// A held packet with no payload is not given to UTP_ON_READ.
static void check_empty_entry(const struct test_peer *peer)
{
	struct test_conn c = accept_counted(peer);
	test_send_str(&c, TEST_ST_FIN, SEQ + 2, NULL);
	test_send_seq(&c, SEQ + 1, LEN);
	test_expect(reads == 1 && test_on_eof == 1, "hold %s: %d reads before EOF (want 1)", peer->name,
		reads);
	utp_destroy(c.ctx);
}

// A packet past the cap is all overhead.
static void check_refused_overhead(const struct test_peer *peer)
{
	struct test_conn c = accept_counted(peer);
	test_send_seq(&c, SEQ + 2, BIG);
	size_t const held = overhead;
	for (int seq = SEQ + 3; seq <= SEQ + 2 + FIT; seq++) test_send_seq(&c, (uint16_t)seq, BIG);
	test_expect(overhead == held + BIG, "hold %s: overhead %zu held, %zu past the cap", peer->name,
		held, overhead);
	utp_destroy(c.ctx);
}

static void check_all(const struct test_peer *peer)
{
	check_held_and_copy(peer);
	check_past_eof(peer);
	check_empty_entry(peer);
	check_refused_overhead(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
