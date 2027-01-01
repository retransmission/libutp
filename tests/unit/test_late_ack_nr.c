/*
 * A packet that newer ACKs from the peer overtook on the way: its ack_nr is
 * more than 3 behind the last packet acked. On a connection that is up, its
 * DATA or FIN is still taken, up to 2048 packets behind, but its ack_nr, its
 * selective ACK and its window change nothing. (Its timestamps still count:
 * they measure the delay of this packet.) An ACK-only packet that far behind is
 * dropped, and so is any packet before the connection is up.
 */
#include "utp_test.h"

// ACK_NR_ALLOWED_WINDOW and DATA_ACK_NR_ALLOWED_WINDOW in utp_incoming.cpp
enum { ACK_LIMIT = 3, DATA_LIMIT = 2048 };
// The MTU search's floor for IPv4: every packet is full-size, and none is an MTU probe.
enum { UDP_MTU = 576, DATA_SIZE = UDP_MTU - TEST_HEADER };

// A connection libutp opened with SYN `syn_seq`. The peer acked it and five packets after it, and
// nothing is in flight.
static struct test_conn connected(const struct test_peer *peer, uint16_t syn_seq)
{
	struct test_conn c = test_connected(peer, UDP_MTU, 10, syn_seq);
	for (uint16_t seq = (uint16_t)(syn_seq + 1); seq != (uint16_t)(syn_seq + 6); seq++) {
		(void)utp_write(c.s, test_data, 10);
		test_now_ms += 10;
		test_conn_ack(&c, seq);
	}
	return c;
}

// The peer's next packet of `type`, with an ack_nr `behind` the last packet it acked in order.
static struct test_pkt late_pkt(const struct test_conn *c, int type, int behind)
{
	struct test_pkt p = test_conn_pkt(c, type, c->peer_seq);
	p.ack_nr = (uint16_t)(c->peer_ack - behind);
	if (type == TEST_ST_DATA) {
		p.data = test_data;
		p.len = 10;
	}
	return p;
}

static void send_late(struct test_conn *c, int type, int behind)
{
	struct test_pkt const p = late_pkt(c, type, behind);
	test_receive_pkt(c->ctx, c->peer, &p);
}

// Read and acked up to the limit, dropped past it, with or without packets in
// flight. From SYN 0xfffc, the last packet acked is 1, and 4 behind it is 0xfffd.
static void check_data(const struct test_peer *peer)
{
	static const uint16_t syn_seqs[] = { 0xfffc, 1000, 5000 };
	static const struct { int behind, taken; } cases[] = {
		{ 0, 1 }, { ACK_LIMIT, 1 }, { ACK_LIMIT + 1, 1 }, { DATA_LIMIT, 1 }, { DATA_LIMIT + 1, 0 },
	};
	for (size_t s = 0; s < sizeof syn_seqs / sizeof syn_seqs[0]; s++)
		for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++)
			for (int in_flight = 0; in_flight < 2; in_flight++) {
				struct test_conn c = connected(peer, syn_seqs[s]);
				uint16_t first;
				if (in_flight) (void)test_conn_fill(&c, &first);
				send_late(&c, TEST_ST_DATA, cases[i].behind);
				int const acked = test_flush_ack(&c) && test_ack_of(test_sent) == c.peer_seq;
				test_expect((test_read_len == 10) == cases[i].taken && acked == cases[i].taken,
					"data %s, SYN %u, %s: ack_nr %d behind: %s", peer->name, syn_seqs[s],
					in_flight ? "packets in flight" : "idle", cases[i].behind,
					cases[i].taken ? "read and acked" : "dropped");
				utp_destroy(c.ctx);
			}
}

// Before the connection is up, a wrong ack_nr is a sign of a spoofed address.
static void check_handshake(const struct test_peer *peer)
{
	// libutp accepted: half open until the peer's first DATA
	struct test_conn c = test_accept(peer, 0x2000, 1000);
	send_late(&c, TEST_ST_DATA, ACK_LIMIT + 1);
	send_late(&c, TEST_ST_FIN, ACK_LIMIT + 1);
	test_expect(test_read_len == 0 && test_on_eof == 0 && !test_flush_ack(&c),
		"half open %s: DATA and FIN with ack_nr 4 behind are dropped", peer->name);
	send_late(&c, TEST_ST_DATA, 0);
	c.peer_seq++;
	send_late(&c, TEST_ST_DATA, ACK_LIMIT + 1);
	test_expect(test_read_len == 20, "half open %s: DATA that far behind is read once connected",
		peer->name);
	utp_destroy(c.ctx);

	// libutp connects. The SYN it resends reports the delay of the last packet
	// it took: 0, as it took none.
	static const int types[] = { TEST_ST_DATA, TEST_ST_FIN };
	for (size_t i = 0; i < sizeof types / sizeof types[0]; i++) {
		c = test_syn_sent(peer, UDP_MTU, 1000);
		c.peer_ack = 1000 - 1;
		send_late(&c, types[i], ACK_LIMIT + 1);
		size_t const before = test_sent_count;
		test_now_ms += 3000;
		utp_check_timeouts(c.ctx);
		test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_SYN
			&& test_reply_micro_of(test_sent) == 0,
			"connecting %s: %s with ack_nr 4 behind is dropped",
			peer->name, types[i] == TEST_ST_DATA ? "DATA" : "FIN");
		utp_destroy(c.ctx);
	}

	// The SYN-ACK
	c = test_syn_sent(peer, UDP_MTU, 1000);
	test_conn_ack(&c, 1000 - 1 - (ACK_LIMIT + 1));
	test_expect(test_on_connect == 0, "connecting %s: a SYN-ACK with ack_nr 4 behind is dropped",
		peer->name);
	test_conn_ack(&c, 1000);
	test_expect(test_on_connect == 1, "connecting %s: the SYN-ACK of the SYN connects", peer->name);
	utp_destroy(c.ctx);
}

static void check_fin(const struct test_peer *peer)
{
	struct test_conn c = connected(peer, 1000);
	uint16_t first;
	(void)test_conn_fill(&c, &first);
	size_t const before = test_sent_count;
	send_late(&c, TEST_ST_FIN, ACK_LIMIT + 1);
	test_expect(test_on_eof == 1 && test_error < 0, "fin %s: EOF (%d), no error (%d)", peer->name,
		test_on_eof, test_error);
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_STATE
		&& test_ack_of(test_sent) == c.peer_seq, "fin %s: acked at once", peer->name);
	utp_destroy(c.ctx);
}

// The window comes from the peer's newest packet, not from late DATA: neither a
// larger one, from when the peer had more room, nor a zero one far ahead in the
// stream, which only a forged packet has.
static void check_window(void)
{
	struct test_conn c = connected(&test_ipv4, 1000);
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "window: one packet goes out");
	struct test_pkt newest = test_conn_pkt(&c, TEST_ST_STATE, (uint16_t)(c.peer_seq + 1));
	newest.window = DATA_SIZE;
	test_receive_pkt(c.ctx, c.peer, &newest);
	send_late(&c, TEST_ST_DATA, ACK_LIMIT + 1);
	size_t before = test_sent_count;
	test_expect(test_read_len == 10 && utp_write(c.s, test_data, DATA_SIZE) == 0
		&& test_sent_count == before, "window: late DATA is read, its larger window is not taken");
	utp_destroy(c.ctx);

	c = connected(&test_ipv4, 1000);
	struct test_pkt ahead = late_pkt(&c, TEST_ST_DATA, ACK_LIMIT + 1);
	ahead.seq_nr = (uint16_t)(c.peer_seq + 500);
	ahead.window = 0;
	test_receive_pkt(c.ctx, c.peer, &ahead);
	before = test_sent_count;
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE && test_sent_count == before + 1,
		"window: late DATA far ahead does not close it");
	utp_destroy(c.ctx);
}

// A late ACK-only packet is dropped: the next packet out reports the delay of the
// one before it.
static void check_ack_only(void)
{
	struct test_conn c = connected(&test_ipv4, 1000);
	uint32_t const delay = test_reply_micro_of(test_sent);
	struct test_pkt p = late_pkt(&c, TEST_ST_STATE, ACK_LIMIT + 1);
	p.tv_usec -= 50000;
	test_receive_pkt(c.ctx, c.peer, &p);
	test_expect(utp_write(c.s, test_data, 10) == 10 && test_reply_micro_of(test_sent) == delay,
		"ACK-only: 4 behind is dropped");
	utp_destroy(c.ctx);
}

// Late DATA acks nothing: no round trip sample, no growth, no resend.
static void check_no_ack(void)
{
	struct test_conn c = connected(&test_ipv4, 1000);
	uint16_t first;
	(void)test_conn_fill(&c, &first);
	uint32_t rtt_before = 0, rtt_after = 0;
	(void)utp_get_rtt(c.s, &rtt_before);
	long const window = test_max_window;
	utp_socket_stats const stats = *utp_get_stats(c.s);
	size_t const before = test_sent_count;
	test_now_ms += 200;
	send_late(&c, TEST_ST_DATA, ACK_LIMIT + 1);
	(void)utp_get_rtt(c.s, &rtt_after);
	test_expect(test_read_len == 10 && rtt_before == rtt_after, "no ack: rtt stays %u us, got %u",
		(unsigned)rtt_before, (unsigned)rtt_after);
	test_expect(test_max_window == window && utp_get_stats(c.s)->rexmit == stats.rexmit
		&& test_sent_count == before, "no ack: the window stays %ld, and nothing is sent", window);
	utp_destroy(c.ctx);
}

// Without selective ACKs, three duplicate ACKs show a loss. A packet that they
// overtook, an ACK or DATA, does not restart the count.
static void check_duplicate_acks(int type)
{
	const char *const name = type == TEST_ST_DATA ? "DATA" : "ACK";
	struct test_conn c = connected(&test_ipv4, 1000);
	uint16_t first;
	(void)test_conn_fill(&c, &first);
	uint16_t const acked = c.peer_ack;
	test_now_ms += 10;
	size_t const before = test_sent_count;
	// The late packet is the peer's next one; the ACKs are newer.
	uint16_t const late_seq = c.peer_seq;
	c.peer_seq++;
	test_conn_ack(&c, acked);
	test_conn_ack(&c, acked);
	c.peer_seq = late_seq;
	send_late(&c, type, ACK_LIMIT + 1);
	c.peer_seq++;
	test_expect(test_sent_count == before, "duplicate ACKs, late %s: two resend nothing", name);
	test_conn_ack(&c, acked);
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == first,
		"duplicate ACKs, late %s: the third resends the lost packet", name);
	utp_destroy(c.ctx);
}

// The selective ACK of a late packet of `type` counts for nothing: it takes no
// packet out of the flight. After a timeout, which leaves room for one packet,
// it resends nothing past that window.
static void check_selective_acks(int type)
{
	const char *const name = type == TEST_ST_DATA ? "DATA" : "ACK";
	struct test_conn c = connected(&test_ipv4, 1000);
	test_conn_grow(&c, 4);
	uint16_t first;
	test_expect(test_conn_fill(&c, &first) >= 24, "selective ACK, late %s: 24 packets in flight",
		name);
	uint16_t const acked = c.peer_ack, late = (uint16_t)(acked - (ACK_LIMIT + 1));
	uint32_t held = 0, late_held = 0;
	for (uint16_t seq = (uint16_t)(first + 21); seq != (uint16_t)(first + 24); seq++) {
		held |= test_sack_bit(acked, seq);
		late_held |= test_sack_bit(late, seq);
	}
	struct test_pkt p = late_pkt(&c, type, ACK_LIMIT + 1);
	p.sack = late_held;
	p.sack_len = 4;
	test_now_ms += 10;
	size_t before = test_sent_count;
	test_receive_pkt(c.ctx, c.peer, &p);
	uint16_t next;
	test_expect(test_conn_fill(&c, &next) == 0 && test_sent_count == before,
		"selective ACK, late %s: it frees no room and resends nothing", name);

	// A current one shows the loss, and then the flight times out.
	test_conn_sack(&c, acked, held);
	for (int i = 0; i < 100 && test_timeouts == 0; i++) {
		test_now_ms += 100;
		utp_check_timeouts(c.ctx);
	}
	test_expect(test_timeouts == 1, "selective ACK, late %s: the flight times out", name);
	before = test_sent_count;
	for (int i = 0; i < 5; i++) {
		p.seq_nr++;
		test_receive_pkt(c.ctx, c.peer, &p);
	}
	test_expect(test_sent_count == before, "selective ACK, late %s: after a timeout, %zu resent",
		name, test_sent_count - before);
	utp_destroy(c.ctx);
}

static void check_all(const struct test_peer *peer)
{
	check_data(peer);
	check_handshake(peer);
	check_fin(peer);
}

int main(void)
{
	check_window();
	check_ack_only();
	check_no_ack();
	check_duplicate_acks(TEST_ST_STATE);
	check_duplicate_acks(TEST_ST_DATA);
	check_selective_acks(TEST_ST_STATE);
	check_selective_acks(TEST_ST_DATA);
	return test_each_family(check_all);
}
