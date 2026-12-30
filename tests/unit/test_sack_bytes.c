/*
 * The bytes a selective ACK acks feed congestion control
 * (selective_ack_bytes()). A 4-byte mask has 32 bits; whatever follows it in
 * the packet is not part of it, and must not count as acked packets.
 */
#include "utp_test.h"

enum { MTU = 1452, SYN_SEQ = 1000, FLIGHT = 40 };

// The max_window libutp logs after a STATE packet that selectively acks
// one packet of a full flight, followed by one byte `after` past its mask.
static long window_after_sack(const struct test_peer *peer, uint8_t after)
{
	struct test_conn c = test_connected(peer, MTU, 10, SYN_SEQ);
	uint16_t first = 0;
	size_t sent = 0;
	for (int round = 0; round < 50 && sent < FLIGHT; round++) {
		test_conn_grow(&c, 1);
		sent = test_conn_fill(&c, &first);
	}
	// bit 32 of the mask would be seq_nr ack_nr + 34: in flight
	test_expect(sent >= FLIGHT, "sack bytes %s: a flight of %d packets (got %zu)", peer->name, FLIGHT, sent);

	uint16_t const ack_nr = (uint16_t)(first - 1);
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.ack_nr = ack_nr;
	p.sack = test_sack_bit(ack_nr, (uint16_t)(first + 1));
	p.sack_len = 4;
	p.data = &after;
	p.len = 1;
	test_now_ms += 10;
	test_receive_pkt(c.ctx, c.peer, &p);
	long const window = test_max_window;
	utp_destroy(c.ctx);
	return window;
}

static void check_byte_after_mask(const struct test_peer *peer)
{
	long const zero = window_after_sack(peer, 0x00);
	long const ones = window_after_sack(peer, 0xff);
	test_expect(zero > 0 && ones == zero,
		"sack bytes %s: the byte after the mask acks nothing (max_window %ld after 0x00, %ld after 0xff)",
		peer->name, zero, ones);
}

int main(void)
{
	return test_each_family(check_byte_after_mask);
}
