/*
 * A path that narrows below the floor and sends no ICMP report is a black
 * hole (RFC 8899, section 4.3): every full-size packet is lost. At the 3rd
 * data timeout in a row the search starts again from the family floor.
 * Packets built at the old floor go out with UTP_UDP_FRAGMENT.
 */
#include "utp_test.h"

// `len` bytes written, then every packet lost: `timeouts` timeouts in a row.
static void lose_all(struct test_conn *c, size_t len, int timeouts)
{
	(void)utp_write(c->s, test_data, len);
	for (int i = 0; i < timeouts; i++) {
		test_now_ms += 20 * 1000;
		utp_check_timeouts(c->ctx);
	}
}

static void check_black_hole(const struct test_peer *peer, int floor)
{
	struct test_conn c = test_done_at_ceiling(peer);
	lose_all(&c, sizeof test_data, 2);
	test_expect(!test_last_mtu("BLACK-HOLE").seen && test_fragment_count == 0,
		"black hole %s: not after 2 timeouts (%zu fragment-OK sends)", peer->name, test_fragment_count);
	// only a new search reads the host's MTU: its RESET line and probe
	// show this value, not the 1452 of the first search
	test_udp_mtu = 1400;
	lose_all(&c, 0, 1);
	test_expect_mtu("black hole at the 3rd timeout", peer, "BLACK-HOLE", 1452, 1452, -1);
	test_expect_mtu("black hole, search again", peer, "RESET", floor, 1400, 1400);
	test_expect(test_fragment_count != 0 && test_fragment_len == 1452,
		"black hole %s: the old 1452-byte packets may be fragmented (%zu sends, last %zu bytes)", peer->name,
		test_fragment_count, test_fragment_len);
	// the fragments arrive, and the packets queued at the old floor go out
	// with the flag too. Then new packets fit the family floor, and the next
	// probe is the ceiling, in case the loss was an outage.
	(void)test_ack_old_packets(&c);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_expect(test_dontfrag_len == 1400 && test_sent_len <= (size_t)floor,
		"black hole %s: probe %zu at the ceiling, packets of %zu bytes", peer->name, test_dontfrag_len,
		test_sent_len);
	utp_destroy(c.ctx);
}

// Packets no larger than the family floor say nothing about the path's MTU.
static void check_small_packets(const struct test_peer *peer, int floor)
{
	struct test_conn c = test_done_at_ceiling(peer);
	lose_all(&c, (size_t)floor / 2, 3);
	test_expect(!test_last_mtu("BLACK-HOLE").seen, "small packets lost %s: no black hole", peer->name);
	utp_destroy(c.ctx);
}

// After an outage the path carries the old size: the ACK of the ceiling
// probe brings the floor back.
static void check_outage(const struct test_peer *peer)
{
	struct test_conn c = test_done_at_ceiling(peer);
	lose_all(&c, sizeof test_data, 3);
	size_t const queued = test_ack_old_packets(&c);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	size_t const probe_len = test_dontfrag_len;
	test_now_ms += 10;
	test_conn_ack(&c, test_seq_of(test_sent));
	(void)utp_write(c.s, test_data, sizeof test_data);
	test_expect(probe_len == 1452 && test_sent_len == 1452 && test_fragment_count == queued,
		"outage %s: probe of %zu bytes acked, then packets of %zu bytes (%zu fragment-OK sends, %zu before)",
		peer->name, probe_len, test_sent_len, test_fragment_count, queued);
	utp_destroy(c.ctx);
}

// Detection does not extend the connection's life: the 5th timeout in a
// row still ends it.
static void check_still_times_out(const struct test_peer *peer)
{
	struct test_conn c = test_done_at_ceiling(peer);
	lose_all(&c, sizeof test_data, 5);
	test_expect(test_last_mtu("BLACK-HOLE").seen && test_error == UTP_ETIMEDOUT,
		"black hole %s: the 5th timeout ends the connection (error %d)", peer->name, test_error);
	utp_destroy(c.ctx);
}

// An ICMP report of the family's smallest MTU (IPv4 576, IPv6 1280) put
// the floor at or below the family floor: a black hole must not raise it.
static void check_below_family_floor(const struct test_peer *peer, int floor)
{
	int const ipv6 = peer == &test_ipv6;
	int const reported = (ipv6 ? 1280 : 576) - (ipv6 ? 40 : 20) - 8;
	struct test_conn c = test_done_at_ceiling(peer);
	(void)utp_write(c.s, test_data, sizeof test_data);
	utp_process_icmp_fragmentation(c.ctx, test_sent, test_sent_len,
		(const struct sockaddr *)&peer->ss, peer->len, ipv6 ? 1280 : 576);
	lose_all(&c, 0, 3);
	test_expect_mtu("black hole below the family floor", peer, "RESET", reported < floor ? reported : floor, -1, -1);
	utp_destroy(c.ctx);
}

static void check_all(const struct test_peer *peer)
{
	int const floor = test_family_floor(peer);
	check_black_hole(peer, floor);
	check_small_packets(peer, floor);
	check_outage(peer);
	check_still_times_out(peer);
	check_below_family_floor(peer, floor);
}

int main(void)
{
	return test_each_family(check_all);
}
