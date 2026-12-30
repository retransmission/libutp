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
	// a tail loss probe, if due, goes two round trips after the last ACK, before the 250 ms RTO
	test_now_ms += 100;
	utp_check_timeouts(c->ctx);
	for (int i = 0; i < timeouts; i++) {
		// longer than every RTO up to the give-up timeout (16 s)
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
	test_expect(test_max_window == 1452 - TEST_HEADER, "black hole %s: the window is one packet of the old size (%ld)",
		peer->name, test_max_window);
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

// Detection does not extend the connection's life: the 7th timeout in a
// row (once the backoff from 250 ms reaches 16 s) still ends it.
static void check_still_times_out(const struct test_peer *peer)
{
	struct test_conn c = test_done_at_ceiling(peer);
	lose_all(&c, sizeof test_data, 7);
	test_expect(test_last_mtu("BLACK-HOLE").seen && test_error == UTP_ETIMEDOUT,
		"black hole %s: the 7th timeout ends the connection (error %d)", peer->name, test_error);
	utp_destroy(c.ctx);
}

// An ICMP report of the family's smallest MTU (IPv4 576, IPv6 1280) put
// the floor at or below the family floor. The packets built before it are
// larger than the floor and go with UTP_UDP_FRAGMENT: their loss is no
// black hole, and the search stays at the reported size.
static void check_below_family_floor(const struct test_peer *peer)
{
	int const ipv6 = peer == &test_ipv6;
	int const reported = (ipv6 ? 1280 : 576) - (ipv6 ? 40 : 20) - 8;
	struct test_conn c = test_done_at_ceiling(peer);
	(void)utp_write(c.s, test_data, sizeof test_data);
	utp_process_icmp_fragmentation(c.ctx, test_sent, test_sent_len,
		(const struct sockaddr *)&peer->ss, peer->len, ipv6 ? 1280 : 576);
	lose_all(&c, 0, 3);
	test_expect(!test_last_mtu("BLACK-HOLE").seen, "black hole below the family floor %s: none", peer->name);
	test_expect_mtu("black hole below the family floor", peer, "ICMP", reported, reported, reported);
	utp_destroy(c.ctx);
}

// The search ended at a ceiling an ICMP report gave. A black hole after
// that searches again below the reported size, not from the host's.
static void check_reported_ceiling(const struct test_peer *peer, int floor)
{
	int const reported = 1400 - (peer == &test_ipv6 ? 40 : 20) - 8;
	struct test_conn c = test_done_at_ceiling(peer);
	(void)utp_write(c.s, test_data, sizeof test_data);
	utp_process_icmp_fragmentation(c.ctx, test_sent, test_sent_len,
		(const struct sockaddr *)&peer->ss, peer->len, 1400);
	// the floor comes down to the report, which ends the search
	test_expect_mtu("reported ceiling", peer, "ICMP", reported, reported, reported);
	// the fragments of the old packets arrive; then the path narrows
	lose_all(&c, 0, 1);
	(void)test_ack_old_packets(&c);
	lose_all(&c, sizeof test_data, 3);
	test_expect_mtu("black hole under a reported ceiling", peer, "RESET", floor, reported, reported);
	// The path carries the floor again. The reported ceiling is probed
	// first. Lost MTU_PROBE_TRIES times, the ceiling goes below it, and is
	// not kept as after the host ceiling's first try.
	(void)test_ack_old_packets(&c);
	for (int i = 0; i < TEST_MTU_PROBE_TRIES; i++) {
		(void)test_write_until_probe(&c, sizeof test_data, 1);
		test_expect(test_dontfrag_len == (size_t)reported, "black hole, reported ceiling probe %d (%zu)", i + 1,
			test_dontfrag_len);
		test_lose_probe_sack(&c);
	}
	test_expect_mtu("black hole, reported ceiling lost twice", peer, "PROBE-RESEND", floor, reported - 1, -1);
	utp_destroy(c.ctx);
}

// A probe lost alone for its size is no black-hole loss, and the SACK of
// the packets after it does not restart the count: its resend must time out
// 3 times.
static void check_lone_probe(const struct test_peer *peer)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	// the floor above the family floor
	test_conn_ack(&c, test_seq_of(test_sent));
	int const floor = test_last_mtu("ACK").floor;
	// at most two packets after the probe: more would raise duplicate ACKs
	uint16_t const probe = test_write_until_probe(&c, 3 * (size_t)(floor - TEST_HEADER), 1);
	uint16_t const before = (uint16_t)(probe - 1);
	uint32_t sack = 0;
	for (uint16_t seq = (uint16_t)(probe + 1); seq != (uint16_t)(test_seq_of(test_sent) + 1); seq++)
		sack |= test_sack_bit(before, seq);
	test_conn_sack(&c, before, sack);
	lose_all(&c, 0, 3);
	test_expect(test_last_mtu("PROBE-TIMEOUT").seen && !test_last_mtu("BLACK-HOLE").seen,
		"lone probe %s: no black hole at 2 timeouts of its resend", peer->name);
	lose_all(&c, 0, 1);
	test_expect_mtu("lone probe, black hole at the 3rd timeout of its resend", peer, "BLACK-HOLE", floor, -1, -1);
	utp_destroy(c.ctx);
}

// The search had ended below the ceiling. After a black hole the old floor
// is the first probe. The packet Nagle held at the old floor, never sent,
// fits under it with padding: it goes out with UTP_UDP_FRAGMENT, not as a
// probe.
static void check_held_packet(const struct test_peer *peer)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	test_conn_ack(&c, test_seq_of(test_sent));
	int const old_floor = test_last_mtu("ACK").floor;
	// larger than the family floor, smaller than a full packet
	size_t const tail = (size_t)old_floor - TEST_HEADER - 100;
	(void)utp_write(c.s, test_data, 3 * (size_t)(old_floor - TEST_HEADER) + tail);
	lose_all(&c, 0, 3);
	test_expect_mtu("black hole below the ceiling", peer, "RESET", test_family_floor(peer), 1452, old_floor);
	size_t const probes = test_dontfrag_count;
	(void)test_ack_old_packets(&c);
	test_expect(test_dontfrag_count == probes && test_fragment_len == TEST_HEADER + tail,
		"black hole below the ceiling %s: the held packet goes fragment-OK (%zu probes, last fragment-OK %zu bytes)",
		peer->name, test_dontfrag_count - probes, test_fragment_len);
	utp_destroy(c.ctx);
}

// The same packet, held when the host's MTU drops below the floor and the
// 30-minute search reads it.
static void check_held_packet_host_mtu(const struct test_peer *peer)
{
	struct test_conn c = test_done_at_ceiling(peer);
	size_t const tail = 1200;
	// one full packet, and a tail that Nagle holds
	(void)utp_write(c.s, test_data, (size_t)(1452 - TEST_HEADER) + tail);
	test_udp_mtu = 1000;
	test_now_ms += 31 * 60 * 1000;
	size_t const probes = test_dontfrag_count;
	(void)test_ack_old_packets(&c);
	test_expect_mtu("host MTU drop", peer, "RESET", 1000, 1000, 1000);
	test_expect(test_dontfrag_count == probes && test_fragment_count == 1 && test_fragment_len == TEST_HEADER + tail,
		"host MTU drop %s: the held packet goes fragment-OK (%zu bytes)", peer->name, test_fragment_len);
	utp_destroy(c.ctx);
}

// SYNs that get no answer say nothing about the path's MTU.
static void check_lost_syns(const struct test_peer *peer)
{
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	struct test_conn c = { .ctx = ctx, .s = test_connect(ctx, peer), .peer = peer };
	lose_all(&c, 0, 3);
	test_expect(test_error == UTP_ETIMEDOUT && !test_last_mtu("BLACK-HOLE").seen,
		"lost SYNs %s: the connection times out, no black hole (error %d)", peer->name, test_error);
	utp_destroy(ctx);
}

// The floor that stopped getting through is the first probe after a black
// hole: lost ACKs time out too, and then the path still carries it.
static void check_old_floor_probed_first(const struct test_peer *peer)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	test_conn_ack(&c, test_seq_of(test_sent));
	int const old_floor = test_last_mtu("ACK").floor;
	lose_all(&c, sizeof test_data, 3);
	(void)test_ack_old_packets(&c);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_expect(test_dontfrag_len == (size_t)old_floor,
		"black hole %s: first probe %zu, old floor %d",
		peer->name, test_dontfrag_len, old_floor);
	// acked, it brings the old packet size back
	test_now_ms += 10;
	test_conn_ack(&c, test_seq_of(test_sent));
	(void)utp_write(c.s, test_data, sizeof test_data);
	test_expect(test_sent_len == (size_t)old_floor, "black hole %s: packets of %zu bytes, old floor %d",
		peer->name, test_sent_len, old_floor);
	// after another black hole the probe is lost each time: the search goes below
	(void)test_ack_old_packets(&c);
	lose_all(&c, sizeof test_data, 3);
	int const lost_floor = test_last_mtu("BLACK-HOLE").floor;
	(void)test_ack_old_packets(&c);
	for (int i = 0; i < TEST_MTU_PROBE_TRIES; i++) {
		(void)test_write_until_probe(&c, sizeof test_data, 1);
		test_lose_probe_sack(&c);
	}
	int const ceiling = test_last_mtu("PROBE-RESEND").ceiling;
	test_expect(ceiling == lost_floor - 1, "black hole %s: floor %d lost twice as a probe, ceiling %d",
		peer->name, lost_floor, ceiling);
	utp_destroy(c.ctx);
}

static void check_all(const struct test_peer *peer)
{
	int const floor = test_family_floor(peer);
	check_black_hole(peer, floor);
	check_small_packets(peer, floor);
	check_lost_syns(peer);
	check_outage(peer);
	check_still_times_out(peer);
	check_below_family_floor(peer);
	check_reported_ceiling(peer, floor);
	check_lone_probe(peer);
	check_held_packet(peer);
	check_held_packet_host_mtu(peer);
	check_old_floor_probed_first(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
