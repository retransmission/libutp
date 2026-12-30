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

// After a valid report with no common size below ends the search, an empty
// report leaves the ceiling reported: on a later black hole, losing it twice
// drops the ceiling below it and searches the grid below it.
static void check_empty_report_keeps_reported(const struct test_peer *peer,
	int floor)
{
	// Use the lowest common size (1006 IPv4 / 1380 IPv6) where CEILING_REPORTED
	// triggers a grid search while CEILING_SEARCH would stop at `floor`.
	uint16_t const report_mtu = peer == &test_ipv6 ? 1380 : 1006;
	int const reported = report_mtu - test_ip_overhead(peer);
	struct test_conn c = test_done_at_ceiling(peer);
	(void)utp_write(c.s, test_data, sizeof test_data);
	utp_process_icmp_fragmentation(c.ctx, test_sent, test_sent_len,
		(const struct sockaddr *)&peer->ss, peer->len, report_mtu);
	utp_process_icmp_fragmentation(c.ctx, test_sent, test_sent_len,
		(const struct sockaddr *)&peer->ss, peer->len, 0);
	lose_all(&c, 0, 1);
	(void)test_ack_old_packets(&c);
	lose_all(&c, 4 * (size_t)(reported - TEST_HEADER), 3);
	(void)test_ack_old_packets(&c);
	(void)test_skip_ceiling_try(&c, (uint64_t)reported);
	test_expect_mtu("empty report keeps reported ceiling", peer,
		"PROBE-RESEND", floor, reported - 1, -1);
	test_expect(test_dontfrag_len > (size_t)floor
		&& test_dontfrag_len < (size_t)reported,
		"empty report keeps reported ceiling %s: grid probe %zu in (%d, %d)",
		peer->name, test_dontfrag_len, floor, reported);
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

// The floor is below the ceiling. After a black hole the old floor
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
	lose_all(&c, 0, 4);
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

// A search that ended below the host's MTU: the path carries no size above
// `*floor`.
static struct test_conn done_below_ceiling(const struct test_peer *peer, int *floor)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	test_conn_ack(&c, test_seq_of(test_sent));
	int const confirmed = test_last_mtu("ACK").floor;
	for (int i = 0; i < 50 && !test_last_mtu("DONE").seen; i++) {
		(void)test_write_until_probe(&c, sizeof test_data, 1);
		test_lose_probe_sack(&c);
	}
	test_expect_mtu("search done below the ceiling", peer, "DONE", confirmed, -1, -1);
	(void)test_ack_old_packets(&c);
	*floor = confirmed;
	return c;
}

// The search had ended below the host's MTU. Lost ACKs then time out on a
// path that still carries the floor: its ACK as a probe ends the search
// again, with no new probes of the sizes the path already refused.
static void check_done_search_stays(const struct test_peer *peer, int floor)
{
	int old_floor;
	struct test_conn c = done_below_ceiling(peer, &old_floor);
	size_t const four_pkts = 4 * (size_t)(old_floor - TEST_HEADER);
	lose_all(&c, four_pkts, 3);
	test_expect_mtu("black hole after a done search", peer, "BLACK-HOLE",
		old_floor, old_floor, -1);
	(void)test_ack_old_packets(&c);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_expect(test_dontfrag_len == (size_t)old_floor,
		"false black hole %s: probe %zu, want %d", peer->name, test_dontfrag_len,
		old_floor);
	size_t const probes = test_dontfrag_count;
	test_now_ms += 10;
	test_conn_ack(&c, test_seq_of(test_sent));
	test_expect_mtu("false black hole, old floor acked", peer, "ACK",
		old_floor, old_floor, -1);
	test_conn_grow(&c, 4);
	test_expect(test_dontfrag_count == probes,
		"false black hole %s: %zu probes after the old floor's ACK",
		peer->name, test_dontfrag_count - probes);
	// the path narrows: the old floor, now the ceiling too, is lost as a probe
	// and drops the ceiling below it rather than keeping it as a host ceiling
	(void)test_ack_old_packets(&c);
	lose_all(&c, four_pkts, 3);
	(void)test_ack_old_packets(&c);
	size_t const before = test_dontfrag_count;
	(void)test_skip_ceiling_try(&c, (uint64_t)old_floor);
	test_expect_mtu("narrowed path after a done search, ceiling drops", peer,
		"PROBE-RESEND", floor, old_floor - 1, -1);
	test_expect(test_dontfrag_count == before + TEST_MTU_PROBE_TRIES + 1
		&& test_dontfrag_len > (size_t)floor && test_dontfrag_len < (size_t)old_floor,
		"narrowed path %s: %zu probes, next %zu in (%d, %d)", peer->name,
		test_dontfrag_count - before, test_dontfrag_len, floor, old_floor);
	utp_destroy(c.ctx);
}

// The search had ended at the host's MTU, then the path narrows. The ceiling
// is still the host's, not an ICMP report's: lost, it is kept, and the next
// probe is the one after a first try.
static void check_host_ceiling_lost(const struct test_peer *peer, int floor)
{
	struct test_conn c = test_done_at_ceiling(peer);
	lose_all(&c, sizeof test_data, 3);
	(void)test_ack_old_packets(&c);
	size_t const before = test_dontfrag_count;
	(void)test_skip_ceiling_try(&c, 1452);
	test_expect_mtu("black hole, host ceiling lost twice", peer,
		"PROBE-RESEND", floor, 1452, -1);
	test_expect(test_dontfrag_count == before + TEST_MTU_PROBE_TRIES + 1
		&& test_dontfrag_len == (size_t)test_first_probe(floor),
		"black hole, host ceiling lost %s: %zu probes, next %zu, want %d",
		peer->name, test_dontfrag_count - before, test_dontfrag_len,
		test_first_probe(floor));
	utp_destroy(c.ctx);
}

// The periodic search comes due between the 2nd and the 3rd timeout: the
// black hole starts it, once, and the old floor is still the first probe.
static void check_black_hole_when_search_due(const struct test_peer *peer)
{
	uint64_t const wait = 30 * 60 * 1000;
	int old_floor;
	struct test_conn c = done_below_ceiling(peer, &old_floor);
	// the connect, at 1000 ms, started the first search
	test_now_ms = 1000 + wait - 50 * 1000;
	size_t const searches = test_udp_mtu_calls;
	lose_all(&c, sizeof test_data, 2);
	test_expect(test_now_ms < 1000 + wait && test_udp_mtu_calls == searches,
		"search due at a black hole %s: not before the 3rd timeout", peer->name);
	lose_all(&c, 0, 1);
	test_expect(test_last_mtu("BLACK-HOLE").seen && test_udp_mtu_calls == searches + 1,
		"search due at a black hole %s: %zu searches", peer->name,
		test_udp_mtu_calls - searches);
	test_expect_mtu("search due at a black hole", peer, "RESET",
		test_family_floor(peer), 1452, old_floor);
	utp_destroy(c.ctx);
}

// A false black hole does not postpone the periodic search: 30 minutes after
// the last one started, the search goes up to the host's MTU again, and finds
// a path that grew.
static void check_periodic_search_stays_due(const struct test_peer *peer)
{
	int old_floor;
	struct test_conn c = done_below_ceiling(peer, &old_floor);
	test_now_ms += 20 * 60 * 1000;
	lose_all(&c, 4 * (size_t)(old_floor - TEST_HEADER), 3);
	(void)test_ack_old_packets(&c);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_expect(test_dontfrag_len == (size_t)old_floor,
		"black hole after 20 minutes %s: probe %zu, want %d", peer->name,
		test_dontfrag_len, old_floor);
	test_now_ms += 10;
	test_conn_ack(&c, test_seq_of(test_sent));
	test_expect_mtu("black hole after 20 minutes", peer, "ACK",
		old_floor, old_floor, -1);
	(void)test_ack_old_packets(&c);
	// 32 minutes after the connect, 11 after the black hole
	test_now_ms += 11 * 60 * 1000;
	(void)utp_write(c.s, test_data, sizeof test_data);
	test_expect_mtu("periodic search after a black hole", peer, "RESET",
		old_floor, 1452, 1452);
	utp_destroy(c.ctx);
}

// A real silent black hole that narrows the path postpones the periodic
// search by 30 minutes, just as a narrowing ICMP report does.
static void check_real_black_hole_delays_search(const struct test_peer *peer)
{
	struct test_conn c = test_done_at_ceiling(peer);
	test_now_ms += 20 * 60 * 1000;
	lose_all(&c, 4 * (size_t)(1452 - TEST_HEADER), 3);
	(void)test_ack_old_packets(&c);
	(void)test_skip_ceiling_try(&c, 1452);
	test_conn_ack(&c, test_seq_of(test_sent));
	test_expect_search_delayed(&c, "real black hole");
	utp_destroy(c.ctx);
}

// A false black hole during an open search keeps ceiling_probed: a ceiling
// already ruled out (the host ceiling, or one byte below a lost probe) is not
// probed again when the floor approaches it.
static void check_open_search_keeps_ceiling_probed(const struct test_peer *peer)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	// Raise the floor above the family floor so lose_all() triggers a black
	// hole, then lose the next common size twice so ceiling becomes size - 1.
	test_conn_ack(&c, test_seq_of(test_sent));
	int const old_floor = test_last_mtu("ACK").floor;
	size_t lost_size = 0;
	for (int i = 0; i < TEST_MTU_PROBE_TRIES; i++) {
		(void)test_write_until_probe(&c, sizeof test_data, 1);
		if (i == 0) lost_size = test_dontfrag_len;
		test_lose_probe_sack(&c);
	}
	int const ceiling = test_last_mtu("PROBE-RESEND").ceiling;
	test_expect(ceiling == (int)lost_size - 1,
		"open search %s: ceiling %d after losing %zu twice", peer->name,
		ceiling, lost_size);
	lose_all(&c, 4 * (size_t)(old_floor - TEST_HEADER), 3);
	(void)test_ack_old_packets(&c);
	int probed_ceiling = 0;
	for (int i = 0; i < 20 && !test_last_mtu("DONE").seen; i++) {
		(void)test_write_until_probe(&c, sizeof test_data, 1);
		if (test_dontfrag_len == (size_t)ceiling) probed_ceiling = 1;
		test_now_ms += 10;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	test_expect(test_last_mtu("DONE").seen && !probed_ceiling,
		"open search black hole %s: done without probing synthetic ceiling %d",
		peer->name, ceiling);
	utp_destroy(c.ctx);
}

// A false black hole during an open grid search keeps grid_search enabled,
// instead of recomputing it from the family floor and ending prematurely.
static void check_open_search_keeps_grid(void)
{
	const struct test_peer *peer = &test_ipv4;
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	test_conn_ack(&c, test_seq_of(test_sent));
	int const old_floor = test_last_mtu("ACK").floor;
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	// A report of 1332 about the 1412 probe, with no common size in
	// (1252, 1332), enables grid_search.
	int const ceiling = 1332;
	utp_process_icmp_fragmentation(c.ctx, test_dontfrag, test_dontfrag_len,
		(const struct sockaddr *)&peer->ss, peer->len, (uint16_t)(ceiling + test_ip_overhead(peer)));
	test_expect_mtu("open grid search", peer, "ICMP", old_floor, ceiling, ceiling);
	(void)test_ack_old_packets(&c);
	lose_all(&c, 4 * (size_t)(old_floor - TEST_HEADER), 3);
	(void)test_ack_old_packets(&c);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_now_ms += 10;
	test_conn_ack(&c, test_seq_of(test_sent));
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_expect(!test_last_mtu("DONE").seen && test_dontfrag_len > (size_t)old_floor
		&& test_dontfrag_len < (size_t)ceiling,
		"open grid search %s: probes grid size %zu in (%d, %d)", peer->name,
		test_dontfrag_len, old_floor, ceiling);
	utp_destroy(c.ctx);
}

// After a normal search ended at the lowest common size (978 IPv4, 1332 IPv6),
// narrowing to the family floor ends there after losing that old floor twice,
// with no extra grid probes.
static void check_lowest_common_narrows(const struct test_peer *peer, int floor)
{
	int const lowest = peer == &test_ipv6 ? 1380 - 48 : 1006 - 28;
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	for (int i = 0; i < 40 && !test_last_mtu("DONE").seen; i++) {
		if (test_dontfrag_len <= (size_t)lowest) {
			test_now_ms += 10;
			test_conn_ack(&c, test_seq_of(test_sent));
		} else {
			test_lose_probe_sack(&c);
		}
		if (!test_last_mtu("DONE").seen)
			(void)test_write_until_probe(&c, sizeof test_data, 1);
	}
	test_expect_mtu("done at lowest common size", peer, "DONE", lowest, -1, -1);
	(void)test_ack_old_packets(&c);
	lose_all(&c, 4 * (size_t)(lowest - TEST_HEADER), 3);
	(void)test_ack_old_packets(&c);
	size_t const before = test_dontfrag_count;
	for (int i = 0; i < TEST_MTU_PROBE_TRIES; i++) {
		(void)test_write_until_probe(&c, sizeof test_data, 1);
		test_expect(test_dontfrag_len == (size_t)lowest,
			"lowest common %s: probe %d is %zu, want %d", peer->name, i + 1,
			test_dontfrag_len, lowest);
		test_lose_probe_sack(&c);
	}
	test_expect_mtu("lowest common narrowed to family floor", peer, "DONE",
		floor, -1, floor);
	test_expect(test_dontfrag_count == before + TEST_MTU_PROBE_TRIES,
		"lowest common %s: %zu probes (no grid search)", peer->name,
		test_dontfrag_count - before);
	utp_destroy(c.ctx);
}

// After a search ended at a low host or ICMP-reported ceiling with no common
// size below it, a black hole under a small peer window narrows the probe
// below that ceiling; losing it twice still searches the grid below it.
static void check_low_ceiling_small_window_grid(const struct test_peer *peer,
	int floor, int icmp)
{
	// Use the lowest common size (1006 IPv4 / 1380 IPv6), where a host or
	// ICMP-reported ceiling enables grid search while CEILING_SEARCH does not.
	int const ceiling = peer == &test_ipv6 ? 1380 - 48 : 1006 - 28;
	struct test_conn c = test_connected(peer, icmp ? 1452 : (uint64_t)ceiling,
		0, 1000);
	if (icmp) {
		(void)utp_write(c.s, test_data, sizeof test_data);
		utp_process_icmp_fragmentation(c.ctx, test_sent, test_sent_len,
			(const struct sockaddr *)&peer->ss, peer->len,
			(uint16_t)(ceiling + test_ip_overhead(peer)));
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_conn_ack(&c, c.probe);
	test_expect_mtu("done at low ceiling", peer, "DONE", ceiling, ceiling, -1);
	(void)test_ack_old_packets(&c);
	lose_all(&c, 4 * (size_t)(ceiling - TEST_HEADER), 3);
	(void)test_ack_old_packets(&c);
	test_peer_window = (uint32_t)floor + 50;
	for (int i = 0; i < TEST_MTU_PROBE_TRIES; i++) {
		test_conn_ack(&c, test_seq_of(test_sent));
		(void)test_write_until_probe(&c, (size_t)floor - TEST_HEADER, 2);
		test_expect(test_dontfrag_len < (size_t)ceiling,
			"low ceiling window %s%s: probe %zu < %d", peer->name,
			icmp ? " (ICMP)" : "", test_dontfrag_len, ceiling);
		test_now_ms += 10 * 1000;
		utp_check_timeouts(c.ctx);
	}
	test_conn_ack(&c, test_seq_of(test_sent));
	(void)test_write_until_probe(&c, (size_t)floor - TEST_HEADER, 2);
	int const grid = peer == &test_ipv6 ? 1272 : 612;
	test_expect(test_last_mtu("DONE").floor == ceiling
		&& (int)test_dontfrag_len == grid,
		"low ceiling window %s%s: grid probe %zu, want %d", peer->name,
		icmp ? " (ICMP)" : "", test_dontfrag_len, grid);
	utp_destroy(c.ctx);
}

// Below a low host MTU with no common sizes above the family floor, a grid
// search finishes below the host MTU; a later black hole narrowing the path
// further still searches the grid instead of stopping at the family floor.
static void check_low_host_grid_narrows(const struct test_peer *peer, int floor)
{
	int const host = peer == &test_ipv6 ? 1320 : 900;
	int const target = peer == &test_ipv6 ? 1292 : 792;
	struct test_conn c = test_probe_out(peer, (uint64_t)host, 1000);
	for (int i = 0; i < 40 && !test_last_mtu("DONE").seen; i++) {
		if (test_dontfrag_len <= (size_t)target) {
			test_now_ms += 10;
			test_conn_ack(&c, test_seq_of(test_sent));
		} else {
			test_lose_probe_sack(&c);
		}
		if (!test_last_mtu("DONE").seen)
			(void)test_write_until_probe(&c, sizeof test_data, 1);
	}
	int const old_floor = test_last_mtu("DONE").floor;
	test_expect(old_floor > floor && old_floor < host,
		"low host grid %s: done at %d in (%d, %d)", peer->name, old_floor,
		floor, host);
	(void)test_ack_old_packets(&c);
	lose_all(&c, 4 * (size_t)(old_floor - TEST_HEADER), 3);
	(void)test_ack_old_packets(&c);
	(void)test_skip_ceiling_try(&c, (uint64_t)old_floor);
	test_expect(test_dontfrag_len > (size_t)floor
		&& test_dontfrag_len < (size_t)old_floor,
		"low host grid narrows %s: grid probe %zu in (%d, %d)", peer->name,
		test_dontfrag_len, floor, old_floor);
	utp_destroy(c.ctx);
}

// A late ACK of a previously lost probe raises ceiling above an intervening
// ICMP report; that ceiling is probe-confirmed, not ICMP-reported, so losing
// it at a later black hole does not start a grid search below 978.
static void check_late_ack_clears_reported(void)
{
	const struct test_peer *peer = &test_ipv4;
	int const floor = test_family_floor(peer);
	int const lowest = 1006 - 28;
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	// Lose 1252 twice so the next probe is the lowest common size (978).
	test_lose_probe_sack(&c);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_lose_probe_sack(&c);
	uint16_t const probe = test_write_until_probe(&c, sizeof test_data, 1);
	test_expect(test_dontfrag_len == (size_t)lowest,
		"late ack ceiling source: probe %zu, want %d", test_dontfrag_len,
		lowest);
	// Lose the lone probe at timeout (transmissions -> 2, lost_for_size = true),
	// then lower ceiling with an ICMP report below it before a delayed ACK
	// echoes the original padded copy.
	uint64_t const sent_ms = test_now_ms;
	uint16_t const before = (uint16_t)(probe - 1);
	test_conn_sack(&c, before, test_sack_bit(before, (uint16_t)(probe + 1)));
	test_now_ms += 10 * 1000;
	utp_check_timeouts(c.ctx);
	utp_process_icmp_fragmentation(c.ctx, test_sent, test_sent_len,
		(const struct sockaddr *)&peer->ss, peer->len, 900);
	test_expect_mtu("late ack icmp", peer, "ICMP", floor, 872, 872);
	test_now_ms += 10;
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	p.ack_nr = probe;
	p.tv_usec = (uint32_t)((sent_ms + 1) * 1000);
	p.reply_micro = 1000;
	test_receive_pkt(c.ctx, peer, &p);
	test_expect_mtu("late ack raises floor", peer, "ACK", lowest, lowest, -1);
	(void)test_ack_old_packets(&c);
	lose_all(&c, 4 * (size_t)(lowest - TEST_HEADER), 3);
	(void)test_ack_old_packets(&c);
	size_t const probes = test_dontfrag_count;
	for (int i = 0; i < TEST_MTU_PROBE_TRIES; i++) {
		(void)test_write_until_probe(&c, sizeof test_data, 1);
		test_lose_probe_sack(&c);
	}
	test_expect_mtu("late ack black hole ends at floor", peer, "DONE",
		floor, -1, floor);
	test_expect(test_dontfrag_count == probes + TEST_MTU_PROBE_TRIES,
		"late ack black hole: %zu probes (no grid search)",
		test_dontfrag_count - probes);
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
	check_empty_report_keeps_reported(peer, floor);
	check_lone_probe(peer);
	check_held_packet(peer);
	check_held_packet_host_mtu(peer);
	check_old_floor_probed_first(peer);
	check_done_search_stays(peer, floor);
	check_host_ceiling_lost(peer, floor);
	check_black_hole_when_search_due(peer);
	check_periodic_search_stays_due(peer);
	check_real_black_hole_delays_search(peer);
	check_open_search_keeps_ceiling_probed(peer);
	check_lowest_common_narrows(peer, floor);
	check_low_ceiling_small_window_grid(peer, floor, 0);
	check_low_ceiling_small_window_grid(peer, floor, 1);
	check_low_host_grid_narrows(peer, floor);
	if (peer == &test_ipv4) {
		check_open_search_keeps_grid();
		check_late_ack_clears_reported();
	}
}

int main(void)
{
	return test_each_family(check_all);
}
