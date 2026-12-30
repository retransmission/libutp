/*
 * An MTU probe is a data packet padded up to the size being probed. Every
 * other packet stays at the floor, a size known to get through, and a lost
 * probe is resent without its padding, so it fits where the floor does.
 */
#include "utp_test.h"

#include <string.h>

// libutp's header_overhead (utp_internal.h), for UTP_ON_OVERHEAD_STATISTICS
enum { HEADER_OVERHEAD = 4 };

// Everything before the probe is acked, and up to two packets after it, too
// few for selective_ack() to resend it: the timeout, `wait_ms` later, counts
// the probe as lost.
static void lose_at_timeout(struct test_conn *c, uint16_t probe, uint64_t wait_ms)
{
	uint16_t const before = (uint16_t)(probe - 1);
	uint32_t sack = 0;
	for (uint16_t seq = (uint16_t)(probe + 1); seq != (uint16_t)(test_seq_of(test_sent) + 1) && seq != (uint16_t)(probe + 3); seq++)
		sack |= test_sack_bit(before, seq);
	test_conn_sack(c, before, sack);
	test_now_ms += wait_ms;
	utp_check_timeouts(c->ctx);
}

// Three packets after the probe are selectively acked: send_packet() resends
// the probe unpadded and counts it as lost.
static void lose_at_sack(struct test_conn *c, uint16_t probe)
{
	test_expect((uint16_t)(test_seq_of(test_sent) - probe) >= 3, "probe %s: 3 packets after it (last %u, probe %u)",
		c->peer->name, test_seq_of(test_sent), probe);
	test_conn_sack_lost(c, probe);
}

// The next probe, lost by a selective ACK MTU_PROBE_TRIES times, everything
// else acked: the search goes on below its size.
static void lose_tries(struct test_conn *c)
{
	for (int i = 0; i < TEST_MTU_PROBE_TRIES; i++) {
		(void)test_write_until_probe(c, sizeof test_data, 1);
		test_lose_probe_sack(c);
	}
}

static size_t max_header_overhead;

static uint64_t on_overhead(utp_callback_arguments *a)
{
	if (a->send && a->type == HEADER_OVERHEAD && a->len > max_header_overhead)
		max_header_overhead = a->len;
	return 0;
}

static void check_probe(const struct test_peer *peer, int floor)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	utp_set_callback(c.ctx, UTP_ON_OVERHEAD_STATISTICS, on_overhead);
	max_header_overhead = 0;
	uint16_t const probe = test_write_until_probe(&c, sizeof test_data, 1);
	// the first probe tries the ceiling
	int const size = 1452;
	test_expect_mtu("probe", peer, "PROBE", floor, 1452, size);
	test_expect(test_dontfrag_len == (size_t)size && test_type_of(test_dontfrag) == TEST_ST_DATA,
		"probe %s: a %d-byte data packet (got %zu)", peer->name, size, test_dontfrag_len);

	size_t const off = test_data_offset(test_dontfrag, test_dontfrag_len);
	size_t const payload = off ? test_dontfrag_len - off : 0;
	int all_x = payload > 0;
	for (size_t i = off; all_x && i < test_dontfrag_len; i++) all_x = test_dontfrag[i] == 'x';
	test_expect(off != 0 && payload <= (size_t)floor - TEST_HEADER && all_x,
		"probe %s: padding chain, then %zu bytes of data, at most a floor-sized packet's", peer->name, payload);
	test_expect(test_sent_len <= (size_t)floor, "probe %s: other packets fit the floor (last %zu)",
		peer->name, test_sent_len);
	// The default UDP overhead includes Teredo's outer headers for IPv6.
	size_t const overhead = off + test_ip_overhead(peer) + (peer == &test_ipv6 ? test_ip_overhead(&test_ipv4) : 0);
	test_expect(max_header_overhead == overhead, "probe %s: %zu bytes of header and padding overhead in one report (got %zu)",
		peer->name, overhead, max_header_overhead);

	// ACKed: the probe's size becomes the floor, and the search is done
	test_conn_ack(&c, probe);
	test_expect_mtu("probe acked", peer, "ACK", size, size, -1);
	utp_destroy(c.ctx);

	// lost: the timeout resends the probe's data without the padding, keeps
	// the window, and the search goes on below it, the ceiling kept.
	// A host MTU 14 bytes over the floor has no common or grid size below
	// it: the ceiling is the only probe, with MTU_PROBE_TRIES. Writes of
	// three packets leave at most two after the probe, all acked: had more
	// been sent, they would have raised duplicate ACKs, and had they timed
	// out too, the loss would be congestion's
	int const ceiling = floor + 14;
	c = test_connected(peer, (uint64_t)ceiling, 0, 1000);
	uint16_t const lost = test_write_until_probe(&c, 3 * (size_t)(floor - TEST_HEADER), 1);
	uint16_t const last = test_seq_of(test_sent);
	lose_at_timeout(&c, lost, 10 * 1000);
	test_expect_mtu("probe lost once", peer, "PROBE-TIMEOUT", floor, ceiling, -1);
	test_expect(test_seq_of(test_sent) == lost && test_sent[1] == 0 && test_sent_len <= (size_t)floor,
		"probe %s: resent as seq %u, %zu bytes, no extension", peer->name, test_seq_of(test_sent), test_sent_len);
	test_conn_ack(&c, last);
	size_t const before = test_sent_count;
	test_dontfrag_len = 0;
	(void)utp_write(c.s, test_data, sizeof test_data);
	test_expect(test_sent_count - before >= 4, "probe lost once %s: the window is kept (%zu packets sent)",
		peer->name, test_sent_count - before);
	uint16_t const again = test_seq_of(test_dontfrag);
	test_expect(test_dontfrag_len == (size_t)ceiling, "probe %s: the same size again (got %zu)", peer->name,
		test_dontfrag_len);

	// lost again: the ceiling goes below it, and no size is left to probe.
	// The packets the first timeout gave up on were acked 10 s after they
	// were sent: those RTT samples put the RTO past 10 s
	lose_at_timeout(&c, again, 60 * 1000);
	test_expect_mtu("probe lost twice", peer, "DONE", floor, ceiling - 1, floor);
	utp_destroy(c.ctx);
}

// Every packet in flight timed out, the probe and the ones after it: an
// outage or congestion, which says nothing about the probe's size.
static void check_all_timed_out(const struct test_peer *peer)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	test_expect(test_seq_of(test_sent) != c.probe, "all timed out %s: packets sent after the probe", peer->name);
	test_conn_ack(&c, (uint16_t)(c.probe - 1));
	test_now_ms += 10 * 1000;
	utp_check_timeouts(c.ctx);
	test_expect(test_last_mtu("TIMEOUT").seen && !test_last_mtu("PROBE-TIMEOUT").seen,
		"all timed out %s: a timeout, the ceiling left alone", peer->name);
	utp_destroy(c.ctx);
}

// The probe and packets after it time out, though one after it was
// selectively acked: the probe is blamed for its size, but the other losses
// are congestion's. The window drops to one packet: only the probe is
// resent, and nothing more within the RTO.
static void check_burst_with_probe(const struct test_peer *peer)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	uint16_t const last = test_seq_of(test_sent);
	test_expect((uint16_t)(last - c.probe) >= 3, "burst %s: 3 packets after the probe (last %u, probe %u)",
		peer->name, (unsigned)last, (unsigned)c.probe);
	uint16_t const before = (uint16_t)(c.probe - 1);
	test_conn_sack(&c, before, test_sack_bit(before, (uint16_t)(c.probe + 1)));
	size_t const sent = test_sent_count;
	test_now_ms += 10 * 1000;
	utp_check_timeouts(c.ctx);
	test_expect(test_last_mtu("PROBE-TIMEOUT").seen && test_sent_count == sent + 1
		&& test_seq_of(test_sent) == c.probe,
		"burst %s: the probe is blamed and resent alone (%zu sends)", peer->name, test_sent_count - sent);
	// The oldest packet is the MTU probe, so no tail loss probe goes. With the
	// 250 ms floor on the timeout, the second timeout comes within 600 ms: it
	// drops the window to one packet, and resends only the probe.
	test_now_ms += 600;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == sent + 2 && test_seq_of(test_sent) == c.probe,
		"burst %s: no more resends at the old window (%zu sends)", peer->name, test_sent_count - sent);
	utp_destroy(c.ctx);
}

// Loss by time marks the probe while later packets are still in flight: its
// resend counts it lost for its size, as a packet after it was acked.
static void check_probe_lost_by_time(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	uint16_t const before = (uint16_t)(c.probe - 1);
	uint16_t const first_last = test_seq_of(test_sent);
	// an ACK of the packet after the probe frees window for a later packet
	test_now_ms += 100;
	uint32_t const second = test_sack_bit(before, (uint16_t)(c.probe + 1));
	test_conn_sack(&c, before, second);
	(void)utp_write(c.s, test_data, 2000);
	uint16_t const later = test_seq_of(test_sent);
	test_expect(later != first_last && (uint16_t)(later - before) < 32, "%s: a later packet (%u, %u)",
		peer->name, first_last, later);
	// its selective ACK: the probe is older by more than the reordering window
	test_now_ms += 100;
	test_conn_sack(&c, before, second | test_sack_bit(before, later));
	utp_socket_stats const *st = utp_get_stats(c.s);
	test_expect(test_last_mtu("PROBE-RESEND").seen && st->mtu_probes_lost == 1,
		"%s: the probe lost by time counts as lost for its size (%u lost)", peer->name, st->mtu_probes_lost);
	utp_destroy(c.ctx);
}

// A selective ACK of three packets after the probe resends it unpadded, and
// the ACK of that resend does not raise the floor. One loss keeps the
// ceiling: the size gets MTU_PROBE_TRIES.
static void check_probe_resent(const struct test_peer *peer, int floor)
{
	// A fixed seq_nr, the SYN at 1000, keeps the test away from the wrap: a
	// packet with seq_nr 0 is never an MTU probe.
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	uint16_t const probe = c.probe;
	int const size = test_first_probe(floor);
	lose_at_sack(&c, probe);
	test_expect_mtu("probe resent", peer, "PROBE-RESEND", floor, 1452, size);
	test_expect(test_seq_of(test_sent) == probe && test_sent[1] == 0 && test_sent_len <= (size_t)floor,
		"probe resent %s: as seq %u, %zu bytes, no extension", peer->name, test_seq_of(test_sent), test_sent_len);
	test_conn_ack(&c, (uint16_t)(probe + 3));
	test_expect(!test_last_mtu("ACK").seen, "probe resent %s: its ACK does not raise the floor", peer->name);
	utp_destroy(c.ctx);
}

// Three duplicate ACKs without a selective ACK, from a peer that has sent
// none, lose the probe: it is resent, and the window is not cut for it
// (RFC 8899, section 3).
static void check_probe_dup_acked(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	uint16_t const probe = test_write_until_probe(&c, sizeof test_data, 1);
	uint32_t const cuts = utp_get_stats(c.s)->loss_cuts;
	size_t const before = test_sent_count;
	test_now_ms += 10;
	for (int i = 0; i < 3; i++)
		test_conn_ack(&c, (uint16_t)(probe - 1));
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == probe,
		"probe dup acked %s: the third duplicate ACK resends it (%zu sent, last %u)", peer->name,
		test_sent_count - before, test_seq_of(test_sent));
	test_expect(utp_get_stats(c.s)->loss_cuts == cuts, "probe dup acked %s: no window cut (%u)", peer->name,
		(unsigned)(utp_get_stats(c.s)->loss_cuts - cuts));
	utp_destroy(c.ctx);
}

// The first probe is acked, and the ACK lets flush_packets() send an older
// queued packet, which becomes the next probe. A selective ACK of it raises
// the floor, as a cumulative one does.
static void check_probe_sacked(const struct test_peer *peer, int floor)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	uint16_t const first = c.probe;
	(void)utp_write(c.s, test_data, sizeof test_data); // queued behind the window
	test_conn_ack(&c, first);
	int const size = test_first_probe(floor);
	test_expect_mtu("first probe acked", peer, "ACK", size, 1452, -1);

	// packets are bigger now: grow the window until it has room for the next
	// probe, leaving the last packet of each round unacked, before it
	for (int round = 0; round < 50 && test_seq_of(test_dontfrag) == first; round++) {
		test_now_ms += 10;
		test_conn_ack(&c, (uint16_t)(test_seq_of(test_sent) - 1));
		if (test_seq_of(test_dontfrag) != first) break;
		(void)utp_write(c.s, test_data, sizeof test_data);
	}
	uint16_t const second = test_seq_of(test_dontfrag);
	struct test_mtu const probe = test_last_mtu("PROBE");
	test_expect(probe.seen && probe.floor == size && (uint16_t)(second - first) >= 2,
		"second probe %s: seq %u, after unacked packets (first %u)", peer->name, second, first);
	// the packet before it is still out: only a selective ACK can ack it
	uint16_t const acked = (uint16_t)(second - 2);
	test_conn_sack(&c, acked, test_sack_bit(acked, second));
	test_expect_mtu("second probe sacked", peer, "ACK", probe.current, 1452, -1);
	utp_destroy(c.ctx);
}

// After a search raised the floor, an ICMP report of a narrower route lowers
// the floor with the ceiling: every packet is floor-sized.
static void check_icmp_below_floor(const struct test_peer *peer, int floor)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	test_conn_ack(&c, c.probe);
	int const size = test_first_probe(floor);
	test_expect_mtu("probe acked", peer, "ACK", size, 1452, -1);

	uint16_t const next_hop = (uint16_t)(size - 14);
	utp_process_icmp_fragmentation(c.ctx, test_sent, test_sent_len,
		(const struct sockaddr *)&peer->ss, peer->len, next_hop);
	// next_hop, or less its IP and UDP headers once they are subtracted
	struct test_mtu const icmp = test_last_mtu("ICMP");
	test_expect(icmp.seen && icmp.floor == icmp.ceiling && icmp.floor <= next_hop && icmp.floor < size,
		"icmp below the floor %s: floor %d, ceiling %d (next-hop %u, floor was %d)",
		peer->name, icmp.floor, icmp.ceiling, (unsigned)next_hop, size);
	test_now_ms += 10;
	test_conn_ack(&c, test_seq_of(test_sent));
	(void)utp_write(c.s, test_data, sizeof test_data);
	test_expect(test_sent_len <= (size_t)icmp.floor, "icmp below the floor %s: new packets fit it (%zu)",
		peer->name, test_sent_len);
	utp_destroy(c.ctx);
}

// An ICMP report quotes the probe, but says a size no smaller than the probe
// fits: wrong for this path, say a tunnel's headers. Each report used to set
// the ceiling to that size and probe it again, for good. Now the probe is
// lost like any other: after MTU_PROBE_TRIES, the ceiling goes below it.
static void check_icmp_too_wide(const struct test_peer *peer, int floor)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	int const size = test_first_probe(floor);
	int const overhead = test_ip_overhead(peer);
	for (int i = 0; i < TEST_MTU_PROBE_TRIES; i++) {
		test_expect((int)test_dontfrag_len == size, "icmp too wide %s: probe %d at %d bytes (got %zu)", peer->name,
			i + 1, size, test_dontfrag_len);
		test_expect(utp_process_icmp_fragmentation(c.ctx, test_dontfrag, test_dontfrag_len,
			(const struct sockaddr *)&peer->ss, peer->len, (uint16_t)(size + overhead)) == 1,
			"icmp too wide %s: the report is recognised", peer->name);
		test_now_ms += 10;
		test_conn_ack(&c, test_seq_of(test_sent));
		(void)test_write_until_probe(&c, sizeof test_data, 1);
	}
	struct test_mtu const icmp = test_last_mtu("ICMP");
	test_expect(icmp.seen && icmp.ceiling == size - 1 && (int)test_dontfrag_len < size,
		"icmp too wide %s: the report lowers the ceiling to %d (got %d), next probe %zu", peer->name, size - 1,
		icmp.ceiling, test_dontfrag_len);
	utp_destroy(c.ctx);
}

// An ICMP report of next-hop size `reported` (UDP payload) that quotes the
// packet sent before the probe in flight. Returns what
// utp_process_icmp_fragmentation() returns.
static int report_other_packet(struct test_conn *c, int reported)
{
	int const overhead = test_ip_overhead(c->peer);
	uint8_t quoted[sizeof test_dontfrag];
	memcpy(quoted, test_dontfrag, test_dontfrag_len);
	uint16_t const other = (uint16_t)(test_seq_of(quoted) - 1);
	quoted[16] = (uint8_t)(other >> 8);
	quoted[17] = (uint8_t)other;
	return utp_process_icmp_fragmentation(c->ctx, quoted, test_dontfrag_len,
		(const struct sockaddr *)&c->peer->ss, c->peer->len, (uint16_t)(reported + overhead));
}

// An ICMP report quotes another packet than the probe, here a late report
// about an earlier one. A size no smaller than the probe, `reported`, is a
// valid ceiling, not a loss of the probe in flight. One at the ceiling
// teaches nothing: the probe stays one, and its ACK raises the floor.
static void check_icmp_other_packet(const struct test_peer *peer, int floor, int reported)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	int const size = test_first_probe(floor);
	test_expect(report_other_packet(&c, reported) == 1, "icmp other packet %s: the report is recognised",
		peer->name);
	test_expect_mtu("icmp other packet", peer, "ICMP", floor, reported, size);
	if (reported == 1452) {
		test_conn_ack(&c, c.probe);
		test_expect_mtu("icmp other packet at the ceiling, probe acked", peer, "ACK", size, 1452, -1);
	}
	utp_destroy(c.ctx);
}

// An ICMP report gives the next hop's MTU: the probe at it is that hop's
// size, not a guess. A random loss of it is tried again at the same size,
// and only a second loss sends the search on below it.
static void check_icmp_probe_lost(const struct test_peer *peer, int floor)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	// a common size in both families: 1400 bytes IP for IPv4, 1420 for IPv6
	int const reported = 1372;
	test_expect(report_other_packet(&c, reported) == 1, "icmp probe lost %s: the report is recognised",
		peer->name);
	test_expect_mtu("icmp probe lost", peer, "ICMP", floor, reported, reported);
	test_conn_ack(&c, test_seq_of(test_sent));
	size_t sizes[TEST_MTU_PROBE_TRIES];
	for (int i = 0; i < TEST_MTU_PROBE_TRIES; i++) {
		(void)test_write_until_probe(&c, sizeof test_data, 1);
		sizes[i] = test_dontfrag_len;
		test_lose_probe_sack(&c);
	}
	struct test_mtu const lost = test_last_mtu("PROBE-RESEND");
	test_expect(sizes[0] == (size_t)reported && sizes[1] == (size_t)reported && lost.ceiling == reported - 1,
		"icmp probe lost %s: probes %zu, %zu at the reported %d, then ceiling %d", peer->name, sizes[0],
		sizes[1], reported, lost.ceiling);
	utp_destroy(c.ctx);
}

// A next-hop MTU of 900 bytes IP (1320 for IPv6), with no common size
// below it, lost twice: the path is narrower than that hop. The search goes
// on over the 20-byte IP sizes below it, as below a host MTU, not done at the
// floor.
static void check_icmp_grid(const struct test_peer *peer)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	int const reported = peer == &test_ipv6 ? 1320 - 48 : 900 - 28;
	test_expect(report_other_packet(&c, reported) == 1, "icmp grid %s: the report is recognised", peer->name);
	test_conn_ack(&c, test_seq_of(test_sent));
	lose_tries(&c);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	int const grid = peer == &test_ipv6 ? 1252 : 732;
	test_expect(!test_last_mtu("DONE").seen && (int)test_dontfrag_len == grid,
		"icmp grid %s: after %d lost twice, probe %zu (want %d)", peer->name, reported, test_dontfrag_len, grid);
	utp_destroy(c.ctx);
}

// An ICMP report quotes the probe P and lowers the ceiling, and the next
// probe Q goes out. The peer still misses P and sends duplicate ACKs of the
// packet before it: they are about P, already counted lost, not about Q. Q
// stays the probe, and its ACK raises the floor.
static void check_icmp_then_dupack(const struct test_peer *peer, int floor, uint16_t syn_seq)
{
	struct test_conn c = test_probe_out(peer, 1452, syn_seq);
	uint16_t const lost = c.probe;
	int const size = test_first_probe(floor);
	int const reported = (floor + size) / 2;
	int const overhead = test_ip_overhead(peer);
	utp_process_icmp_fragmentation(c.ctx, test_dontfrag, test_dontfrag_len,
		(const struct sockaddr *)&peer->ss, peer->len, (uint16_t)(reported + overhead));
	test_expect_mtu("icmp then dupack", peer, "ICMP", floor, reported, reported);
	// The peer acks up to P - 1, then the three packets after P, one STATE
	// each, 10 ms after the packets they answer, the way a peer that has sent
	// selective ACKs does as they arrive: each STATE is a duplicate ACK of
	// P - 1 that selectively acks one more packet. The window has room for Q
	// before the third.
	test_now_ms += 10;
	uint16_t const before = (uint16_t)(lost - 1);
	test_conn_ack(&c, before);
	uint32_t sack = test_sack_bit(before, (uint16_t)(lost + 1));
	test_conn_sack(&c, before, sack);
	sack |= test_sack_bit(before, (uint16_t)(lost + 2));
	test_conn_sack(&c, before, sack);
	size_t const probes = test_dontfrag_count;
	(void)utp_write(c.s, test_data, sizeof test_data);
	test_expect(test_dontfrag_count == probes + 1 && test_dontfrag_len == (size_t)reported,
		"icmp then dupack %s seq %u: the next probe is %d bytes (%zu)", peer->name, syn_seq, reported, test_dontfrag_len);
	uint16_t const probe = test_seq_of(test_dontfrag);
	// the third duplicate ACK
	test_conn_sack(&c, before, sack | test_sack_bit(before, (uint16_t)(lost + 3)));
	test_expect(test_dontfrag_count == probes + 1, "icmp then dupack %s seq %u: one probe in flight", peer->name, syn_seq);
	test_conn_ack(&c, probe);
	test_expect_mtu("icmp then dupack, probe acked", peer, "ACK", reported, -1, -1);
	utp_destroy(c.ctx);
}

// An IPv4 report quotes the probe but gives no valid next-hop MTU: the probe
// was too big, by how much is unknown. It counts the probe lost, and the
// ceiling goes just below it after MTU_PROBE_TRIES.
static void check_icmp_no_size_about_probe(const struct test_peer *peer, int floor, uint16_t next_hop)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	int const size = test_first_probe(floor);
	for (int i = 0; i < TEST_MTU_PROBE_TRIES; i++) {
		test_expect((int)test_dontfrag_len == size, "icmp next-hop %u %s: probe %d at %d bytes (got %zu)",
			(unsigned)next_hop, peer->name, i + 1, size, test_dontfrag_len);
		utp_process_icmp_fragmentation(c.ctx, test_dontfrag, test_dontfrag_len,
			(const struct sockaddr *)&peer->ss, peer->len, next_hop);
		int const last_try = i + 1 == TEST_MTU_PROBE_TRIES;
		test_expect_mtu("icmp with no size about the probe", peer, "ICMP", floor,
			last_try ? size - 1 : 1452, last_try ? -1 : size);
		test_now_ms += 10;
		test_conn_ack(&c, test_seq_of(test_sent));
		(void)test_write_until_probe(&c, sizeof test_data, 1);
	}
	utp_destroy(c.ctx);
}

// The same report quotes another packet than the probe: it says nothing about
// the probe, which stays in flight, and whose ACK raises the floor.
static void check_icmp_no_size_other_packet(const struct test_peer *peer, int floor)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	int const size = test_first_probe(floor);
	test_expect(report_other_packet(&c, -test_ip_overhead(peer)) == 1,
		"icmp with no size about another packet %s: the report is recognised", peer->name);
	test_expect_mtu("icmp with no size about another packet", peer, "ICMP", floor, 1452, size);
	test_conn_ack(&c, c.probe);
	test_expect_mtu("icmp with no size about another packet, probe acked", peer, "ACK", size, 1452, -1);
	utp_destroy(c.ctx);
}

// An ICMPv6 report of less than IPv6's minimum MTU, 1280 bytes, is discarded
// (RFC 8201, section 4), also when it quotes the probe: the probe stays in
// flight, and its ACK raises the floor below an unchanged ceiling.
static void check_icmp_below_ipv6_min(uint16_t next_hop)
{
	const struct test_peer *const peer = &test_ipv6;
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	int const size = test_first_probe(test_family_floor(peer));
	uint32_t const lost = utp_get_stats(c.s)->mtu_probes_lost;
	test_expect(utp_process_icmp_fragmentation(c.ctx, test_dontfrag, test_dontfrag_len,
		(const struct sockaddr *)&peer->ss, peer->len, next_hop) == 1,
		"icmp next-hop %u %s: the report is recognised", (unsigned)next_hop, peer->name);
	utp_socket_stats const *const st = utp_get_stats(c.s);
	test_expect(!test_last_mtu("ICMP").seen && st->mtu_probes_lost == lost && st->icmp_too_big == 1,
		"icmp next-hop %u %s: discarded, and counted (%u probes lost, %u before, %u reports)",
		(unsigned)next_hop, peer->name, st->mtu_probes_lost, lost, st->icmp_too_big);
	test_conn_ack(&c, c.probe);
	test_expect_mtu("icmp below the IPv6 minimum, probe acked", peer, "ACK", size, 1452, -1);
	utp_destroy(c.ctx);
}

// Floor and ceiling 20 bytes apart: mtu.last leaves a full packet no room for
// the padding, so the probe is the smallest size that has, and the search
// ends. For IPv4 a grid size (620 bytes of IP) is in the gap: it goes first.
static void check_small_gap(const struct test_peer *peer, int floor)
{
	struct test_conn c = test_probe_out(peer, (uint64_t)floor + 20, 1000);
	int const size = peer == &test_ipv6 ? 1244 : 592;
	test_expect(test_dontfrag_len == (size_t)size, "small gap %s: a %d-byte probe (got %zu)",
		peer->name, size, test_dontfrag_len);
	test_conn_ack(&c, c.probe);
	test_expect_mtu("small gap acked", peer, "DONE", size, -1, size);
	utp_destroy(c.ctx);
}

// A jumbo host MTU, 9000 bytes IP, on an Ethernet path. After the jumbo
// probe is lost twice (MTU_PROBE_TRIES), Ethernet's size is next, and its
// ACK ends the search there.
static void check_jumbo(const struct test_peer *peer)
{
	int const overhead = test_ip_overhead(peer);
	int const ethernet = 1500 - overhead;
	// test_dontfrag holds 2048 bytes: lose the jumbo probe by hand
	struct test_conn c = test_connected(peer, (uint64_t)(9000 - overhead), 0, 1000);
	lose_tries(&c);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_expect((int)test_dontfrag_len == ethernet, "jumbo %s: after the jumbo probe, probe %d (got %zu)",
		peer->name, ethernet, test_dontfrag_len);
	test_conn_ack(&c, c.probe);
	test_expect_mtu("jumbo, Ethernet acked", peer, "DONE", ethernet, -1, ethernet);
	test_expect(test_dontfrag_count == 3, "jumbo %s: 3 probes (%zu)", peer->name, test_dontfrag_count);
	utp_destroy(c.ctx);
}

// A path narrower than every common size below the ceiling: each probe is
// lost twice (MTU_PROBE_TRIES), and once no common size is left the search
// ends at the floor, with no binary search between them. The ceiling, then a
// binary search over the common sizes below it: 2 for IPv4 (1252, 978), 4 of
// 10 for IPv6.
static void check_cutoff(const struct test_peer *peer, int floor)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	// 20 rounds: far more than the 10 probes the search needs
	for (int round = 0; round < 20; round++) {
		lose_at_sack(&c, c.probe);
		test_now_ms += 10;
		test_conn_ack(&c, test_seq_of(test_sent));
		if (test_last_mtu("DONE").seen) break;
		(void)test_write_until_probe(&c, sizeof test_data, 1);
	}
	struct test_mtu const done = test_last_mtu("DONE");
	size_t const want = peer == &test_ipv6 ? 10 : 6;
	test_expect(done.seen && done.floor == floor && test_dontfrag_count == want,
		"cutoff %s: done at %d after %zu probes (want %d after %zu)", peer->name, done.floor, test_dontfrag_count,
		floor, want);
	utp_destroy(c.ctx);
}

// A host MTU 90 bytes over the floor, with no common size below it: after the
// ceiling, the probe is the median IP size that is a multiple of 20 (660 for
// IPv4, 1340 for IPv6), and its second loss (MTU_PROBE_TRIES) lowers the
// ceiling below it.
static void check_grid(const struct test_peer *peer, int floor)
{
	int const ceiling = floor + 90;
	struct test_conn c = test_probe_out(peer, (uint64_t)ceiling, 1000);
	int const size = peer == &test_ipv6 ? 1292 : 632;
	test_expect((int)test_dontfrag_len == size, "grid %s: a %d-byte probe (got %zu)", peer->name, size,
		test_dontfrag_len);
	lose_at_sack(&c, c.probe);
	test_expect_mtu("grid probe lost once", peer, "PROBE-RESEND", floor, ceiling, size);
	test_now_ms += 10;
	test_conn_ack(&c, test_seq_of(test_sent));
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_expect((int)test_dontfrag_len == size, "grid %s: the same size again (got %zu)", peer->name,
		test_dontfrag_len);
	lose_at_sack(&c, c.probe);
	test_expect_mtu("grid probe lost twice", peer, "PROBE-RESEND", floor, size - 1, -1);
	utp_destroy(c.ctx);
}

// A bulk sender keeps the window full: each ACK frees about one packet, and
// the next packet takes that room. A probe padded by more than a packet, here
// toward an 8952-byte ceiling, still goes out once the window has grown:
// is_full() keeps room for its padding. Every packet is acked as soon as it
// is sent, one ACK at a time, and the sender writes again after each.
static void check_big_probe_in_full_window(const struct test_peer *peer, int floor)
{
	struct test_conn c = test_connected(peer, 8952, 0, 1000);
	test_conn_ack(&c, c.peer_ack);
	(void)utp_write(c.s, test_data, sizeof test_data);
	size_t const first = test_sent_count;
	uint16_t acked = c.peer_ack;
	int acks = 0;
	for (; acks < 500 && test_dontfrag_count == 0; acks++) {
		if (acked == test_seq_of(test_sent)) break; // nothing in flight
		acked++;
		test_now_ms += 1;
		test_conn_ack(&c, acked);
		(void)utp_write(c.s, test_data, sizeof test_data);
	}
	size_t probe_len = 0;
	for (size_t n = first; n < test_sent_count; n++)
		if (test_sent_nth(n)->len > (size_t)floor) probe_len = test_sent_nth(n)->len;
	test_expect(test_dontfrag_count == 1 && probe_len > 2 * (size_t)floor,
		"big probe in a full window %s: probed %zu bytes after %d ACKs (%zu DF sends)",
		peer->name, probe_len, acks, test_dontfrag_count);
	utp_destroy(c.ctx);
}

// The search tries the ceiling first. Acked, it ends there after one probe.
// With `lose_ceiling` every probe at the ceiling is lost: after
// MTU_PROBE_TRIES, the search ends at the largest common size below it, and
// does not try the ceiling again.
static void check_ceiling_first(const struct test_peer *peer, int lose_ceiling)
{
	char const *what = lose_ceiling ? "ceiling probe lost" : "ceiling first";
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_expect(test_dontfrag_len == 1452, "%s %s: the first probe is 1452 bytes (got %zu)", what, peer->name,
		test_dontfrag_len);
	int ceiling_probes = 0;
	for (int round = 0; round < 20 && !test_last_mtu("DONE").seen; round++) {
		if (test_dontfrag_len == 1452) ceiling_probes++;
		if (lose_ceiling && test_dontfrag_len == 1452)
			lose_at_sack(&c, c.probe);
		else
			test_conn_ack(&c, c.probe);
		if (test_last_mtu("DONE").seen) break;
		test_conn_ack(&c, test_seq_of(test_sent));
		(void)test_write_until_probe(&c, sizeof test_data, 1);
	}
	struct test_mtu const done = test_last_mtu("DONE");
	if (lose_ceiling)
		test_expect(done.seen && done.floor < 1452 && done.floor >= 1452 - 16 && ceiling_probes == 2,
			"%s %s: done at %d, 16 bytes or less below 1452, after 2 ceiling probes (%d)",
			what, peer->name, done.floor, ceiling_probes);
	else
		test_expect(done.seen && done.floor == 1452 && test_dontfrag_count == 1,
			"%s %s: done at %d, the ceiling 1452, after 1 probe (%zu)",
			what, peer->name, done.floor, test_dontfrag_count);
	utp_destroy(c.ctx);
}

// A connection to `peer` with a 1452-byte UDP MTU, its SYN acked; the peer
// advertises `window` bytes from that ACK on.
static struct test_conn connect_acked(const struct test_peer *peer, uint32_t window)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	test_peer_window = window;
	test_conn_ack(&c, c.peer_ack);
	return c;
}

// The peer's receive window holds two packets: too few after a probe to raise
// duplicate ACKs. The probe goes out with nothing else sent, and its timeout
// blames it alone. With `tail` bytes more per write, the probe is the first
// packet of a write, and Nagle holds the rest in the window, unsent. The
// ceiling stays: one loss gets a second try (MTU_PROBE_TRIES).
static void check_lone_probe(const struct test_peer *peer, int floor, size_t tail)
{
	struct test_conn c = connect_acked(peer, 2 * (uint32_t)floor);
	uint16_t const probe = test_write_until_probe(&c, (size_t)floor - TEST_HEADER + tail, 2);
	int const size = (int)test_dontfrag_len;
	test_expect(test_dontfrag_len != 0 && test_seq_of(test_sent) == probe,
		"lone probe %s, %zu-byte tail: the last packet sent (last %u, probe %u)", peer->name, tail,
		test_seq_of(test_sent), probe);
	test_now_ms += 10 * 1000;
	utp_check_timeouts(c.ctx);
	struct test_mtu const lost = test_last_mtu("PROBE-TIMEOUT");
	test_expect(lost.seen && lost.floor == floor && lost.ceiling == 1452,
		"lone probe lost %s, %zu-byte tail: probe %d, floor %d, ceiling %d", peer->name, tail, size, lost.floor,
		lost.ceiling);
	utp_destroy(c.ctx);
}

// The peer's window changes between probes, so each lone probe is made
// smaller than the ceiling to fit a different window (1412 bytes, then 1252
// or 1282). Probes lost in a row lower the ceiling all the same: a loss at a
// smaller size says a larger one fails too.
static void check_lone_probe_window_changes(const struct test_peer *peer, int floor)
{
	struct test_conn c = connect_acked(peer, 2 * (uint32_t)floor);
	int sizes[TEST_MTU_PROBE_TRIES];
	for (int i = 0; i < TEST_MTU_PROBE_TRIES; i++) {
		test_peer_window = i % 2 ? 1300 : 1400;
		test_conn_ack(&c, test_seq_of(test_sent));
		(void)test_write_until_probe(&c, (size_t)floor - TEST_HEADER, 2);
		sizes[i] = (int)test_dontfrag_len;
		test_now_ms += 10 * 1000;
		utp_check_timeouts(c.ctx);
	}
	struct test_mtu const lost = test_last_mtu("PROBE-TIMEOUT");
	test_expect(sizes[1] < sizes[0], "window changes %s: 2nd probe %d under the 1st %d", peer->name, sizes[1],
		sizes[0]);
	test_expect(lost.seen && lost.ceiling < sizes[0], "window changes %s: two probes lost, ceiling %d under %d",
		peer->name, lost.ceiling, sizes[0]);
	utp_destroy(c.ctx);
}

// The peer's window holds three packets, too few for a probe with followers.
// Each probe meets an ICMP report of a route 20 bytes narrower, so the
// search goes on. For 3 rounds every packet is acked, and the window grows.
// From then on the sender keeps it full: each round acks the oldest packet
// only, and the next packet takes its room. No new packet is ever the
// oldest, so a lone probe goes out only if new packets wait for the window
// to drain, which takes as many rounds as the window holds packets.
static void check_lone_probe_steady(const struct test_peer *peer, int floor)
{
	struct test_conn c = connect_acked(peer, 3 * (uint32_t)(floor - TEST_HEADER));
	int const overhead = test_ip_overhead(peer);
	uint16_t next = (uint16_t)(c.peer_ack + 1);
	int wait = 0, longest = 0, not_oldest = 0;
	for (int round = 0; round < 50; round++) {
		size_t const probes = test_dontfrag_count;
		(void)utp_write(c.s, test_data, sizeof test_data);
		if (test_dontfrag_count != probes) {
			if (round >= 3 && test_seq_of(test_dontfrag) != next) not_oldest++;
			(void)utp_process_icmp_fragmentation(c.ctx, test_dontfrag, test_dontfrag_len,
				(const struct sockaddr *)&peer->ss, peer->len, (uint16_t)(test_dontfrag_len + overhead - 20));
			wait = 0;
		} else if (round >= 3 && !test_last_mtu("DONE").seen && ++wait > longest) {
			longest = wait;
		}
		test_now_ms += 10;
		uint16_t const last = test_seq_of(test_sent);
		if (round < 3) {
			test_conn_ack(&c, last);
			next = (uint16_t)(last + 1);
		} else if ((uint16_t)(last - next) < 0x8000) {
			test_conn_ack(&c, next++);
		}
	}
	test_expect(longest <= 3, "lone probe in a steady stream %s: at most 3 rounds without a probe (%d)", peer->name,
		longest);
	test_expect(not_oldest == 0, "lone probe in a steady stream %s: each probe the oldest in flight (%d not)",
		peer->name, not_oldest);
	utp_destroy(c.ctx);
}

// An 8952-byte host MTU and a 3000-byte peer window: a probe at the ceiling,
// or at the midpoint, would never fit the window. Each probe takes the next
// lower common size until it fits, so probes go out and the floor climbs. New packets
// wait for a lone probe at most one round per probe: other rounds send at
// least half the window, once slow start has filled it (3 rounds).
static void check_lone_probe_too_big(const struct test_peer *peer, int floor)
{
	struct test_conn c = test_connected(peer, 8952, 0, 1000);
	test_peer_window = 3000;
	test_conn_ack(&c, c.peer_ack);
	int held = 0;
	for (int round = 0; round < 40; round++) {
		size_t const bytes = test_sent_bytes;
		(void)utp_write(c.s, test_data, sizeof test_data);
		if (round >= 3 && test_sent_bytes - bytes < test_peer_window / 2) held++;
		test_now_ms += 10;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	struct test_mtu const acked = test_last_mtu("ACK");
	// the floor climbs to the window: a probe at most 40 bytes, two 20-byte steps, short of it
	test_expect(acked.seen && acked.floor > floor && acked.floor - TEST_HEADER + 40 >= (int)test_peer_window
			&& acked.floor - TEST_HEADER <= (int)test_peer_window,
		"probe too big for the window %s: the floor climbs to the window (%d)", peer->name, acked.floor);
	test_expect((size_t)held <= test_dontfrag_count,
		"probe too big for the window %s: at most a held round per probe (%d held, %zu probes)", peer->name,
		held, test_dontfrag_count);
	utp_destroy(c.ctx);
}

// The peer's window holds four packets and a little more. A probe's padding
// does not fit next to three full packets: the window must count it, so the
// bytes in flight stay within the peer's window. The probe goes out first,
// with nothing before it in flight, rather than among packets with too few
// after it to raise duplicate ACKs.
static void check_padding_fits_window(const struct test_peer *peer, int floor)
{
	struct test_conn c = connect_acked(peer, 4 * (uint32_t)(floor - TEST_HEADER) + 50);
	size_t most = 0;
	int rounds_after_probe = 0;
	uint16_t before = 0, followers = 0;
	for (int round = 0; round < 50 && rounds_after_probe < 5; round++) {
		size_t const count = test_sent_count, bytes = test_sent_bytes;
		(void)utp_write(c.s, test_data, sizeof test_data);
		// everything sent since the last ACK is in flight; less the headers
		size_t const in_flight = test_sent_bytes - bytes - TEST_HEADER * (test_sent_count - count);
		if (in_flight > most) most = in_flight;
		if (test_dontfrag_len != 0 && rounds_after_probe++ == 0) {
			// each round starts with nothing in flight
			followers = (uint16_t)(test_seq_of(test_sent) - test_seq_of(test_dontfrag));
			before = (uint16_t)(test_sent_count - count - 1 - followers);
		}
		test_now_ms += 10;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	test_expect(test_dontfrag_len != 0 && most <= test_peer_window,
		"padding in the window %s: a probe, and at most %u bytes in flight (got %zu)",
		peer->name, test_peer_window, most);
	test_expect(before == 0 || followers >= 3,
		"padding in the window %s: the probe first, or 3 packets after it (%u before, %u after)",
		peer->name, (unsigned)before, (unsigned)followers);
	utp_destroy(c.ctx);
}

// A ceiling 90 bytes over the floor, with no common size below it: the
// host's, or with `icmp` an ICMP report's below a 1452-byte host. A peer
// window too small for a probe at it makes the probe smaller, with two tries.
// Lost twice, the search goes on over the grid below it, as when the
// ceiling's own probe is lost, rather than end at the floor.
static void check_lone_probe_grid(const struct test_peer *peer, int floor, int icmp)
{
	int const ceiling = floor + 90;
	struct test_conn c = test_connected(peer, icmp ? 1452 : (uint64_t)ceiling, 0, 1000);
	if (icmp) {
		test_conn_ack(&c, c.peer_ack);
		(void)test_write_until_probe(&c, sizeof test_data, 1);
		test_expect(report_other_packet(&c, ceiling) == 1, "lone probe grid %s: the report is recognised",
			peer->name);
	}
	test_peer_window = (uint32_t)floor + 50;
	int lost[TEST_MTU_PROBE_TRIES];
	for (int i = 0; i < TEST_MTU_PROBE_TRIES; i++) {
		test_conn_ack(&c, test_seq_of(test_sent));
		(void)test_write_until_probe(&c, (size_t)floor - TEST_HEADER, 2);
		lost[i] = (int)test_dontfrag_len;
		test_now_ms += 10 * 1000;
		utp_check_timeouts(c.ctx);
	}
	test_conn_ack(&c, test_seq_of(test_sent));
	(void)test_write_until_probe(&c, (size_t)floor - TEST_HEADER, 2);
	int const grid = peer == &test_ipv6 ? 1272 : 612;
	test_expect(lost[0] < ceiling && lost[1] == lost[0] && !test_last_mtu("DONE").seen
			&& (int)test_dontfrag_len == grid,
		"lone probe grid %s%s: %d, then %d lost under a %d ceiling, then probe %zu (want %d)", peer->name,
		icmp ? " after ICMP" : "", lost[0], lost[1], ceiling, test_dontfrag_len, grid);
	utp_destroy(c.ctx);
}

// The peer's window is too small for a probe at the host's ceiling, an
// Ethernet MTU: the first probe is made smaller to fit it, and the ceiling is
// still to be probed. Once the window grows, the search probes it before the
// common size less than 12 bytes below it (1492 bytes IP): with that one as
// the floor, a full packet could not be padded to the ceiling.
static void check_ceiling_after_small_window(const struct test_peer *peer)
{
	int const ceiling = 1500 - test_ip_overhead(peer);
	struct test_conn c = test_connected(peer, (uint64_t)ceiling, 0, 1000);
	test_peer_window = 1300;
	test_conn_ack(&c, c.peer_ack);
	(void)test_write_until_probe(&c, 500, 2);
	int const first = (int)test_dontfrag_len;
	test_peer_window = 1 << 20;
	for (int round = 0; round < 10; round++) {
		test_conn_ack(&c, test_seq_of(test_sent));
		if (test_last_mtu("DONE").seen) break;
		(void)test_write_until_probe(&c, sizeof test_data, 1);
	}
	struct test_mtu const done = test_last_mtu("DONE");
	test_expect(first != 0 && first < ceiling && done.seen && done.floor == ceiling,
		"ceiling after a small window %s: first probe %d, done at %d (want %d)", peer->name, first,
		done.floor, ceiling);
	utp_destroy(c.ctx);
}

int main(void)
{
	for (size_t i = 0; i < TEST_FAMILIES; i++) {
		const struct test_peer *peer = test_families[i].peer;
		int const floor = test_families[i].floor;
		check_probe(peer, floor);
		check_all_timed_out(peer);
		check_burst_with_probe(peer);
		check_probe_lost_by_time(peer);
		check_probe_resent(peer, floor);
		check_probe_dup_acked(peer);
		check_probe_sacked(peer, floor);
		check_icmp_below_floor(peer, floor);
		check_icmp_too_wide(peer, floor);
		check_icmp_other_packet(peer, floor, test_first_probe(floor));
		check_icmp_other_packet(peer, floor, 1452);
		check_icmp_probe_lost(peer, floor);
		check_icmp_grid(peer);
		check_jumbo(peer);
		if (peer != &test_ipv6) {
			check_icmp_no_size_about_probe(peer, floor, 0);
			check_icmp_no_size_about_probe(peer, floor, 575);
			check_icmp_no_size_other_packet(peer, floor);
		}
		check_icmp_then_dupack(peer, floor, 1000);
		check_icmp_then_dupack(peer, floor, 65530);
		check_small_gap(peer, floor);
		check_cutoff(peer, floor);
		check_grid(peer, floor);
		check_big_probe_in_full_window(peer, floor);
		check_ceiling_first(peer, 0);
		check_ceiling_first(peer, 1);
		check_lone_probe(peer, floor, 0);
		check_lone_probe_window_changes(peer, floor);
		check_lone_probe(peer, floor, 44);
		check_lone_probe_steady(peer, floor);
		check_lone_probe_too_big(peer, floor);
		check_padding_fits_window(peer, floor);
		check_lone_probe_grid(peer, floor, 0);
		check_lone_probe_grid(peer, floor, 1);
		check_ceiling_after_small_window(peer);
	}
	static const uint16_t below_ipv6_min[] = { 0, 575, 1000, 1279 };
	for (size_t i = 0; i < sizeof below_ipv6_min / sizeof below_ipv6_min[0]; i++)
		check_icmp_below_ipv6_min(below_ipv6_min[i]);
	return test_result();
}
