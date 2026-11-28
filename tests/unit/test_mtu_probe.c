/*
 * An MTU probe is a data packet padded up to the size being probed. Every
 * other packet stays at the floor, a size known to get through, and a lost
 * probe is resent without its padding, so it fits where the floor does.
 */
#include "utp_test.h"

#include <string.h>

enum { ST_DATA = 0, HEADER = 20 };

// libutp's header_overhead (utp_internal.h), for UTP_ON_OVERHEAD_STATISTICS
enum { HEADER_OVERHEAD = 4 };

static byte data[64 * 1024];

// the receive window the peer advertises
static uint32 peer_window = 1 << 20;
// bytes write_until_probe() hands utp_write() per round trip
static size_t write_size = sizeof data;

static uint16 seq_of(const byte *pkt) { return (uint16)(pkt[16] << 8 | pkt[17]); }

static void receive_state(utp_context *ctx, const struct test_peer *peer, const byte *syn,
	uint16 ack_nr, uint32 sack)
{
	test_receive_state(ctx, peer, syn, ack_nr, peer_window, sack);
}

static void receive_ack(utp_context *ctx, const struct test_peer *peer, const byte *syn, uint16 ack_nr)
{
	receive_state(ctx, peer, syn, ack_nr, 0);
}

// The selective-ACK bit for `seq`, in a STATE packet that acks up to `ack_nr`.
static uint32 sack_bit(uint16 ack_nr, uint16 seq) { return 1u << (uint16)(seq - ack_nr - 2); }

// Write and ACK everything sent until a new probe goes out, with 10 ms per
// round trip. Leaves the probe unacked; returns its seq_nr.
static uint16 write_until_probe(utp_context *ctx, utp_socket *s, const struct test_peer *peer, const byte *syn)
{
	test_dontfrag_len = 0;
	for (int round = 0; round < 50 && test_dontfrag_len == 0; round++) {
		(void)utp_write(s, data, write_size);
		if (test_dontfrag_len != 0) break;
		test_now_ms += 10;
		receive_ack(ctx, peer, syn, seq_of(test_sent));
	}
	return seq_of(test_dontfrag);
}

// Connect, then write_until_probe().
static uint16 send_until_probe(utp_context *ctx, utp_socket *s, const struct test_peer *peer, byte *syn)
{
	memcpy(syn, test_sent, HEADER);
	receive_ack(ctx, peer, syn, seq_of(syn));
	return write_until_probe(ctx, s, peer, syn);
}

// Everything before the probe is acked, and up to two packets after it, too
// few for selective_ack() to resend it: the timeout, `wait_ms` later, counts
// the probe as lost.
static void lose_at_timeout(utp_context *ctx, const struct test_peer *peer, const byte *syn, uint16 probe,
	uint64 wait_ms)
{
	uint16 const before = (uint16)(probe - 1);
	uint32 sack = 0;
	for (uint16 seq = (uint16)(probe + 1); seq != (uint16)(seq_of(test_sent) + 1) && seq != (uint16)(probe + 3); seq++)
		sack |= sack_bit(before, seq);
	receive_state(ctx, peer, syn, before, sack);
	test_now_ms += wait_ms;
	utp_check_timeouts(ctx);
}

// Three packets after the probe are selectively acked: send_packet() resends
// the probe unpadded and counts it as lost.
static void lose_at_sack(utp_context *ctx, const struct test_peer *peer, const byte *syn, uint16 probe)
{
	test_expect((uint16)(seq_of(test_sent) - probe) >= 3, "probe %s: 3 packets after it (last %u, probe %u)",
		peer->name, seq_of(test_sent), probe);
	uint16 const before = (uint16)(probe - 1);
	receive_state(ctx, peer, syn, before, sack_bit(before, (uint16)(probe + 1))
		| sack_bit(before, (uint16)(probe + 2)) | sack_bit(before, (uint16)(probe + 3)));
}

// Walks the probe's extension chain; returns where the data starts, or 0.
static size_t data_offset(const byte *pkt, size_t len)
{
	if (pkt[1] != 2) return 0; // first: extension bits, which every libutp accepts
	size_t off = HEADER;
	for (byte next = pkt[1]; next != 0;) {
		if (off + 2 > len) return 0;
		next = pkt[off];
		size_t const ext_len = pkt[off + 1];
		for (size_t i = 0; i < ext_len; i++)
			if (pkt[off + 2 + i] != 0) return 0;
		off += 2 + ext_len;
		if (next != 0 && next != 255) return 0;
	}
	return off;
}

static size_t max_header_overhead;

static uint64 on_overhead(utp_callback_arguments *a)
{
	if (a->send && a->type == HEADER_OVERHEAD && a->len > max_header_overhead)
		max_header_overhead = a->len;
	return 0;
}

static void check_probe(const struct test_peer *peer, int floor)
{
	utp_context *ctx = test_context(1452);
	utp_set_callback(ctx, UTP_ON_OVERHEAD_STATISTICS, on_overhead);
	max_header_overhead = 0;
	utp_socket *s = test_connect(ctx, peer);
	byte syn[HEADER];
	uint16 const probe = send_until_probe(ctx, s, peer, syn);
	int const size = (floor + 1452) / 2;
	test_expect_mtu("probe", peer, "PROBE", floor, 1452, size);
	test_expect(test_dontfrag_len == (size_t)size && test_dontfrag[0] >> 4 == ST_DATA,
		"probe %s: a %d-byte data packet (got %zu)", peer->name, size, test_dontfrag_len);

	size_t const off = data_offset(test_dontfrag, test_dontfrag_len);
	size_t const payload = off ? test_dontfrag_len - off : 0;
	int all_x = payload > 0;
	for (size_t i = off; all_x && i < test_dontfrag_len; i++) all_x = test_dontfrag[i] == 'x';
	test_expect(off != 0 && payload <= (size_t)floor - HEADER && all_x,
		"probe %s: padding chain, then %zu bytes of data, at most a floor-sized packet's", peer->name, payload);
	test_expect(test_sent_len <= (size_t)floor, "probe %s: other packets fit the floor (last %zu)",
		peer->name, test_sent_len);
	test_expect(max_header_overhead == off - HEADER, "probe %s: %zu bytes of padding reported as overhead (got %zu)",
		peer->name, off - HEADER, max_header_overhead);

	// ACKed: the probe's size becomes the floor
	receive_ack(ctx, peer, syn, probe);
	test_expect_mtu("probe acked", peer, "ACK", size, 1452, -1);
	utp_destroy(ctx);

	// lost once: the timeout resends the probe's data without the padding,
	// keeps the window, and the next probe tries the same size. Writes of
	// three packets leave at most two after the probe, all acked: had more
	// been sent, they would have raised duplicate ACKs, and had they timed
	// out too, the loss would be congestion's
	ctx = test_context(1452);
	s = test_connect(ctx, peer);
	write_size = 3 * (size_t)(floor - HEADER);
	uint16 const lost = send_until_probe(ctx, s, peer, syn);
	write_size = sizeof data;
	uint16 const last = seq_of(test_sent);
	lose_at_timeout(ctx, peer, syn, lost, 10 * 1000);
	test_expect_mtu("probe lost once", peer, "PROBE-TIMEOUT", floor, 1452, -1);
	test_expect(seq_of(test_sent) == lost && test_sent[1] == 0 && test_sent_len <= (size_t)floor,
		"probe %s: resent as seq %u, %zu bytes, no extension", peer->name, seq_of(test_sent), test_sent_len);
	receive_ack(ctx, peer, syn, last);
	size_t const before = test_sent_count;
	test_dontfrag_len = 0;
	(void)utp_write(s, data, sizeof data);
	test_expect(test_sent_count - before >= 4, "probe lost once %s: the window is kept (%zu packets sent)",
		peer->name, test_sent_count - before);

	// lost again at that size: the ceiling goes below it
	uint16 const again = seq_of(test_dontfrag);
	test_expect(test_dontfrag_len == (size_t)size, "probe %s: the same size again (got %zu)", peer->name,
		test_dontfrag_len);
	// The packets the first timeout gave up on were acked 10 s after they
	// were sent: those RTT samples put the RTO past 10 s
	lose_at_timeout(ctx, peer, syn, again, 60 * 1000);
	receive_ack(ctx, peer, syn, seq_of(test_sent));
	(void)write_until_probe(ctx, s, peer, syn);
	test_expect(test_dontfrag_len == (size_t)(floor + size - 1) / 2,
		"probe lost twice %s: the next probe is below it (got %zu)", peer->name, test_dontfrag_len);
	utp_destroy(ctx);
}

// Every packet in flight timed out, the probe and the ones after it: an
// outage or congestion, which says nothing about the probe's size.
static void check_all_timed_out(const struct test_peer *peer)
{
	utp_context *ctx = test_context(1452);
	utp_socket *s = test_connect(ctx, peer);
	byte syn[HEADER];
	uint16 const probe = send_until_probe(ctx, s, peer, syn);
	test_expect(seq_of(test_sent) != probe, "all timed out %s: packets sent after the probe", peer->name);
	receive_ack(ctx, peer, syn, (uint16)(probe - 1));
	test_now_ms += 10 * 1000;
	utp_check_timeouts(ctx);
	test_expect(test_last_mtu("TIMEOUT").seen && !test_last_mtu("PROBE-TIMEOUT").seen,
		"all timed out %s: a timeout, the ceiling left alone", peer->name);
	utp_destroy(ctx);
}

// The probe and packets after it time out, though one after it was
// selectively acked: the probe is blamed for its size, but the other losses
// are congestion's. The window drops to one packet: only the probe is
// resent, and nothing more within the RTO.
static void check_burst_with_probe(const struct test_peer *peer)
{
	struct test_conn c = test_probe_out(peer, 1452);
	uint16 const last = test_seq_of(test_sent);
	test_expect((uint16)(last - c.probe) >= 3, "burst %s: 3 packets after the probe (last %u, probe %u)",
		peer->name, (unsigned)last, (unsigned)c.probe);
	uint16 const before = (uint16)(c.probe - 1);
	test_receive_sack(c.ctx, c.peer, c.syn, before, test_sack_bit(before, (uint16)(c.probe + 1)));
	size_t const sent = test_sent_count;
	test_now_ms += 10 * 1000;
	utp_check_timeouts(c.ctx);
	test_expect(test_last_mtu("PROBE-TIMEOUT").seen && test_sent_count == sent + 1
		&& test_seq_of(test_sent) == c.probe,
		"burst %s: the probe is blamed and resent alone (%zu sends)", peer->name, test_sent_count - sent);
	test_now_ms += 600;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == sent + 1, "burst %s: no more resends at the old window (%zu sends)",
		peer->name, test_sent_count - sent);
	utp_destroy(c.ctx);
}

static uint64 on_random(utp_callback_arguments *a) { (void)a; return 1000; }

// A selective ACK of three packets after the probe resends it unpadded, and
// the ACK of that resend does not raise the floor. A second loss at that
// size lowers the ceiling.
static void check_probe_resent(const struct test_peer *peer, int floor)
{
	utp_context *ctx = test_context(1452);
	// utp_connect() leaves fast_resend_seq_nr at 1, and selective_ack()
	// resends nothing when seq_nr starts more than half the space away from
	// it. Start near it.
	utp_set_callback(ctx, UTP_GET_RANDOM, on_random);
	utp_socket *s = test_connect(ctx, peer);
	byte syn[HEADER];
	uint16 const probe = send_until_probe(ctx, s, peer, syn);
	int const size = (floor + 1452) / 2;
	lose_at_sack(ctx, peer, syn, probe);
	test_expect_mtu("probe resent", peer, "PROBE-RESEND", floor, 1452, -1);
	test_expect(seq_of(test_sent) == probe && test_sent[1] == 0 && test_sent_len <= (size_t)floor,
		"probe resent %s: as seq %u, %zu bytes, no extension", peer->name, seq_of(test_sent), test_sent_len);
	receive_ack(ctx, peer, syn, (uint16)(probe + 3));
	test_expect(!test_last_mtu("ACK").seen, "probe resent %s: its ACK does not raise the floor", peer->name);

	receive_ack(ctx, peer, syn, seq_of(test_sent));
	uint16 const again = write_until_probe(ctx, s, peer, syn);
	lose_at_sack(ctx, peer, syn, again);
	test_expect_mtu("probe resent twice", peer, "PROBE-RESEND", floor, size - 1, -1);
	utp_destroy(ctx);
}

// The first probe is acked, and the ACK lets flush_packets() send an older
// queued packet, which becomes the next probe. A selective ACK of it raises
// the floor, as a cumulative one does.
static void check_probe_sacked(const struct test_peer *peer, int floor)
{
	utp_context *ctx = test_context(1452);
	utp_socket *s = test_connect(ctx, peer);
	byte syn[HEADER];
	uint16 const first = send_until_probe(ctx, s, peer, syn);
	(void)utp_write(s, data, sizeof data); // queued behind the window
	receive_ack(ctx, peer, syn, first);
	int const size = (floor + 1452) / 2;
	test_expect_mtu("first probe acked", peer, "ACK", size, 1452, -1);

	// packets are bigger now: grow the window until it has room for the next
	// probe, leaving the last packet of each round unacked, before it
	for (int round = 0; round < 50 && seq_of(test_dontfrag) == first; round++) {
		test_now_ms += 10;
		receive_ack(ctx, peer, syn, (uint16)(seq_of(test_sent) - 1));
		if (seq_of(test_dontfrag) != first) break;
		(void)utp_write(s, data, sizeof data);
	}
	uint16 const second = seq_of(test_dontfrag);
	struct test_mtu const probe = test_last_mtu("PROBE");
	test_expect(probe.seen && probe.floor == size && (uint16)(second - first) >= 2,
		"second probe %s: seq %u, after unacked packets (first %u)", peer->name, second, first);
	// the packet before it is still out: only a selective ACK can ack it
	uint16 const acked = (uint16)(second - 2);
	receive_state(ctx, peer, syn, acked, sack_bit(acked, second));
	test_expect_mtu("second probe sacked", peer, "ACK", probe.current, 1452, -1);
	utp_destroy(ctx);
}

// After a search raised the floor, an ICMP report of a narrower route lowers
// the floor with the ceiling: every packet is floor-sized.
static void check_icmp_below_floor(const struct test_peer *peer, int floor)
{
	utp_context *ctx = test_context(1452);
	utp_socket *s = test_connect(ctx, peer);
	byte syn[HEADER];
	uint16 const probe = send_until_probe(ctx, s, peer, syn);
	receive_ack(ctx, peer, syn, probe);
	int const size = (floor + 1452) / 2;
	test_expect_mtu("probe acked", peer, "ACK", size, 1452, -1);

	uint16 const next_hop = (uint16)(size - 14);
	utp_process_icmp_fragmentation(ctx, test_sent, test_sent_len,
		(const struct sockaddr *)&peer->ss, peer->len, next_hop);
	// next_hop, or less its IP and UDP headers once they are subtracted
	struct test_mtu const icmp = test_last_mtu("ICMP");
	test_expect(icmp.seen && icmp.floor == icmp.ceiling && icmp.floor <= next_hop && icmp.floor < size,
		"icmp below the floor %s: floor %d, ceiling %d (next-hop %u, floor was %d)",
		peer->name, icmp.floor, icmp.ceiling, (unsigned)next_hop, size);
	test_now_ms += 10;
	receive_ack(ctx, peer, syn, seq_of(test_sent));
	(void)utp_write(s, data, sizeof data);
	test_expect(test_sent_len <= (size_t)icmp.floor, "icmp below the floor %s: new packets fit it (%zu)",
		peer->name, test_sent_len);
	utp_destroy(ctx);
}

// Floor and ceiling 20 bytes apart: mtu_last leaves a full packet no room for
// the padding, so the probe is the smallest size that has, and the search ends.
static void check_small_gap(const struct test_peer *peer, int floor)
{
	utp_context *ctx = test_context((uint64)floor + 20);
	utp_socket *s = test_connect(ctx, peer);
	byte syn[HEADER];
	uint16 const probe = send_until_probe(ctx, s, peer, syn);
	test_expect(test_dontfrag_len == (size_t)floor + 12, "small gap %s: a %d-byte probe (got %zu)",
		peer->name, floor + 12, test_dontfrag_len);
	receive_ack(ctx, peer, syn, probe);
	test_expect_mtu("small gap acked", peer, "DONE", floor + 12, -1, floor + 12);
	utp_destroy(ctx);
}

// Each round writes `len` bytes and ACKs everything sent, twice, so a tail
// Nagle held goes out and is acked too. Stops when a write sends a probe;
// returns its seq_nr.
static uint16 write_rounds_until_probe(utp_context *ctx, utp_socket *s, const struct test_peer *peer,
	const byte *syn, size_t len)
{
	test_dontfrag_len = 0;
	for (int round = 0; round < 50 && test_dontfrag_len == 0; round++) {
		(void)utp_write(s, data, len);
		if (test_dontfrag_len != 0) break;
		for (int i = 0; i < 2; i++) {
			test_now_ms += 10;
			receive_ack(ctx, peer, syn, seq_of(test_sent));
		}
	}
	return seq_of(test_dontfrag);
}

// A context with a 1452-byte UDP MTU and a connection to `peer`, its SYN
// acked; `syn` gets the SYN.
static utp_context *connect_acked(const struct test_peer *peer, utp_socket **s, byte *syn)
{
	utp_context *ctx = test_context(1452);
	*s = test_connect(ctx, peer);
	memcpy(syn, test_sent, HEADER);
	receive_ack(ctx, peer, syn, seq_of(syn));
	return ctx;
}

// The peer's receive window holds two packets: too few after a probe to raise
// duplicate ACKs. The probe goes out with nothing else sent, and its timeout
// blames it alone. With `tail` bytes more per write, the probe is the first
// packet of a write, and Nagle holds the rest in the window, unsent.
static void check_lone_probe(const struct test_peer *peer, int floor, size_t tail)
{
	peer_window = 2 * (uint32)floor;
	utp_socket *s;
	byte syn[HEADER];
	utp_context *ctx = connect_acked(peer, &s, syn);
	uint16 const probe = write_rounds_until_probe(ctx, s, peer, syn, (size_t)floor - HEADER + tail);
	test_expect(test_dontfrag_len != 0 && seq_of(test_sent) == probe,
		"lone probe %s, %zu-byte tail: the last packet sent (last %u, probe %u)", peer->name, tail,
		seq_of(test_sent), probe);
	test_now_ms += 10 * 1000;
	utp_check_timeouts(ctx);
	test_expect_mtu("lone probe lost", peer, "PROBE-TIMEOUT", floor, 1452, -1);
	utp_destroy(ctx);
	peer_window = 1 << 20;
}

// The peer's window holds four packets and a little more. A probe's padding
// does not fit next to three full packets: the window must count it, so the
// bytes in flight stay within the peer's window. The probe goes out first,
// with nothing before it in flight, rather than among packets with too few
// after it to raise duplicate ACKs.
static void check_padding_fits_window(const struct test_peer *peer, int floor)
{
	peer_window = 4 * (uint32)(floor - HEADER) + 50;
	utp_socket *s;
	byte syn[HEADER];
	utp_context *ctx = connect_acked(peer, &s, syn);
	size_t most = 0;
	int rounds_after_probe = 0;
	uint16 before = 0, followers = 0;
	for (int round = 0; round < 50 && rounds_after_probe < 5; round++) {
		size_t const count = test_sent_count, bytes = test_sent_bytes;
		(void)utp_write(s, data, sizeof data);
		// everything sent since the last ACK is in flight; less the headers
		size_t const in_flight = test_sent_bytes - bytes - HEADER * (test_sent_count - count);
		if (in_flight > most) most = in_flight;
		if (test_dontfrag_len != 0 && rounds_after_probe++ == 0) {
			// each round starts with nothing in flight
			followers = (uint16)(seq_of(test_sent) - seq_of(test_dontfrag));
			before = (uint16)(test_sent_count - count - 1 - followers);
		}
		test_now_ms += 10;
		receive_ack(ctx, peer, syn, seq_of(test_sent));
	}
	test_expect(test_dontfrag_len != 0 && most <= peer_window,
		"padding in the window %s: a probe, and at most %u bytes in flight (got %zu)",
		peer->name, peer_window, most);
	test_expect(before == 0 || followers >= 3,
		"padding in the window %s: the probe first, or 3 packets after it (%u before, %u after)",
		peer->name, (unsigned)before, (unsigned)followers);
	utp_destroy(ctx);
	peer_window = 1 << 20;
}

int main(void)
{
	memset(data, 'x', sizeof data);
	static const struct { const struct test_peer *peer; int floor; } families[] = {
		{ &test_ipv4, 576 }, { &test_ipv6, 1232 }, { &test_v4_mapped, 576 },
	};
	for (size_t i = 0; i < sizeof families / sizeof families[0]; i++) {
		const struct test_peer *peer = families[i].peer;
		int const floor = families[i].floor;
		check_probe(peer, floor);
		check_all_timed_out(peer);
		check_burst_with_probe(peer);
		check_probe_resent(peer, floor);
		check_probe_sacked(peer, floor);
		check_icmp_below_floor(peer, floor);
		check_small_gap(peer, floor);
		check_lone_probe(peer, floor, 0);
		check_lone_probe(peer, floor, 44);
		check_padding_fits_window(peer, floor);
	}
	return test_result();
}
