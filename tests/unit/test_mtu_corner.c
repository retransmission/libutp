/*
 * Corners of the MTU search: what can happen around a probe in flight,
 * the duplicate-ACK path, and host UDP MTUs far from the usual ones.
 */
#include "utp_test.h"

#include <string.h>

// Three duplicate ACKs of the packet before the probe: it was lost, most
// likely for its size, before any ICMP or timeout says so.
static void check_dupack_blames_probe(const struct test_peer *peer, int floor)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	int const size = test_first_probe(floor);
	// MTU_PROBE_TRIES losses of a size lower the ceiling below it
	for (int i = 0; i < TEST_MTU_PROBE_TRIES; i++) {
		if (i > 0) {
			test_now_ms += 10;
			test_conn_ack(&c, test_seq_of(test_sent));
			(void)test_write_until_probe(&c, sizeof test_data, 1);
		}
		test_expect((uint16_t)(test_seq_of(test_sent) - c.probe) >= 3 && (int)test_dontfrag_len == size,
			"dupack %s: 3 packets after the probe of %d bytes (got %zu)", peer->name, size, test_dontfrag_len);
		test_lose_probe_dupack(&c);
	}
	test_expect_mtu("dupack before the probe", peer, "DUPACK", floor, size - 1, -1);
	utp_destroy(c.ctx);
}

enum loss { NO_LOSS, PROBE_SILENT, PROBE_REPORTED, TWO_REPORTED, AFTER_PROBE };

// A selective ACK of three packets after the lost one resends it. The lost
// packet is the probe, or for PROBE_REPORTED the probe after an ICMP report
// quoting it. For TWO_REPORTED, a second probe goes out after that report
// and is reported too, before the first is resent. For AFTER_PROBE it is
// the packet after the acked probe. Returns
// how many bytes the next write sends once everything is acked: the
// window.
static size_t window_after_loss(const struct test_peer *peer, int floor, enum loss loss)
{
	// Without fix/utp-connect-fast-resend, selective_ack() resends nothing
	// when the SYN's random seq_nr is far from 1: start at 1000
	struct test_conn c = test_connected(peer, 1452, 10, 1000);
	(void)test_skip_ceiling_try(&c, 1452);
	uint16_t last = test_seq_of(test_sent);
	uint16_t const lost = loss == AFTER_PROBE ? (uint16_t)(c.probe + 1) : c.probe;
	test_expect((uint16_t)(last - lost) >= 3, "loss %s: 3 packets after the lost one", peer->name);
	if (loss == PROBE_REPORTED || loss == TWO_REPORTED)
		test_expect(utp_process_icmp_fragmentation(c.ctx, test_dontfrag, test_dontfrag_len,
			(const struct sockaddr *)&peer->ss, peer->len, (uint16_t)(test_first_probe(floor) - 14)) == 1,
			"icmp loss %s: the ICMP report is taken", peer->name);
	if (loss == TWO_REPORTED) {
		// two packets after it arrive: room for a probe, one short of a resend
		uint16_t const before = (uint16_t)(lost - 1);
		test_conn_sack(&c, before, test_sack_bit(before, (uint16_t)(lost + 1)) | test_sack_bit(before, (uint16_t)(lost + 2)));
		size_t const probes = test_dontfrag_count;
		(void)utp_write(c.s, test_data, sizeof test_data);
		test_expect(test_dontfrag_count == probes + 1, "icmp loss %s: a second probe goes out", peer->name);
		last = test_seq_of(test_sent);
		test_expect(utp_process_icmp_fragmentation(c.ctx, test_dontfrag, test_dontfrag_len,
			(const struct sockaddr *)&peer->ss, peer->len, (uint16_t)(test_dontfrag_len - 14)) == 1,
			"icmp loss %s: the second ICMP report is taken", peer->name);
	}
	if (loss != NO_LOSS) test_conn_sack_lost(&c, lost);
	test_expect(loss == NO_LOSS || test_seq_of(test_sent) == lost, "loss %s: %u is resent (last sent %u)",
		peer->name, (unsigned)lost, (unsigned)test_seq_of(test_sent));
	test_now_ms += 10;
	test_conn_ack(&c, last);
	size_t const sent = test_sent_bytes;
	(void)utp_write(c.s, test_data, sizeof test_data);
	utp_destroy(c.ctx);
	return test_sent_bytes - sent;
}

// A lost probe was most likely too big: its resend keeps the window,
// whether ICMP reported it or not. Any other loss is congestion's and
// halves it (maybe_decay_win()). The windows differ by a few packets of
// growth, as the acked bytes do, so the test draws the line at 85% of the
// window after no loss: a halved window ends near half.
static void check_probe_loss_keeps_window(const struct test_peer *peer, int floor)
{
	size_t const none = window_after_loss(peer, floor, NO_LOSS);
	size_t const silent = window_after_loss(peer, floor, PROBE_SILENT);
	size_t const reported = window_after_loss(peer, floor, PROBE_REPORTED);
	size_t const two = window_after_loss(peer, floor, TWO_REPORTED);
	size_t const other = window_after_loss(peer, floor, AFTER_PROBE);
	test_expect(silent * 100 >= none * 85 && reported * 100 >= none * 85 && two * 100 >= none * 85
			&& other * 100 < none * 85,
		"loss %s: window after the resend, in bytes: none %zu, probe %zu, reported probe %zu, two reported %zu, "
		"other %zu", peer->name, none, silent, reported, two, other);
}

// Duplicate ACKs of the packet before an older one than the probe: that
// packet was lost, which says nothing about the probe. The probe stays the
// probe: no new one goes out, and its ACK raises the floor.
static void check_dupack_before_probe(const struct test_peer *peer)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	uint16_t const first = c.probe;
	test_conn_ack(&c, first);
	test_expect((uint16_t)(test_seq_of(test_sent) - first) >= 1, "dupack of an older packet %s: a packet after the first probe",
		peer->name);
	size_t const probes = test_dontfrag_count;
	(void)utp_write(c.s, test_data, sizeof test_data);
	test_expect(test_dontfrag_count == probes + 1, "dupack of an older packet %s: the next probe goes out", peer->name);
	uint16_t const probe = test_seq_of(test_dontfrag);
	int const size = (int)test_dontfrag_len;
	test_expect((uint16_t)(probe - first) > 4, "dupack of an older packet %s: 3 packets between the lost one and the probe",
		peer->name);
	test_now_ms += 10;
	uint32_t sack = 0;
	for (int i = 1; i <= 3; i++) {
		sack |= test_sack_bit(first, (uint16_t)(first + 1 + i));
		test_conn_sack(&c, first, sack); // the packet after `first` is lost
	}
	test_expect(!test_last_mtu("DUPACK").seen, "dupack of an older packet %s: no blame on the probe", peer->name);
	test_expect(test_dontfrag_count == probes + 1, "dupack of an older packet %s: no new probe", peer->name);
	test_conn_ack(&c, probe);
	test_expect_mtu("dupack of an older packet, probe acked", peer, "ACK", size, -1, -1);
	utp_destroy(c.ctx);
}

// ICMP quoting the probe arrives after its ACK raised the floor: the search
// must stay consistent, whatever next-hop it reports.
static void check_icmp_after_ack(const struct test_peer *peer, int floor)
{
	static const int below[] = { 0, 14, 200 };
	for (size_t i = 0; i < sizeof below / sizeof below[0]; i++) {
		struct test_conn c = test_probe_out(peer, 1452, 1000);
		uint8_t quoted[2048];
		size_t const quoted_len = test_dontfrag_len;
		memcpy(quoted, test_dontfrag, quoted_len);
		test_conn_ack(&c, c.probe);
		uint16_t const next_hop = (uint16_t)(test_first_probe(floor) - below[i]);
		utp_process_icmp_fragmentation(c.ctx, quoted, quoted_len,
			(const struct sockaddr *)&peer->ss, peer->len, next_hop);
		struct test_mtu const icmp = test_last_mtu("ICMP");
		test_expect(icmp.seen && icmp.floor <= icmp.ceiling,
			"icmp after the probe's ack %s, next-hop %u: floor %d, ceiling %d", peer->name, (unsigned)next_hop,
			icmp.floor, icmp.ceiling);
		test_now_ms += 10;
		test_conn_ack(&c, test_seq_of(test_sent));
		(void)utp_write(c.s, test_data, sizeof test_data);
		test_expect(test_sent_len <= (size_t)icmp.floor || test_sent[1] != 0,
			"icmp after the probe's ack %s: new packets fit the floor (%zu)", peer->name, test_sent_len);
		utp_destroy(c.ctx);
	}
}

// The socket is closed with a probe in flight: the FIN is not a probe, and
// the probe's ACK still counts.
static void check_close_with_probe_out(const struct test_peer *peer, int floor)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	size_t const probes = test_dontfrag_count;
	utp_close(c.s);
	test_conn_ack(&c, test_seq_of(test_sent));
	test_expect(test_dontfrag_count == probes, "close %s: the FIN is not a probe", peer->name);
	test_expect_mtu("close with a probe out", peer, "ACK", test_first_probe(floor), 1452, -1);
	utp_destroy(c.ctx);
}

// The peer's window closes with the probe in flight and opens again before
// any timeout: the probe's ACK still raises the floor, and data flows again.
static void check_zero_window(const struct test_peer *peer, int floor)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	test_peer_window = 0;
	test_conn_ack(&c, (uint16_t)(c.probe - 1));
	test_now_ms += 100;
	utp_check_timeouts(c.ctx);
	test_peer_window = 1 << 20;
	test_conn_ack(&c, c.probe);
	test_expect_mtu("zero window, then the probe's ack", peer, "ACK", test_first_probe(floor), 1452, -1);
	size_t const sent = test_sent_count;
	(void)utp_write(c.s, test_data, sizeof test_data);
	test_expect(test_sent_count > sent, "zero window %s: data flows again", peer->name);
	utp_destroy(c.ctx);
}

// Host UDP MTUs far from 1500: a tiny one, the IPv6 minimum's payload
// exactly, and one far above Ethernet. One with no room for payload after the
// 20-byte header is not used: the search keeps to the family's floor. The
// search starts within `ceiling`, and a transfer runs without tripping
// libutp's asserts. A probe is not waited for: at 100 and 1232 bytes the
// floor is the ceiling and none comes. Each write is about 64 packets, which
// makes a probe at 9000 bytes and keeps the tiny MTU's queue short.
static void check_host_mtu(const struct test_peer *peer, uint64_t udp_mtu, int ceiling)
{
	struct test_conn c = test_connected(peer, udp_mtu, 0, 1000);
	struct test_mtu const reset = test_last_mtu("RESET");
	test_expect(reset.seen && reset.floor <= reset.ceiling && reset.ceiling == ceiling,
		"host mtu %u %s: floor %d, ceiling %d", (unsigned)udp_mtu, peer->name, reset.floor, reset.ceiling);
	size_t const len = (size_t)ceiling * 64 < sizeof test_data ? (size_t)ceiling * 64 : sizeof test_data;
	for (int round = 0; round < 20; round++) {
		(void)utp_write(c.s, test_data, len);
		test_now_ms += 10;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	struct test_mtu const last = test_last_mtu("ACK");
	test_expect(!last.seen || (last.floor <= last.ceiling && last.ceiling <= ceiling),
		"host mtu %u %s: the search stays within it (floor %d, ceiling %d)", (unsigned)udp_mtu, peer->name,
		last.floor, last.ceiling);
	utp_destroy(c.ctx);
}

// With no UTP_GET_UDP_MTU callback libutp reads a UDP MTU of 0
static void check_unset_host_mtu(const struct test_peer *peer, int floor)
{
	utp_context *ctx = test_context(1452);
	utp_set_callback(ctx, UTP_GET_UDP_MTU, NULL);
	(void)test_connect(ctx, peer);
	test_expect_mtu("no UTP_GET_UDP_MTU", peer, "RESET", floor, floor, -1);
	utp_destroy(ctx);
}

// the retransmission timeout runs on with nothing in flight: no loss, nothing to log
static void check_no_timeout_when_idle(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	(void)utp_write(c.s, test_data, 100);
	test_conn_ack(&c, test_seq_of(test_sent));
	for (int i = 0; i < 20; i++) {
		test_now_ms += 600;
		utp_check_timeouts(c.ctx);
	}
	test_expect(!test_last_mtu("TIMEOUT").seen,
		"%s: no MTU timeout with nothing in flight", peer->name);
	utp_destroy(c.ctx);
}

// The congestion window can be smaller than the probe: at connect it is 3 or 4
// packets at the floor, under an 8952-byte ceiling. A send buffer of 9000 bytes
// has room for the probe but not for the packets after it, which allows a lone
// probe. New packets must not wait for one that the window cannot hold.
static void check_window_below_probe(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, 8952, 10, 1000);
	test_expect(utp_setsockopt(c.s, UTP_SNDBUF, 9000) == 0, "window below probe %s: UTP_SNDBUF", peer->name);
	size_t const sent = test_sent_count;
	(void)utp_write(c.s, test_data, sizeof test_data);
	test_expect(test_sent_count - sent == test_initial_packets(peer),
		"window below probe %s: the initial window goes out (%zu packets)", peer->name, test_sent_count - sent);
	utp_destroy(c.ctx);
}

int main(void)
{
	for (const struct test_family *f = test_families; f < test_families + TEST_FAMILIES; f++) {
		check_dupack_blames_probe(f->peer, f->floor);
		check_dupack_before_probe(f->peer);
		check_icmp_after_ack(f->peer, f->floor);
		check_probe_loss_keeps_window(f->peer, f->floor);
		check_close_with_probe_out(f->peer, f->floor);
		check_zero_window(f->peer, f->floor);
		check_window_below_probe(f->peer);
		check_no_timeout_when_idle(f->peer);
		check_unset_host_mtu(f->peer, f->floor);
		check_host_mtu(f->peer, 20, f->floor);
		check_host_mtu(f->peer, 21, 21);
		check_host_mtu(f->peer, 100, 100);
		check_host_mtu(f->peer, 1232, 1232);
		check_host_mtu(f->peer, 9000, 9000);
		check_host_mtu(f->peer, 65536, 65535);
	}
	return test_result();
}
