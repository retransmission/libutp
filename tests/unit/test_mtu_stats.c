/*
 * utp_get_stats() in every build: the MTU search's floor and ceiling, the
 * probes sent and lost, and the ICMP too-big reports a host passed in. The
 * unit tests build without _DEBUG, as a release build does.
 */
#include "utp_test.h"

static void check_stats(const struct test_peer *peer, int floor)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	utp_socket_stats const *st = utp_get_stats(c.s);
	test_expect(st != NULL, "stats %s: available without _DEBUG", peer->name);
	if (st == NULL) {
		utp_destroy(c.ctx);
		return;
	}
	test_expect(st->nxmit >= 1 && st->nrecv >= 1, "stats %s: the SYN sent and the SYN-ACK received (%u, %u)",
		peer->name, st->nxmit, st->nrecv);
	test_expect(st->mtu_guess == (uint32_t)floor && st->mtu_ceiling == 1452 && st->mtu_probes == 0,
		"stats %s: floor %u, ceiling %u, %u probes at connect (want %d, 1452, 0)", peer->name, st->mtu_guess,
		st->mtu_ceiling, st->mtu_probes, floor);

	// the first probe, then three packets after it selectively acked: its
	// resend counts it lost
	uint16_t const probe = test_write_until_probe(&c, sizeof test_data, 1);
	st = utp_get_stats(c.s);
	test_expect(st->mtu_probes == 1 && st->mtu_probes_lost == 0, "stats %s: 1 probe out, none lost (%u, %u)",
		peer->name, st->mtu_probes, st->mtu_probes_lost);
	test_conn_sack_lost(&c, probe);
	st = utp_get_stats(c.s);
	test_expect(st->mtu_probes_lost == 1, "stats %s: the probe lost (%u)", peer->name, st->mtu_probes_lost);

	// an ICMP report quoting the probe, of a next hop the probe does not fit:
	// its own size, which leaves less once the headers come off
	test_now_ms += 10;
	test_conn_ack(&c, test_seq_of(test_sent));
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	uint16_t const next_hop = (uint16_t)test_dontfrag_len;
	test_expect(utp_process_icmp_fragmentation(c.ctx, test_dontfrag, test_dontfrag_len,
		(const struct sockaddr *)&peer->ss, peer->len, next_hop) == 1, "stats %s: the ICMP report is taken", peer->name);
	st = utp_get_stats(c.s);
	test_expect(st->mtu_probes_lost == 2, "stats %s: the quoted probe lost (%u)", peer->name, st->mtu_probes_lost);
	test_expect(st->icmp_too_big == 1 && st->mtu_ceiling < next_hop && st->mtu_ceiling >= st->mtu_guess,
		"stats %s: %u ICMP reports, ceiling %u, floor %u", peer->name, st->icmp_too_big, st->mtu_ceiling,
		st->mtu_guess);
	utp_destroy(c.ctx);
}

// An ICMP report quoting the probe counts it lost once, also with an invalid
// next hop, or with one the probe fits.
static void check_reported_once(const struct test_peer *peer, uint16_t next_hop)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_expect(utp_process_icmp_fragmentation(c.ctx, test_dontfrag, test_dontfrag_len,
		(const struct sockaddr *)&peer->ss, peer->len, next_hop) == 1, "stats %s: the ICMP report is taken", peer->name);
	utp_socket_stats const *st = utp_get_stats(c.s);
	test_expect(st != NULL && st->mtu_probes_lost == 1, "stats %s: next hop %u counts the probe once (%u)", peer->name,
		next_hop, st != NULL ? st->mtu_probes_lost : 0);
	utp_destroy(c.ctx);
}

int main(void)
{
	for (size_t i = 0; i < TEST_FAMILIES; i++) {
		check_stats(test_families[i].peer, test_families[i].floor);
		if (test_families[i].peer != &test_ipv6) check_reported_once(test_families[i].peer, 0);
		check_reported_once(test_families[i].peer, 1500);
	}
	return test_result();
}
