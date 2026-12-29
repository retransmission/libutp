/*
 * Random walks through the MTU search. Each seed drives a connection
 * through a random mix of writes, ACKs, selective ACKs, duplicate ACKs,
 * ICMP reports (good and bogus next-hops), clock jumps, timeouts, 30-minute
 * resets with a new host UDP MTU, and peer window changes.
 *
 * libutp's asserts are on in these builds, so floor <= ceiling and its
 * window accounting are checked at every step. The test checks the rest
 * from outside: every MTU log line has floor <= ceiling, and no probe is
 * larger than the ceiling it was sent under.
 *
 * A failing seed is printed; rerun it alone with `unit_test_mtu_random SEED`.
 */
#include "utp_test.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { SEEDS = 300, STEPS = 400 };

static uint32_t rng;

static uint32_t next(void)
{
	rng = rng * 1664525u + 1013904223u;
	return rng >> 8;
}

static uint32_t pick(uint32_t n) { return next() % n; }

static int inconsistent;

// Checks each MTU line as it is logged, in place of the harness's log
// callback: floor <= ceiling, and a probe's size fits its ceiling.
static uint64_t on_log(utp_callback_arguments *a)
{
	const char *line = strstr((const char *)a->buf, "MTU [");
	if (line == NULL) return 0;
	struct test_mtu const m = test_parse_mtu(line);
	if (m.floor > m.ceiling) inconsistent = 1;
	if (strncmp(line, "MTU [PROBE]", 11) == 0 && m.current > m.ceiling) inconsistent = 1;
	return 0;
}

static int run(uint32_t seed)
{
	static const uint16_t next_hops[] = { 0, 68, 575, 576, 1000, 1279, 1280, 1300, 1400, 1452, 1500, 8191, 9000, 65535 };
	static const uint64_t host_mtus[] = { 576, 1000, 1232, 1280, 1400, 1452, 1472 };
	static const uint32_t windows[] = { 0, 1000, 5000, 1 << 20 };

	rng = seed;
	const struct test_peer *peer = test_families[seed % TEST_FAMILIES].peer;
	inconsistent = 0;
	struct test_conn c = test_connected(peer, host_mtus[pick(sizeof host_mtus / sizeof host_mtus[0])], 0,
		(uint16_t)next());
	utp_context *const ctx = c.ctx;
	utp_set_callback(ctx, UTP_LOG, on_log);
	uint16_t acked = c.peer_ack;
	int timeouts = 0; // in a row: four kill the connection
	uint32_t dup_sack = 0; // the selective ACK of the duplicate ACKs since the last cumulative one

	for (int step = 0; step < STEPS && test_error < 0 && !inconsistent; step++) {
		uint16_t const last = test_seq_of(test_sent);
		uint16_t const in_flight = (uint16_t)(last - acked);
		switch (pick(10)) {
		case 0: case 1:
			(void)utp_write(c.s, test_data, 1 + pick(sizeof test_data));
			break;
		case 2: // a cumulative ACK of some of what is in flight
			if (in_flight > 0 && in_flight < 1000) acked = (uint16_t)(acked + 1 + pick(in_flight));
			test_conn_ack(&c, acked);
			timeouts = 0;
			dup_sack = 0;
			break;
		case 3: // a selective ACK of random packets after it
			test_conn_sack(&c, acked, next() | 1);
			break;
		case 4: // a duplicate ACK 10 ms after the packets it answers, with the selective ACK a peer
			// that has sent one adds: each acks one more packet, so it counts
			test_now_ms += 10;
			dup_sack = dup_sack << 1 | 1;
			test_conn_sack(&c, acked, dup_sack);
			break;
		case 5: // ICMP quoting the last packet sent
			utp_process_icmp_fragmentation(ctx, test_sent, test_sent_len < 64 ? test_sent_len : 64,
				(const struct sockaddr *)&peer->ss, peer->len, next_hops[pick(sizeof next_hops / sizeof next_hops[0])]);
			break;
		case 6:
			test_now_ms += 1 + pick(50);
			break;
		case 7: // a long silence: a timeout, unless that would be the fourth in a row
			if (timeouts < 3) {
				test_now_ms += 1000 + pick(4000);
				utp_check_timeouts(ctx);
				timeouts++;
			}
			break;
		case 8: // the route changes; the 30-minute reset reads it on the next send
			if (timeouts < 3 && pick(4) == 0) {
				test_udp_mtu = host_mtus[pick(sizeof host_mtus / sizeof host_mtus[0])];
				test_now_ms += 31 * 60 * 1000;
				utp_check_timeouts(ctx);
				timeouts++;
			}
			break;
		default: // 9: the peer's receive window changes
			test_peer_window = windows[pick(sizeof windows / sizeof windows[0])];
			break;
		}
	}
	utp_destroy(ctx);
	return !inconsistent;
}

int main(int argc, char **argv)
{
	uint32_t first = 1, count = SEEDS;
	if (argc > 1) {
		first = (uint32_t)strtoul(argv[1], NULL, 10);
		count = 1;
	}
	int failed = 0;
	for (uint32_t seed = first; seed < first + count; seed++) {
		if (!run(seed)) {
			printf("FAIL seed %u: an MTU line with floor > ceiling, or a probe over its ceiling\n", (unsigned)seed);
			failed++;
		}
	}
	test_expect(failed == 0, "random walks: %u seeds of %d steps, %d inconsistent", (unsigned)count, STEPS, failed);
	return test_result();
}
