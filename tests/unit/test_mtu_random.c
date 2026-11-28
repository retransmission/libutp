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

enum { HEADER = 20, SEEDS = 300, STEPS = 400 };

static uint32 rng;

static uint32 next(void)
{
	rng = rng * 1664525u + 1013904223u;
	return rng >> 8;
}

static uint32 pick(uint32 n) { return next() % n; }

static int dead;

static uint64 on_error(utp_callback_arguments *a)
{
	(void)a;
	dead = 1;
	return 0;
}

static const char *const tags[] = { "RESET", "PROBE", "ACK", "DUPACK", "ICMP", "PROBE-TIMEOUT", "PROBE-RESEND", "DONE" };

// Every MTU line kept so far has floor <= ceiling, and a probe's size fits
// its ceiling.
static int consistent(void)
{
	for (size_t i = 0; i < sizeof tags / sizeof tags[0]; i++) {
		struct test_mtu const m = test_last_mtu(tags[i]);
		if (m.seen && m.floor > m.ceiling) return 0;
		if (m.seen && i == 1 && m.current > m.ceiling) return 0;
	}
	return 1;
}

static int run(uint32 seed)
{
	static const uint16 next_hops[] = { 0, 68, 575, 576, 1000, 1279, 1280, 1300, 1400, 1452, 1500, 8191, 9000, 65535 };
	static const uint64 host_mtus[] = { 576, 1000, 1232, 1280, 1400, 1452, 1472 };
	static const uint32 windows[] = { 0, 1000, 5000, 1 << 20 };

	rng = seed;
	const struct test_peer *peer = test_families[seed % TEST_FAMILIES].peer;
	utp_context *ctx = test_context(host_mtus[pick(sizeof host_mtus / sizeof host_mtus[0])]);
	utp_set_callback(ctx, UTP_ON_ERROR, on_error);
	dead = 0;
	utp_socket *s = test_connect(ctx, peer);
	byte syn[HEADER];
	for (int i = 0; i < HEADER; i++) syn[i] = test_sent[i];
	uint16 acked = test_seq_of(syn);
	test_receive_ack(ctx, peer, syn, acked);
	int timeouts = 0; // in a row: four kill the connection

	for (int step = 0; step < STEPS && !dead; step++) {
		uint16 const last = test_seq_of(test_sent);
		uint16 const in_flight = (uint16)(last - acked);
		switch (pick(10)) {
		case 0: case 1:
			(void)utp_write(s, test_data, 1 + pick(sizeof test_data));
			break;
		case 2: // a cumulative ACK of some of what is in flight
			if (in_flight > 0 && in_flight < 1000) acked = (uint16)(acked + 1 + pick(in_flight));
			test_receive_ack(ctx, peer, syn, acked);
			timeouts = 0;
			break;
		case 3: // a selective ACK of random packets after it
			test_receive_sack(ctx, peer, syn, acked, next() | 1);
			break;
		case 4: // a duplicate ACK
			test_receive_ack(ctx, peer, syn, acked);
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
		if (!consistent()) {
			utp_destroy(ctx);
			return 0;
		}
	}
	utp_destroy(ctx);
	return 1;
}

int main(int argc, char **argv)
{
	uint32 first = 1, count = SEEDS;
	if (argc > 1) {
		first = (uint32)strtoul(argv[1], NULL, 10);
		count = 1;
	}
	int failed = 0;
	for (uint32 seed = first; seed < first + count; seed++) {
		if (!run(seed)) {
			printf("FAIL seed %u: an MTU line with floor > ceiling, or a probe over its ceiling\n", (unsigned)seed);
			failed++;
		}
	}
	test_expect(failed == 0, "random walks: %u seeds of %d steps, %d inconsistent", (unsigned)count, STEPS, failed);
	return test_result();
}
