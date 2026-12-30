/*
 * A flight times out, and one packet in four is lost from then on, resends too. The losses keep
 * cutting the window, and slow start does not double it past them, though all that is lost is
 * resends. The loss of a resend cuts nothing if it went out up to a round trip after the last cut
 * (resent_after_halving): with the cut, or when its first loss showed. So the third round trip
 * after a cut, at the latest, cuts again. The first cut comes in the fourth round trip after the
 * timeout: that leaves a window of one packet, so the fourth packet, the first one lost, goes out
 * in the third.
 */
#include "utp_test.h"

#include <string.h>

enum {
	MTU = 576,
	PAYLOAD = MTU - TEST_HEADER,
	RTT_MS = 120, // longer than MAX_WINDOW_DECAY (100 ms): each round trip can cut the window
	SYN_SEQ = 0x1001,
	MASK = 252, // the longest selective ACK that libutp writes, in bytes
	CAP = 4096, // packets that the test keeps track of
	ROUNDS = 30
};

static uint16_t first; // seq_nr of the first packet after the window grew
static uint8_t held[CAP]; // which packets from `first` on the peer has
static uint16_t sent[CAP]; // the packets sent in this round trip, from `first`
static size_t sent_count;

static void on_sent(utp_callback_arguments *a)
{
	int const seq = test_data_seq(a);
	uint16_t const n = (uint16_t)(seq - first);
	if (seq >= 0 && n < CAP && sent_count < CAP) sent[sent_count++] = n;
}

// The peer acks what it holds: up to the first packet it lacks, and those after it selectively.
static void receive_ack(struct test_conn *c)
{
	size_t missing = 0;
	while (missing < CAP - 1 && held[missing]) ++missing;
	c->peer_ack = (uint16_t)(first + missing - 1);
	struct test_pkt p = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	uint8_t mask[MASK] = { 0 };
	for (int i = 0; i < MASK * 8 && missing + 1 + i < CAP; ++i) {
		if (!held[missing + 1 + i]) continue;
		mask[i / 8] |= (uint8_t)(1u << (i % 8));
		p.sack_len = (i / 32 + 1) * 4;
	}
	p.mask = mask;
	test_receive_pkt(c->ctx, c->peer, &p);
}

static void check_losses(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, MTU, RTT_MS, SYN_SEQ);
	for (int i = 0; i < 9; ++i)
		(void)test_conn_round_trip(&c, RTT_MS, 1000);
	first = (uint16_t)(c.peer_ack + 1);
	memset(held, 0, sizeof held);
	uint16_t unused;
	while (test_conn_fill(&c, &unused) != 0) {}
	size_t const flight = (uint16_t)(test_seq_of(test_sent) - first + 1);
	for (int i = 0; i < 2; ++i) { // the tail loss probe, then the timeout
		sent_count = 0;
		test_sendto_hook = on_sent;
		test_now_ms += 1000;
		utp_check_timeouts(c.ctx);
	}
	test_expect(test_timeouts == 1 && flight >= 200, "%s: a flight of %zu packets times out",
		peer->name, flight);

	utp_socket_stats const *st = utp_get_stats(c.s);
	uint32_t cuts = st->loss_cuts;
	int last_cut = -1, first_cut = ROUNDS; // the round trips that showed them, from 0
	int longest = 0; // round trips from one cut to the next
	long most = 0;
	for (int round = 0, k = 0; round < ROUNDS; ++round) {
		size_t const n = sent_count;
		uint16_t arriving[CAP];
		memcpy(arriving, sent, n * sizeof sent[0]);
		sent_count = 0;
		test_now_ms += RTT_MS;
		for (size_t i = 0; i < n; ++i) {
			if (++k % 4 == 0) continue; // lost
			held[arriving[i]] = 1;
			receive_ack(&c);
			if (test_max_window > most) most = test_max_window;
		}
		utp_check_timeouts(c.ctx);
		(void)utp_write(c.s, test_data, sizeof test_data);
		if (st->loss_cuts == cuts) continue;
		cuts = st->loss_cuts;
		if (last_cut < 0) first_cut = round;
		else if (round - last_cut > longest) longest = round - last_cut;
		last_cut = round;
	}
	if (ROUNDS - last_cut > longest) longest = ROUNDS - last_cut;
	test_expect(first_cut <= 3 && longest <= 3 && most <= 24 * PAYLOAD,
		"%s: one packet in four lost: a cut after %d round trips, then every %d at most, "
		"window %ld at most", peer->name, first_cut + 1, longest, most);
	utp_destroy(c.ctx);
}

int main(void)
{
	return test_each_family(check_losses);
}
