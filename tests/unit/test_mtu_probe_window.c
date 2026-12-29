/*
 * The ACK of an MTU probe raises the packet size. A window that is smaller
 * than one packet of the new size grows to it: with nothing in flight, no ACK
 * would, and the socket would be idle until a timeout.
 */
#include "utp_test.h"

enum {
	RTT_MS = 20,
	HIGH_DELAY_US = 301000, // three times the target delay, over the 1 ms of the other ACKs
	HIGH_RTT_MS = 350, // a round trip with that delay in it
	MAX_WINDOW = 14000, // room for a 9000-byte probe and 3 packets; half of it is less than the probe
	SYN_SEQ = 0x1001
};

// ACK up to `ack_nr`, and selectively ACK `sack`, with a high queuing delay. The third such ACK
// in a row, and those after it, add nothing to the window: libutp takes the least of the last 3.
static void ack_high_delay(struct test_conn *c, uint16_t ack_nr, uint32_t sack)
{
	c->peer_ack = ack_nr;
	struct test_pkt p = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	p.reply_micro = HIGH_DELAY_US;
	p.sack = sack;
	p.sack_len = sack ? 4 : 0;
	test_receive_pkt(c->ctx, c->peer, &p);
}

// A connection with a window of at most MAX_WINDOW, whose first probe is out behind other
// packets, a round trip ago.
static struct test_conn conn_probing(const struct test_peer *peer, uint64_t udp_mtu)
{
	struct test_conn c = test_connected(peer, udp_mtu, RTT_MS, SYN_SEQ);
	test_expect(utp_setsockopt(c.s, UTP_SNDBUF, MAX_WINDOW) == 0, "%s: limit the window to %d",
		peer->name, MAX_WINDOW);
	(void)utp_write(c.s, test_data, sizeof test_data);
	test_now_ms += RTT_MS;
	for (int i = 0; i < 100 && test_dontfrag_count == 0; i++) {
		test_conn_ack(&c, (uint16_t)(c.peer_ack + 1));
		(void)utp_write(c.s, test_data, sizeof test_data);
	}
	c.probe = test_seq_of(test_dontfrag);
	uint16_t const ahead = (uint16_t)(c.probe - c.peer_ack - 1);
	test_expect(test_dontfrag_count == 1 && ahead >= 3, "%s: %zu probe, behind %u packets",
		peer->name, test_dontfrag_count, ahead);
	test_now_ms += HIGH_RTT_MS;
	return c;
}

// The window is smaller than a packet of `udp_mtu` bytes, the probed size. The ACK of `last`
// ACKs the probe and empties the flight: one such packet goes out at once, and no more.
static void expect_one_packet(struct test_conn *c, uint16_t last, int udp_mtu, const char *what)
{
	size_t const payload = (size_t)udp_mtu - TEST_HEADER;
	test_expect(test_max_window < (long)payload,
		"%s %s: max_window %ld before the probe's ACK (want < %zu)",
		what, c->peer->name, test_max_window, payload);
	ack_high_delay(c, last, 0);
	test_expect_mtu(what, c->peer, "DONE", udp_mtu, udp_mtu, udp_mtu);

	size_t const sent = test_sent_count, bytes = test_sent_bytes;
	ssize_t const written = utp_write(c->s, test_data, 2 * payload);
	test_expect(written == (ssize_t)payload && test_sent_count == sent + 1
		&& test_sent_bytes == bytes + (size_t)udp_mtu,
		"%s %s: one full packet goes out (%zd bytes written, %zu packets, max_window %ld)",
		what, c->peer->name, written, test_sent_count - sent, test_max_window);
}

// A loss found while the probe is in flight halves the window to less than the probe.
static void check_loss_cut(const struct test_peer *peer)
{
	enum { UDP_MTU = 9000 };
	struct test_conn c = conn_probing(peer, UDP_MTU);
	uint16_t const last = test_seq_of(test_sent);
	// the oldest packet is lost: the peer gets those between it and the probe, then its resend
	uint32_t sack = 0;
	for (uint16_t seq = (uint16_t)(c.peer_ack + 2); seq != c.probe; seq++) {
		sack |= test_sack_bit(c.peer_ack, seq);
		ack_high_delay(&c, c.peer_ack, sack);
	}
	test_expect(utp_get_stats(c.s)->loss_cuts == 1, "loss cut %s: the loss cuts the window",
		peer->name);
	test_now_ms += HIGH_RTT_MS;
	expect_one_packet(&c, last, UDP_MTU, "loss cut");
	utp_destroy(c.ctx);
}

// The application lowers UTP_SNDBUF to less than a packet while the probe is in flight.
static void check_small_sndbuf(const struct test_peer *peer)
{
	enum { UDP_MTU = 1452 };
	struct test_conn c = conn_probing(peer, UDP_MTU);
	uint16_t const last = test_seq_of(test_sent);
	test_expect(utp_setsockopt(c.s, UTP_SNDBUF, 1) == 0, "small sndbuf %s: lower UTP_SNDBUF",
		peer->name);
	while ((uint16_t)(c.peer_ack + 1) != c.probe)
		ack_high_delay(&c, (uint16_t)(c.peer_ack + 1), 0);
	expect_one_packet(&c, last, UDP_MTU, "small sndbuf");
	utp_destroy(c.ctx);
}

static void check_family(const struct test_peer *peer)
{
	check_loss_cut(peer);
	check_small_sndbuf(peer);
}

int main(void)
{
	return test_each_family(check_family);
}
