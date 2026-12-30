// A peer picks its port and its connection ids, so it must not be able to
// tell which of its connections share a bucket of the socket table.
#include "utp_test.h"

#include <string.h>

enum {
	CONNS = 3000,
	FIRST_PORT = 1024,
	// port ^ receive id, the same for each connection
	KEY_XOR = 0x5a5a
};

// The peer's ports, in the order that utp_destroy() deletes their sockets
struct delete_order {
	uint16_t port[CONNS];
	int count;
};
static struct delete_order *deleted;

static void keep_port(utp_socket *s, int state)
{
	if (state != UTP_STATE_DESTROYING) return;
	struct sockaddr_storage name;
	socklen_t len = sizeof name;
	if (utp_getpeername(s, (struct sockaddr *)&name, &len) == 0 && deleted->count < CONNS)
		deleted->port[deleted->count++] = ntohs(((struct sockaddr_in *)&name)->sin_port);
}

static struct test_peer peer_at(uint16_t port)
{
	struct test_peer peer = test_ipv4;
	((struct sockaddr_in *)&peer.ss)->sin_port = htons(port);
	return peer;
}

static void run(struct delete_order *order)
{
	utp_context *ctx = test_context(1452);
	test_track(ctx);

	static uint16_t peer_ack[CONNS];
	int accepted = 0, found = 0;
	for (int i = 0; i < CONNS; ++i) {
		uint16_t const port = (uint16_t)(FIRST_PORT + i);
		struct test_peer const peer = peer_at(port);
		// the receive id of the new socket is the id of the SYN + 1
		struct test_pkt const syn = test_pkt(TEST_ST_SYN, (uint16_t)((port ^ KEY_XOR) - 1), 1, 0);
		test_receive_pkt(ctx, &peer, &syn);
		accepted += test_accept_count == i + 1;
		// the SYN-ACK has the number of the first DATA: the peer acks the one before
		peer_ack[i] = (uint16_t)(test_seq_of(test_sent) - 1);
	}
	test_expect(accepted == CONNS, "%d of %d SYNs accepted", accepted, CONNS);

	for (int i = 0; i < CONNS; ++i) {
		uint16_t const port = (uint16_t)(FIRST_PORT + i);
		struct test_peer const peer = peer_at(port);
		size_t const read = test_read_len;
		struct test_pkt data = test_pkt(TEST_ST_DATA, (uint16_t)(port ^ KEY_XOR), 2,
			peer_ack[i]);
		data.data = test_data;
		data.len = 1;
		test_receive_pkt(ctx, &peer, &data);
		found += test_read_len == read + 1;
	}
	test_expect(found == CONNS, "%d of %d connections get their data", found, CONNS);

	deleted = order;
	test_on_state = keep_port;
	utp_destroy(ctx);
	test_on_state = NULL;
	test_expect(order->count == CONNS, "%d of %d sockets deleted", order->count, CONNS);
}

int main(void)
{
	static struct delete_order first, second;
	run(&first);
	run(&second);
	// Sockets of one bucket are deleted in an order that the insertions alone
	// decide. A secret per context spreads them in its own way.
	test_expect(memcmp(first.port, second.port, sizeof first.port) != 0,
		"two contexts order the same connections in different ways");
	return test_result();
}
