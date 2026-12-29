#include "utp_test.h"

#include <stdint.h>
#include <string.h>

static const struct test_peer *expected_peer;
static uintptr_t cached_address;
static unsigned mtu_queries, overhead_queries;

static void check_address(utp_callback_arguments *a)
{
	test_expect(a->address_len == expected_peer->len &&
		memcmp(a->address, &expected_peer->ss, expected_peer->len) == 0,
		"%s callback gets the normalized peer address", expected_peer->name);
	uintptr_t const actual = (uintptr_t)a->address;
	if (cached_address == 0)
		cached_address = actual;
	test_expect(actual == cached_address, "%s callbacks reuse one address", expected_peer->name);
}

static uint64_t on_send(utp_callback_arguments *a)
{
	check_address(a);
	return test_on_sendto(a);
}

static uint64_t on_mtu(utp_callback_arguments *a)
{
	++mtu_queries;
	check_address(a);
	return test_udp_mtu;
}

static uint64_t on_overhead(utp_callback_arguments *a)
{
	++overhead_queries;
	check_address(a);
	return 0;
}

static uint64_t on_overhead_statistics(utp_callback_arguments *a) { (void)a; return 0; }

static void check_peer(const struct test_peer *peer, const struct test_peer *normalized)
{
	enum { UDP_MTU = 1452 };
	utp_context *ctx = test_context(UDP_MTU);
	expected_peer = normalized;
	cached_address = 0;
	mtu_queries = overhead_queries = 0;
	utp_set_callback(ctx, UTP_SENDTO, on_send);
	utp_set_callback(ctx, UTP_GET_UDP_MTU, on_mtu);
	utp_set_callback(ctx, UTP_GET_UDP_OVERHEAD, on_overhead);
	// send_data() asks for the overhead only when this callback is set
	utp_set_callback(ctx, UTP_ON_OVERHEAD_STATISTICS, on_overhead_statistics);
	// test_connected() would make its own context: build the connection on this one
	struct test_conn c = { .ctx = ctx, .s = test_connect(ctx, peer), .peer = peer, .peer_seq = 100 };
	utp_socket *s = c.s;

	struct sockaddr_storage actual;
	socklen_t len = sizeof actual;
	test_expect(utp_getpeername(s, (struct sockaddr *)&actual, &len) == 0 &&
		len == normalized->len && memcmp(&actual, &normalized->ss, normalized->len) == 0,
		"%s getpeername returns the normalized address", peer->name);

	enum { SHORT_LEN = 8 }; // less than sizeof(struct sockaddr_in)
	struct sockaddr_storage cut, expected;
	memset(&cut, 0xaa, sizeof cut);
	memset(&expected, 0xaa, sizeof expected);
	memcpy(&expected, &normalized->ss, SHORT_LEN);
	len = SHORT_LEN;
	int const result = utp_getpeername(s, (struct sockaddr *)&cut, &len);
	test_expect(result == 0 && memcmp(&cut, &expected, sizeof cut) == 0,
		"%s getpeername copies only what fits in a short buffer", peer->name);
	test_expect(len == normalized->len,
		"%s getpeername gives the full length for a short buffer: %u, not %u",
		peer->name, (unsigned)len, (unsigned)normalized->len);

	memcpy(c.syn, test_sent, sizeof c.syn);
	c.conn_id = test_conn_id_of(c.syn);
	test_conn_ack(&c, test_seq_of(c.syn));
	uint16_t first;
	test_expect(test_conn_fill(&c, &first) != 0 && mtu_queries != 0 && overhead_queries != 0,
		"%s exercises MTU, overhead, SYN and DATA callbacks", peer->name);

	utp_destroy(ctx);
}

int main(void)
{
	check_peer(&test_ipv4, &test_ipv4);
	check_peer(&test_ipv6, &test_ipv6);
	check_peer(&test_v4_mapped, &test_ipv4);
	return test_result();
}
