#include "utp_test.h"

#include <stdint.h>
#include <string.h>

static const struct test_peer *expected_peer;
static uintptr_t cached_address;
static unsigned sends, mtu_queries;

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

static uint64 on_send(utp_callback_arguments *a)
{
	++sends;
	check_address(a);
	test_sent_len = a->len;
	if (a->len <= sizeof test_sent)
		memcpy(test_sent, a->buf, a->len);
	return 0;
}

static uint64 on_mtu(utp_callback_arguments *a)
{
	++mtu_queries;
	check_address(a);
	return test_udp_mtu;
}

static void check_peer(const struct test_peer *peer, const struct test_peer *normalized)
{
	enum { HEADER = 20, UDP_MTU = 1452 };
	utp_context *ctx = test_context(UDP_MTU);
	expected_peer = normalized;
	cached_address = 0;
	sends = mtu_queries = 0;
	utp_set_callback(ctx, UTP_SENDTO, on_send);
	utp_set_callback(ctx, UTP_GET_UDP_MTU, on_mtu);
	utp_socket *s = test_connect(ctx, peer);

	struct sockaddr_storage actual;
	socklen_t len = sizeof actual;
	test_expect(utp_getpeername(s, (struct sockaddr *)&actual, &len) == 0 &&
		len == normalized->len && memcmp(&actual, &normalized->ss, normalized->len) == 0,
		"%s getpeername returns the normalized address", peer->name);

	byte syn[HEADER];
	memcpy(syn, test_sent, sizeof syn);
	test_receive_ack(ctx, peer, syn, test_seq_of(syn));
	test_expect(utp_write(s, test_data, UDP_MTU - HEADER) == UDP_MTU - HEADER &&
		sends == 2 && mtu_queries != 0, "%s exercises MTU, SYN and DATA callbacks", peer->name);

	utp_destroy(ctx);
}

int main(void)
{
	check_peer(&test_ipv4, &test_ipv4);
	check_peer(&test_ipv6, &test_ipv6);
	check_peer(&test_v4_mapped, &test_ipv4);
	return test_result();
}
