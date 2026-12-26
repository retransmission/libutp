/*
 * UTP_SNDBUF, UTP_RCVBUF and UTP_TARGET_DELAY: a value below 1 is refused.
 * A send buffer smaller than a packet still sends full packets, one at a time.
 */
#include "utp_test.h"

#include <limits.h>

enum { RTT_MS = 20, DELAY_US = 1000, SYN_SEQ = 0x1001 };

static void check_values(void)
{
	static const struct { int opt; const char *name; } options[] = {
		{ UTP_SNDBUF, "UTP_SNDBUF" }, { UTP_RCVBUF, "UTP_RCVBUF" },
		{ UTP_TARGET_DELAY, "UTP_TARGET_DELAY" },
	};
	static const struct { int value, valid; } cases[] = {
		{ INT_MIN, 0 }, { -1, 0 }, { 0, 0 }, { 1, 1 }, { INT_MAX, 1 },
	};
	for (size_t o = 0; o < sizeof options / sizeof options[0]; o++) {
		int const opt = options[o].opt;
		const char *const name = options[o].name;
		for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
			int const value = cases[i].value;
			utp_context *ctx = test_context(1452);
			utp_socket *s = test_connect(ctx, &test_ipv4);
			int const ctx_before = utp_context_get_option(ctx, opt);
			int const before = utp_getsockopt(s, opt);

			int result = utp_context_set_option(ctx, opt, value);
			int got = utp_context_get_option(ctx, opt);
			test_expect(result == (cases[i].valid ? 0 : -1) && got == (cases[i].valid ? value : ctx_before),
				"context %s = %d: returns %d, the option is %d", name, value, result, got);

			result = utp_setsockopt(s, opt, value);
			got = utp_getsockopt(s, opt);
			test_expect(result == (cases[i].valid ? 0 : -1) && got == (cases[i].valid ? value : before),
				"socket %s = %d: returns %d, the option is %d", name, value, result, got);
			utp_destroy(ctx);
		}
	}
}

// With UTP_SNDBUF at `sndbuf`, less than a packet, each round trip carries one full packet.
static void check_sndbuf_below_packet(const struct test_peer *peer, int sndbuf)
{
	size_t const payload = (size_t)test_family_floor(peer) - TEST_HEADER;
	struct test_conn c = test_connected(peer, payload + TEST_HEADER, RTT_MS, SYN_SEQ);
	test_expect(utp_setsockopt(c.s, UTP_SNDBUF, sndbuf) == 0, "sndbuf %d %s: set", sndbuf, peer->name);

	for (int i = 0; i < 4; i++) {
		size_t const before = test_sent_count;
		long const window = test_conn_round_trip(&c, RTT_MS, DELAY_US);
		test_expect(test_sent_count == before + 1 && test_sent_len == payload + TEST_HEADER,
			"sndbuf %d %s, round trip %d: one full packet (%zu packets, the last of %zu bytes)",
			sndbuf, peer->name, i, test_sent_count - before, test_sent_len);
		test_expect(window == (long)payload, "sndbuf %d %s, round trip %d: max_window %ld (want %zu)",
			sndbuf, peer->name, i, window, payload);
	}
	utp_destroy(c.ctx);
}

static void check_family(const struct test_peer *peer)
{
	check_sndbuf_below_packet(peer, 1);
	check_sndbuf_below_packet(peer, test_family_floor(peer) - TEST_HEADER - 1);
}

int main(void)
{
	check_values();
	return test_each_family(check_family);
}
