#include "utp_test.h"

// A callback during SYN acceptance may connect to the same peer and draw an id
// that collides with either id of the new connection, or clear UTP_ON_ACCEPT.
// The application's socket stays intact and the SYN is ignored.

enum { ID = 0x2000 };

static utp_socket *connected;
static uint16_t callback_seed;

static uint64_t on_connect_colliding_id(utp_callback_arguments *a)
{
	test_set_random(a->context, callback_seed);
	connected = test_connect(a->context, &test_ipv4);
	return 0;
}

static uint64_t on_clear_accept(utp_callback_arguments *a)
{
	utp_set_callback(a->context, UTP_ON_ACCEPT, NULL);
	return 0;
}

static void check_connect_in_callback(const char *what, int callback, uint16_t seed)
{
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	connected = NULL;
	callback_seed = seed;
	utp_set_callback(ctx, callback, on_connect_colliding_id);
	struct test_pkt const syn = test_pkt(TEST_ST_SYN, ID, 300, 0);
	test_receive_pkt(ctx, &test_ipv4, &syn);

	test_expect(connected != NULL && test_sent_count == 1
		&& test_type_of(test_sent) == TEST_ST_SYN && test_conn_id_of(test_sent) == seed,
		"%s seed 0x%x: sent %zu packet(s), last type %d id 0x%x", what, seed,
		test_sent_count, test_type_of(test_sent), test_conn_id_of(test_sent));
	test_expect(test_accept_count == 0, "%s seed 0x%x: accepted %d connections", what, seed,
		test_accept_count);
	test_expect(test_on_destroying == 0, "%s seed 0x%x: destroyed %d sockets", what, seed,
		test_on_destroying);
	if (connected != NULL) utp_close(connected);
	utp_destroy(ctx);
}

static void check_clear_accept(const char *what, int callback)
{
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	utp_set_callback(ctx, callback, on_clear_accept);
	struct test_pkt const syn = test_pkt(TEST_ST_SYN, ID, 300, 0);
	test_receive_pkt(ctx, &test_ipv4, &syn);

	test_expect(test_accept_count == 0, "%s: accepted %d", what, test_accept_count);
	test_expect(test_sent_count == 0, "%s: sent %zu packets", what, test_sent_count);
	utp_destroy(ctx);
	test_expect(test_on_destroying == 0,
		"%s: destroyed %d orphaned sockets", what, test_on_destroying);
}

static void check_connect_seed_collision(void)
{
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	test_set_random(ctx, ID);
	utp_socket *first = test_connect(ctx, &test_ipv4);
	uint16_t const first_id = test_conn_id_of(test_sent);

	// Drawing the same seed again must retry instead of replacing `first`.
	test_set_random(ctx, ID);
	utp_socket *second = test_connect(ctx, &test_ipv4);
	uint16_t const second_id = test_conn_id_of(test_sent);

	test_expect(first_id == ID && second_id != ID,
		"seed collision: ids %u and %u", first_id, second_id);
	test_expect(test_on_destroying == 0,
		"seed collision: destroyed %d sockets", test_on_destroying);
	utp_close(first);
	utp_close(second);
	utp_destroy(ctx);
}

int main(void)
{
	for (int offset = -1; offset <= 1; offset++) {
		uint16_t const seed = (uint16_t)(ID + offset);
		check_connect_in_callback("firewall", UTP_ON_FIREWALL, seed);
		check_connect_in_callback("get_random", UTP_GET_RANDOM, seed);
	}
	check_clear_accept("firewall clear accept", UTP_ON_FIREWALL);
	check_clear_accept("get_random clear accept", UTP_GET_RANDOM);
	check_connect_seed_collision();
	return test_result();
}
