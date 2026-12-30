/*
 * The MTU search restarts every 30 minutes (mtu_reset()) and re-reads the
 * host's UDP MTU. Every packet is mtu.floor bytes; "current" is the size of
 * the next probe: the ceiling first, then the middle of floor and ceiling.
 */
#include "utp_test.h"

// Connect starts the floor at the family's size. mtu_reset() keeps a floor
// it already has, so it must start at 0, not whatever an earlier socket left
// in that memory.
static void check_init(const struct test_peer *peer, int floor)
{
	utp_context *ctx = test_context(1452);
	test_connect(ctx, peer);
	utp_destroy(ctx);

	ctx = test_context(1452);
	test_connect(ctx, peer);
	test_expect_mtu("connect", peer, "RESET", floor, 1452, 1452);
	utp_destroy(ctx);
}

// Thirty minutes after connect the SYN is resent, and send_packet() restarts
// the search with the host's new UDP MTU. The floor, the size of every
// packet, must follow a route narrower than it, and stay put otherwise.
static void check_reset(const struct test_peer *peer, uint64_t new_udp_mtu, int floor)
{
	utp_context *ctx = test_context(1452);
	test_connect(ctx, peer);
	test_udp_mtu = new_udp_mtu;
	test_now_ms += 31 * 60 * 1000;
	utp_check_timeouts(ctx);
	int const ceiling = (int)new_udp_mtu;
	// the ceiling, unless a full packet has no room to be padded to it (12
	// bytes, PROBE_PADDING_MIN): then the search is done at the floor
	int const current = ceiling - floor >= 12 ? ceiling : floor;
	test_expect_mtu("reset after 30 min", peer, "RESET", floor, ceiling, current);
	utp_destroy(ctx);
}

// An acked probe raised the floor. The reset 30 minutes later keeps it:
// packets stay at that size rather than drop to the family's starting floor
// until a new search climbs back.
static void check_reset_keeps_floor(const struct test_peer *peer)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	int const raised = (int)test_dontfrag_len;
	test_conn_ack(&c, c.probe);
	test_expect_mtu("probe acked", peer, "ACK", raised, 1452, -1);
	test_now_ms += 31 * 60 * 1000;
	(void)utp_write(c.s, test_data, sizeof test_data);
	test_expect_mtu("reset keeps the raised floor", peer, "RESET", raised, 1452, -1);
	utp_destroy(c.ctx);
}

// A probe sent before a reset was sized for the old range. Its ACK after a
// reset to a route narrower than the probe must not raise the floor over
// the new ceiling.
static void check_probe_across_reset(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	// Write and ACK until a probe goes out, and leave it unacked. Each write is three IPv4 floor
	// packets (576 - 20 bytes of header): the window still has room after the probe, for the
	// write that resets.
	uint16_t const probe = test_write_until_probe(&c, 3 * (576 - 20), 1);
	test_expect(test_dontfrag_len != 0, "probe %s: %zu bytes", peer->name, test_dontfrag_len);

	uint64_t const narrower = test_dontfrag_len - 1;
	test_udp_mtu = narrower;
	test_now_ms += 31 * 60 * 1000;
	test_expect(utp_write(c.s, test_data, sizeof test_data) > 0, "probe %s: the write after it sends", peer->name);
	test_expect_mtu("reset with a probe out", peer, "RESET", -1, (int)narrower, -1);

	test_conn_ack(&c, probe);
	struct test_mtu const ack = test_last_mtu("ACK");
	test_expect(!ack.seen, "old probe acked %s: floor %d, ceiling %d", peer->name, ack.floor, ack.ceiling);
	utp_destroy(c.ctx);
}

// After a reset, the floor an earlier search found stays. With no common
// size between it and the ceiling, that search ended there: a lost try at
// the ceiling ends this one too, rather than search the grid below it.
static void check_reset_ceiling_lost(const struct test_peer *peer)
{
	struct test_conn c = test_probe_out(peer, 1452, 1000);
	int const raised = (int)test_dontfrag_len;
	test_conn_ack(&c, c.probe);
	test_conn_ack(&c, test_seq_of(test_sent));
	int const ceiling = raised + 20;
	test_expect(test_common_size(0, raised + TEST_PROBE_PADDING_MIN, ceiling) == 0, "reset ceiling lost %s: no common size in %d-%d",
		peer->name, raised + TEST_PROBE_PADDING_MIN, ceiling);
	test_udp_mtu = (uint64_t)ceiling;
	test_now_ms += 31 * 60 * 1000;
	uint16_t last = 0;
	for (int i = 0; i < TEST_MTU_PROBE_TRIES; i++) {
		if (i > 0) {
			test_now_ms += 10;
			test_conn_ack(&c, last);
		}
		uint16_t const probe = test_write_until_probe(&c, sizeof test_data, 1);
		last = test_seq_of(test_sent);
		test_expect(test_dontfrag_len == (size_t)ceiling && (uint16_t)(last - probe) >= 3,
			"reset ceiling lost %s: probe %d bytes (got %zu), 3 packets after it", peer->name, ceiling,
			test_dontfrag_len);
		test_lose_probe_dupack(&c);
	}
	test_expect_mtu("reset ceiling lost", peer, "DUPACK", raised, raised, raised);
	utp_destroy(c.ctx);
}

// An IPv6 host MTU below the family's minimum, from a callback, leaves the
// floor below 1232 bytes. After a reset to a ceiling less than 12 bytes over
// SLIP's 1006 bytes IP, the ceiling's probe is lost twice (MTU_PROBE_TRIES):
// the search goes on at the common size below it, not at the lost ceiling
// again.
static void check_reset_below_family_floor(void)
{
	const struct test_peer *peer = &test_ipv6;
	struct test_conn c = test_connected(peer, 900, 0, 1000);
	test_udp_mtu = 968;
	test_now_ms += 31 * 60 * 1000;
	for (int i = 0; i < TEST_MTU_PROBE_TRIES; i++) {
		(void)test_write_until_probe(&c, sizeof test_data, 1);
		test_expect(test_dontfrag_len == 968, "reset below the family floor: probe %d at 968 bytes (got %zu)", i + 1,
			test_dontfrag_len);
		test_lose_probe_dupack(&c);
		test_now_ms += 10;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_expect(test_dontfrag_len == 1006 - 48, "reset below the family floor: then probe %d bytes (got %zu)",
		1006 - 48, test_dontfrag_len);
	test_conn_ack(&c, c.probe);
	test_expect_mtu("reset below the family floor", peer, "DONE", 1006 - 48, -1, 1006 - 48);
	utp_destroy(c.ctx);
}

// The reset comes at the first packet sent after 30 minutes, built at the
// old floor. The packets the same write builds after it fit the new one.
static void check_reset_in_write(const struct test_peer *peer)
{
	struct test_conn c = test_done_at_ceiling(peer);
	test_udp_mtu = 1300;
	test_now_ms += 31 * 60 * 1000;
	(void)utp_write(c.s, test_data, sizeof test_data);
	test_expect_mtu("reset in a write", peer, "RESET", 1300, 1300, 1300);
	size_t const fragment = test_ack_old_packets(&c);
	test_expect(fragment == 1 && test_sent_len <= 1300,
		"reset in a write %s: one packet at the old floor (%zu fragment-OK sends), then %zu bytes", peer->name,
		fragment, test_sent_len);
	utp_destroy(c.ctx);
}

static uint64_t wrapping_ms(utp_callback_arguments *a)
{
	(void)a;
	return (uint32_t)test_now_ms;
}

// a 32-bit millisecond clock: the 30-minute reset still runs after the clock wraps
static void check_reset_after_clock_wrap(void)
{
	utp_context *ctx = test_context(1452);
	utp_set_callback(ctx, UTP_GET_MILLISECONDS, wrapping_ms);
	test_now_ms = UINT32_MAX - 60 * 1000;
	test_connect(ctx, &test_ipv4);
	test_udp_mtu = 1300;
	test_now_ms += 31 * 60 * 1000;
	utp_check_timeouts(ctx);
	int const ceiling = test_last_mtu("RESET").ceiling;
	test_expect(ceiling == 1300, "reset after the clock wraps: ceiling %d", ceiling);
	utp_destroy(ctx);
}

// a socket's clock an hour behind the context's clock
static uint64_t socket_behind_ms(utp_callback_arguments *a)
{
	return a->socket != NULL ? test_now_ms - 3600000 : test_now_ms;
}

// the reset timer reads one clock: a held time does not make a reset due
static void check_no_reset_in_held_time(void)
{
	struct test_conn c = test_connected(&test_ipv4, 1452, 0, 1000);
	test_now_ms = 10000000;
	utp_set_callback(c.ctx, UTP_GET_MILLISECONDS, socket_behind_ms);
	test_now_ms += 31 * 60 * 1000;
	(void)utp_write(c.s, test_data, 100);
	test_conn_ack(&c, test_seq_of(test_sent));
	test_udp_mtu = 1300;
	test_expect(utp_context_hold_time(c.ctx) == 1, "the time is held");
	(void)utp_write(c.s, test_data, 100);
	utp_context_clear_time(c.ctx);
	int const ceiling = test_last_mtu("RESET").ceiling;
	test_expect(ceiling == 1452, "no reset in a held time: ceiling %d", ceiling);
	utp_destroy(c.ctx);
}

// no data packet for 30 days, more than half the range of a 32-bit millisecond
// count: the restart is still due
static void check_reset_after_idle_days(void)
{
	struct test_conn c = test_done_at_ceiling(&test_ipv4);
	test_udp_mtu = 1300;
	test_now_ms += (uint64_t)30 * 24 * 60 * 60 * 1000;
	(void)utp_write(c.s, test_data, 100);
	int const ceiling = test_last_mtu("RESET").ceiling;
	test_expect(ceiling == 1300, "reset after 30 idle days: ceiling %d", ceiling);
	utp_destroy(c.ctx);
}

int main(void)
{
	for (int i = 0; i < TEST_FAMILIES; i++) {
		const struct test_peer *peer = test_families[i].peer;
		int const floor = test_families[i].floor;
		check_init(peer, floor);
		check_reset(peer, 1452, floor);
		check_reset_keeps_floor(peer);
		check_probe_across_reset(peer);
		check_reset_in_write(peer);
	}
	// IPv4 only: IPv6 has a common size every few bytes above its floor
	check_reset_ceiling_lost(&test_ipv4);
	check_reset_ceiling_lost(&test_v4_mapped);
	check_reset_below_family_floor();
	check_reset_after_clock_wrap();
	check_no_reset_in_held_time();
	check_reset_after_idle_days();

	// narrower than the floor: the floor follows, and the search is done
	check_reset(&test_ipv4, 500, 500);
	check_reset(&test_ipv6, 1200, 1200);
	check_reset(&test_v4_mapped, 500, 500);

	// narrower, but above the floor
	check_reset(&test_ipv4, 1200, 576);
	check_reset(&test_ipv6, 1300, 1232);
	check_reset(&test_v4_mapped, 1200, 576);
	return test_result();
}
