/*
 * UTP_NODELAY: whether the end of a write, in a packet that is not full, waits
 * for the ACKs of the packets before it.
 */
#include "utp_test.h"

enum { FLOOR = 576, FULL = FLOOR - TEST_HEADER, TAIL = 100 };

// A connection whose window has grown past the packets these tests write, all acked. At the
// 576-byte MTU floor no MTU probe is sent, so every full packet has one size.
static struct test_conn open_conn(int nodelay)
{
	struct test_conn c = test_connected(&test_ipv4, FLOOR, 10, 1000);
	// a sixth round would write all of test_data, and leave its end in flight
	test_conn_grow(&c, 5);
	test_expect(utp_getsockopt(c.s, UTP_NODELAY) == 0, "UTP_NODELAY is off by default");
	test_expect(utp_setsockopt(c.s, UTP_NODELAY, nodelay) == 0, "UTP_NODELAY set to %d", nodelay);
	test_expect(utp_getsockopt(c.s, UTP_NODELAY) == nodelay, "UTP_NODELAY reads back %d", nodelay);
	return c;
}

static void check_end_of_write(int nodelay)
{
	struct test_conn c = open_conn(nodelay);
	size_t const before = test_sent_count;
	ssize_t const n = utp_write(c.s, test_data, 2 * FULL + TAIL);
	test_expect(n == 2 * FULL + TAIL, "nodelay %d: the write is accepted whole", nodelay);
	size_t const packets = nodelay ? 3 : 2;
	size_t const payload = nodelay ? TAIL : FULL;
	test_expect(test_sent_count - before == packets, "nodelay %d: %zu packets sent at once",
		nodelay, test_sent_count - before);
	test_expect(test_sent_len - TEST_HEADER == payload, "nodelay %d: the last one has %zu bytes",
		nodelay, test_sent_len - TEST_HEADER);

	test_now_ms += 10;
	test_conn_ack(&c, test_seq_of(test_sent));
	test_expect(test_sent_count - before == 3 && test_sent_len == TEST_HEADER + TAIL,
		"nodelay %d: the end is out after the ACK", nodelay);
	utp_destroy(c.ctx);
}

// The window takes the end of the write but has no room for a full packet, so the end is queued,
// even after an idle period when the window-probe timer has elapsed. An ACK makes room while
// packets are still in flight: the end goes then.
static void check_end_waits_for_window_only(void)
{
	struct test_conn c = open_conn(1);
	test_expect(utp_setsockopt(c.s, UTP_SNDBUF, 4 * FULL + TAIL) == 0, "full window: SNDBUF set");
	test_now_ms += 1000; // past the RTO, so the window-probe timer has elapsed
	ssize_t const n = utp_write(c.s, test_data, 4 * FULL + TAIL);
	uint16_t const fourth = test_seq_of(test_sent);
	size_t const after_write = test_sent_count;
	test_expect(n == 4 * FULL + TAIL && test_sent_len == TEST_HEADER + FULL,
		"full window: the write is accepted whole, and its end waits");

	// A timeout check before the tail-loss probe (2 * 10 + 10 ms) must not release the tail.
	test_now_ms += 10;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == after_write,
		"full window: timeout check does not send the tail while packets are in flight");

	test_now_ms += 10;
	test_conn_ack(&c, (uint16_t)(fourth - 2)); // two of the four
	test_expect(test_sent_count == after_write + 1 && test_seq_of(test_sent) == (uint16_t)(fourth + 1)
			&& test_sent_len == TEST_HEADER + TAIL,
		"full window: the end goes once there is room, with two packets in flight");
	utp_destroy(c.ctx);
}

// Behind a peer window smaller than a packet, an expired probe timer releases only one probe:
// a second small write waits while that probe is in flight, even with UTP_NODELAY set.
static void check_small_peer_window_one_probe(void)
{
	struct test_conn c = open_conn(1);
	test_peer_window = TAIL;
	test_conn_ack(&c, test_seq_of(test_sent));
	test_now_ms += 300; // past the 250 ms RTO

	size_t const before = test_sent_count;
	test_expect(utp_write(c.s, test_data, 60) == 60
			&& test_sent_count == before + 1 && test_sent_len == TEST_HEADER + 60,
		"small peer window: first write sends one probe");
	test_expect(utp_write(c.s, test_data, 40) == 40 && test_sent_count == before + 1,
		"small peer window: second write waits while the probe is in flight");
	utp_destroy(c.ctx);
}

// Turned off again, the next write's end is held, and the write after it fills that packet.
static void check_off_again(void)
{
	struct test_conn c = open_conn(1);
	utp_write(c.s, test_data, FULL + TAIL);
	uint16_t const end = test_seq_of(test_sent);
	test_expect(test_sent_len == TEST_HEADER + TAIL, "off again: the first write's end is out");
	utp_setsockopt(c.s, UTP_NODELAY, 0);
	utp_write(c.s, test_data, TAIL);
	test_expect(test_seq_of(test_sent) == end, "off again: the second write is held");
	utp_write(c.s, test_data, FULL - TAIL);
	test_expect(test_seq_of(test_sent) == (uint16_t)(end + 1)
			&& test_sent_len == TEST_HEADER + FULL,
		"off again: the third fills its packet");
	utp_destroy(c.ctx);
}

static size_t sent_payloads[16];
static size_t sent_payload_count;

static void record_payload(utp_callback_arguments *a)
{
	if (test_data_seq(a) < 0 || sent_payload_count >= 16) return;
	sent_payloads[sent_payload_count++] =
		(a->flags & UTP_UDP_BY_REFERENCE) ? a->ref_len : a->len - TEST_HEADER;
}

static ssize_t write_mode(utp_socket *s, size_t len, int by_ref)
{
	return by_ref ? utp_write_ref(s, len) : utp_write(s, test_data, len);
}

// Enabling UTP_NODELAY before a multi-packet write onto a held partial packet fills that packet
// first without emitting a mid-write runt packet, both when copying and when writing by reference.
static void check_on_over_held_packet(int by_ref)
{
	// Tight window: 3 * FULL fits the in-flight packet plus two full packets of the new write.
	struct test_conn c = test_connected(&test_ipv4, FLOOR, 10, 1000);
	if (by_ref)
		test_expect(utp_setsockopt(c.s, UTP_WRITE_REF, 1) == 0, "held ref: UTP_WRITE_REF set");
	test_expect(utp_setsockopt(c.s, UTP_SNDBUF, 3 * FULL) == 0, "held %d: SNDBUF set", by_ref);
	ssize_t n = write_mode(c.s, FULL + TAIL, by_ref);
	test_expect(n == FULL + TAIL, "held %d: first write accepted", by_ref);

	sent_payload_count = 0;
	test_sendto_hook = record_payload;
	test_expect(utp_setsockopt(c.s, UTP_NODELAY, 1) == 0, "held %d: UTP_NODELAY on", by_ref);
	size_t const exact_two = 2 * FULL - TAIL;
	n = write_mode(c.s, exact_two, by_ref);
	test_sendto_hook = NULL;
	test_expect(n == (ssize_t)exact_two && sent_payload_count == 2
			&& sent_payloads[0] == FULL && sent_payloads[1] == FULL,
		"held %d tight: 2 full packets sent (%zu: %zu, %zu)",
		by_ref, sent_payload_count, sent_payloads[0], sent_payloads[1]);
	utp_destroy(c.ctx);

	// Wide window with trailing bytes: 3 full packets and one 50-byte tail.
	c = test_connected(&test_ipv4, FLOOR, 10, 1000);
	if (by_ref)
		test_expect(utp_setsockopt(c.s, UTP_WRITE_REF, 1) == 0, "held wide ref: UTP_WRITE_REF set");
	// One full initial flight (4 * FULL) acked doubles the window to 8 * FULL.
	test_expect(write_mode(c.s, 4 * FULL, by_ref) == 4 * FULL, "held wide %d: grow write", by_ref);
	test_now_ms += 10;
	test_conn_ack(&c, test_seq_of(test_sent));
	n = write_mode(c.s, FULL + TAIL, by_ref);
	test_expect(n == FULL + TAIL, "held wide %d: first write accepted", by_ref);

	sent_payload_count = 0;
	test_sendto_hook = record_payload;
	test_expect(utp_setsockopt(c.s, UTP_NODELAY, 1) == 0, "held wide %d: UTP_NODELAY on", by_ref);
	size_t const with_tail = 3 * FULL - TAIL + 50;
	n = write_mode(c.s, with_tail, by_ref);
	test_sendto_hook = NULL;
	test_expect(n == (ssize_t)with_tail && sent_payload_count == 4
			&& sent_payloads[0] == FULL && sent_payloads[1] == FULL
			&& sent_payloads[2] == FULL && sent_payloads[3] == 50,
		"held wide %d: 3 full packets and 50-byte tail (%zu sent)", by_ref, sent_payload_count);
	utp_destroy(c.ctx);
}

// The FIN of utp_close() is a last packet with no payload.
static void check_fin(int nodelay)
{
	struct test_conn c = open_conn(nodelay);
	size_t const before = test_sent_count;
	utp_write(c.s, test_data, 2 * FULL);
	uint16_t const last_data = test_seq_of(test_sent);
	utp_close(c.s);
	size_t const packets = nodelay ? 3 : 2;
	test_expect(test_sent_count - before == packets
			&& (test_type_of(test_sent) == TEST_ST_FIN) == nodelay,
		"nodelay %d: the FIN %s", nodelay, nodelay ? "goes at once" : "waits for the ACKs");

	test_now_ms += 10;
	test_conn_ack(&c, last_data);
	test_expect(test_sent_count - before == 3 && test_type_of(test_sent) == TEST_ST_FIN,
		"nodelay %d: the FIN is out once after the ACK", nodelay);
	utp_destroy(c.ctx);
}

// With UTP_NODELAY, utp_close()'s 0-byte FIN goes out even when less than a full packet of window
// remains or when an MTU search has a lone probe due.
static void check_fin_tight_window_and_mtu_probe(void)
{
	// Full initial 4-packet window, then SNDBUF lowered below cur_window: 0-byte FIN still fits.
	struct test_conn c = test_connected(&test_ipv4, FLOOR, 10, 1000);
	test_expect(utp_setsockopt(c.s, UTP_NODELAY, 1) == 0, "fin full window: UTP_NODELAY on");
	size_t before = test_sent_count;
	test_expect(utp_write(c.s, test_data, 4 * FULL) == 4 * FULL,
		"fin full window: 4 packets written");
	test_expect(utp_setsockopt(c.s, UTP_SNDBUF, 2 * FULL) == 0, "fin full window: SNDBUF lowered");
	utp_close(c.s);
	test_expect(test_sent_count - before == 5 && test_type_of(test_sent) == TEST_ST_FIN,
		"fin full window: FIN goes at once (%zu packets)", test_sent_count - before);
	utp_destroy(c.ctx);

	// Open MTU search with a lone probe due: ST_FIN is never probed, so it does not wait.
	// IPV4_CEILING is IPv4's default UDP MTU; LONE_SNDBUF fits a 1402-byte probe and two FULL
	// packets while staying below the 4-packet + padding probe window (3050 bytes).
	enum { IPV4_CEILING = 1402, LONE_SNDBUF = 2000 };
	c = test_connected(&test_ipv4, IPV4_CEILING, 10, 1000);
	test_expect(utp_setsockopt(c.s, UTP_NODELAY, 1) == 0, "fin lone probe: UTP_NODELAY on");
	before = test_sent_count;
	test_expect(utp_write(c.s, test_data, FULL) == FULL, "fin lone probe: 1 packet written");
	test_expect(utp_setsockopt(c.s, UTP_SNDBUF, LONE_SNDBUF) == 0, "fin lone probe: SNDBUF set");
	test_expect(utp_write(c.s, test_data, FULL) == 0, "fin lone probe: lone probe blocks data");
	utp_close(c.s);
	test_expect(test_sent_count - before == 2 && test_type_of(test_sent) == TEST_ST_FIN,
		"fin lone probe: FIN goes at once (%zu packets)", test_sent_count - before);
	utp_destroy(c.ctx);
}

int main(void)
{
	check_end_of_write(0);
	check_end_of_write(1);
	check_end_waits_for_window_only();
	check_small_peer_window_one_probe();
	check_off_again();
	check_on_over_held_packet(0);
	check_on_over_held_packet(1);
	check_fin(0);
	check_fin(1);
	check_fin_tight_window_and_mtu_probe();
	return test_result();
}
