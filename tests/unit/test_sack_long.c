/*
 * The peer sets a selective ACK's length: BEP 29 asks for a multiple of 4
 * bytes, but libutp takes any length up to 255 and resends the packet the
 * mask leaves out. A build with UTP_DEBUG_LOGGING logs the mask as one digit
 * per bit; the test checks that line has all of them, then its "]".
 *
 * Every bit of a mask longer than 4 bytes reports on a packet: one the mask
 * leaves out is lost if a packet sent well after it is acked, also past the
 * 30 packets a 4-byte mask from an older libutp reports on.
 *
 * libutp sends no packet past the ones that the longest mask it writes itself
 * reports on. The peer could not ack such a packet when it arrives, and the
 * late ack would inflate the RTT and the timeout.
 */
#include "utp_test.h"

#include <string.h>

enum { MTU = 1452, SYN_SEQ = 1000, FLIGHT = 5 };

// SACK_MAX_BYTES in utp_packet.h, and the packets a mask of that length reports on: one for
// each bit, and the one before them, which is missing.
enum { LONGEST_MASK = 252, REACH = 1 + LONGEST_MASK * 8 };

#if UTP_DEBUG_LOGGING
// How many ones the mask in the last "Got EACK [<mask>]" line starts with,
// and the character after them.
static size_t eack_ones;
static char eack_end;

static uint64_t on_log(utp_callback_arguments *a)
{
	const char *line = strstr((const char *)a->buf, "Got EACK [");
	if (line != NULL) {
		const char *mask = line + strlen("Got EACK [");
		eack_ones = strspn(mask, "1");
		eack_end = mask[eack_ones];
	}
	return 0;
}
#endif

// The peer repeats its last ack_nr, with a selective ACK of `sack_len` bytes whose first `zeros`
// bits are clear and the others set.
static void receive_long_sack(const struct test_conn *c, int sack_len, int zeros)
{
	struct test_pkt const p = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	uint8_t pkt[TEST_HEADER + 2 + 255];
	test_put_header(pkt, &p, 1); // a selective ACK
	pkt[20] = 0; // no further extension
	pkt[21] = (uint8_t)sack_len;
	memset(pkt + 22, 0xff, (size_t)sack_len);
	for (int i = 0; i < zeros; i++) pkt[22 + i / 8] &= (uint8_t)~(1u << (i % 8));
	test_receive(c->ctx, c->peer, pkt, TEST_HEADER + 2 + (size_t)sack_len);
}

// The peer acks up to the packet before a flight and sets every bit of a
// `sack_len`-byte selective ACK: the flight's first packet is the one lost.
static void check_length(int sack_len)
{
	struct test_conn c = test_connected(&test_ipv4, MTU, 10, SYN_SEQ);
	uint16_t first = 0;
	size_t sent = 0;
	for (int round = 0; round < 50; round++) {
		sent = test_conn_fill(&c, &first);
		if (sent >= FLIGHT) break;
		test_now_ms += 10;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	test_expect(sent >= FLIGHT, "sack %d bytes: a flight of %d packets, got %zu", sack_len, FLIGHT, sent);

#if UTP_DEBUG_LOGGING
	utp_set_callback(c.ctx, UTP_LOG, on_log);
	utp_context_set_option(c.ctx, UTP_LOG_DEBUG, 1);
	eack_ones = 0;
	eack_end = 0;
#endif

	size_t const before = test_sent_count;
	test_now_ms += 10;
	c.peer_ack = (uint16_t)(first - 1);
	receive_long_sack(&c, sack_len, 0);
	test_expect(test_sent_count > before && test_seq_of(test_sent_nth(before)->head) == first,
		"sack %d bytes: packet %u resent first, got %zu sends, first %u", sack_len, (unsigned)first,
		test_sent_count - before, test_sent_count > before ? (unsigned)test_seq_of(test_sent_nth(before)->head) : 0u);
#if UTP_DEBUG_LOGGING
	test_expect(eack_ones == (size_t)sack_len * 8 && eack_end == ']',
		"sack %d bytes: a logged mask of %d ones, then ']', got %zu ones, then 0x%02x", sack_len,
		sack_len * 8, eack_ones, (unsigned)(uint8_t)eack_end);
#endif
	utp_destroy(c.ctx);
}

// 37 packets, then two more 8 ms later. The peer has all but the first and
// the 37th. The first has three acked after it and is resent for that. The
// 37th has only two, but they were sent well after it, so it is lost too:
// its bit is the 36th of an 8-byte mask.
static void check_reports_past_30_bits(void)
{
	enum { PAYLOAD = MTU - TEST_HEADER, EARLY = 37, LATE = 2 };
	struct test_conn c = test_done_at_ceiling(&test_ipv4);
	// grow the window until it takes all of test_data, more than the 39 packets
	size_t sent = 0;
	for (int round = 0; round < 50 && sent * PAYLOAD + PAYLOAD <= sizeof test_data; round++) {
		uint16_t first;
		sent = test_conn_fill(&c, &first);
		(void)test_ack_old_packets(&c);
	}

	size_t before = test_sent_count;
	(void)utp_write(c.s, test_data, EARLY * PAYLOAD);
	uint16_t const first = test_seq_of(test_sent_nth(before)->head);
	test_now_ms += 8;
	(void)utp_write(c.s, test_data, LATE * PAYLOAD);
	test_expect(test_sent_count == before + EARLY + LATE && test_seq_of(test_sent) == (uint16_t)(first + EARLY + LATE - 1),
		"reported bits: %d packets, then %d more, got %zu", EARLY, LATE, test_sent_count - before);

	test_now_ms += 10;
	c.peer_ack = (uint16_t)(first - 1);
	struct test_pkt p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	// bit i is for packet first + 1 + i: all 38 after the first, but not first + 36
	p.sack = (((uint64_t)1 << (EARLY + LATE - 1)) - 1) & ~((uint64_t)1 << (EARLY - 2));
	p.sack_len = 8;
	before = test_sent_count;
	test_receive_pkt(c.ctx, c.peer, &p);
	test_expect(test_sent_count == before + 2 && test_seq_of(test_sent_nth(before)->head) == first
		&& test_seq_of(test_sent) == (uint16_t)(first + EARLY - 1),
		"reported bits: %u and %u are resent, got %zu sends, the last %u", (unsigned)first,
		(unsigned)(uint16_t)(first + EARLY - 1), test_sent_count - before, (unsigned)test_seq_of(test_sent));
	utp_destroy(c.ctx);
}

// At this MTU libutp sends no MTU probe.
enum { SMALL_MTU = 576, SMALL_PAYLOAD = SMALL_MTU - TEST_HEADER };

// Write until the window takes no more. Whole packets only: no partial packet waits to be filled.
static void fill_window(struct test_conn *c)
{
	enum { PACKETS = sizeof test_data / SMALL_PAYLOAD };
	while (utp_write(c->s, test_data, PACKETS * SMALL_PAYLOAD) > 0) {}
}

// A connection whose window has room for more packets than a selective ACK reports on, with none in
// flight.
static struct test_conn grown_past_reach(void)
{
	enum { WINDOW = 3 * REACH / 2 * SMALL_PAYLOAD };
	struct test_conn c = test_connected(&test_ipv4, SMALL_MTU, 20, SYN_SEQ);
	// the default UTP_SNDBUF and peer window are smaller than WINDOW
	test_expect(utp_setsockopt(c.s, UTP_SNDBUF, 4 << 20) == 0, "UTP_SNDBUF is set");
	test_peer_window = 4 << 20;
	for (int round = 0; round < 400 && test_max_window < WINDOW; round++) {
		fill_window(&c);
		(void)test_ack_old_packets(&c);
	}
	test_expect(test_max_window >= WINDOW, "window of %ld bytes, for more than %d packets",
		test_max_window, (int)REACH);
	return c;
}

static uint32_t rtt_us(utp_socket *s)
{
	uint32_t rtt = 0;
	test_expect(utp_get_rtt(s, &rtt) == 0, "the socket has an RTT");
	return rtt;
}

// The first packet of a full flight is lost, and its resend takes 5 s to arrive. The selective ACK
// acks all the others at once, so the late ACK gives no RTT sample.
static void check_flight_within_reach(void)
{
	struct test_conn c = grown_past_reach();
	uint16_t const acked = c.peer_ack;
	fill_window(&c);
	uint16_t const last = test_seq_of(test_sent);
	test_expect((uint16_t)(last - acked) == REACH,
		"full flight: %u packets, as many as a mask of %d bytes reports on (%d)", (unsigned)(uint16_t)(last - acked),
		(int)LONGEST_MASK, (int)REACH);

	test_now_ms += 20;
	size_t const before = test_sent_count;
	receive_long_sack(&c, LONGEST_MASK, 0);
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == (uint16_t)(acked + 1),
		"full flight: the selective ACK resends the lost packet and lets out no other (%zu sends)",
		test_sent_count - before);

	uint32_t const rtt = rtt_us(c.s);
	test_now_ms += 5000;
	test_conn_ack(&c, last);
	uint32_t const rtt_after = rtt_us(c.s);
	test_expect(rtt_after == rtt, "full flight: the late ACK leaves the RTT alone (%u us, %u before)",
		rtt_after, rtt);
	utp_destroy(c.ctx);
}

// The peer misses the first LOST packets of a full flight. They all go out again on one ACK: the
// window has room for them, and the limit on the flight holds back writes only.
static void check_resends_in_full_flight(void)
{
	enum { LOST = 40, EARLY = 100 };
	struct test_conn c = grown_past_reach();
	uint16_t const acked = c.peer_ack;
	(void)utp_write(c.s, test_data, EARLY * SMALL_PAYLOAD);
	test_now_ms += 10; // more than a quarter of the round trip: RACK's tolerance for reordering
	fill_window(&c);

	test_now_ms += 20;
	size_t const before = test_sent_count;
	receive_long_sack(&c, LONGEST_MASK, LOST - 1);
	test_expect(test_sent_count == before + LOST && test_seq_of(test_sent) == (uint16_t)(acked + LOST),
		"full flight: the selective ACK resends the %d lost packets (%zu sends, the last %u)", (int)LOST,
		test_sent_count - before, (unsigned)test_seq_of(test_sent));
	utp_destroy(c.ctx);
}

// The longest mask goes out in an ACK of its own: that and the data written with it each fit the
// smallest path MTU of IPv4 (576, less the IP and UDP headers).
static void check_longest_mask_at_mtu_floor(void)
{
	enum { FLOOR = 576 - 28 };
	struct test_conn c = test_connected(&test_ipv4, FLOOR, 10, SYN_SEQ);
	// held 2016 past the next one expected: the last bit of the longest mask
	test_send_seq(&c, (uint16_t)(c.peer_seq + 2016), 10);
	size_t const before = test_sent_count;
	(void)utp_write(c.s, test_data, FLOOR);
	test_expect(test_flush_ack(&c), "mtu floor: an ACK is due");
	size_t sack_len;
	(void)test_sack_of_sent(&sack_len);
	test_expect(sack_len == LONGEST_MASK, "mtu floor: a mask of %d bytes, got %zu",
		(int)LONGEST_MASK, sack_len);
	test_expect(test_sent_count >= before + 2, "mtu floor: data and an ACK went out");
	for (size_t i = before; i < test_sent_count; i++)
		test_expect(test_sent_nth(i)->len <= FLOOR, "mtu floor: datagram of %zu bytes fits %d",
			test_sent_nth(i)->len, (int)FLOOR);
	utp_destroy(c.ctx);
}

int main(void)
{
	check_flight_within_reach();
	check_resends_in_full_flight();
	check_reports_past_30_bits();
	check_length(4);
	check_length(128); // 1024 digits
	check_length(252); // the longest libutp writes
	check_length(255);
	check_longest_mask_at_mtu_floor();
	return test_result();
}
