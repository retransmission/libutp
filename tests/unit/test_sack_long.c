/*
 * The peer sets a selective ACK's length: BEP 29 asks for a multiple of 4
 * bytes, but libutp takes any length up to 255 and resends the packet the
 * mask leaves out. A build with UTP_DEBUG_LOGGING logs the mask as one digit
 * per bit; the test checks that line has all of them, then its "]".
 */
#include "utp_test.h"

#include <string.h>

enum { MTU = 1452, SYN_SEQ = 1000, FLIGHT = 5 };

// How many ones the mask in the last "Got EACK [<mask>]" line starts with,
// and the character after them.
static size_t eack_ones;
static char eack_end;

static uint64 on_log(utp_callback_arguments *a)
{
	const char *line = strstr((const char *)a->buf, "Got EACK [");
	if (line != NULL) {
		const char *mask = line + strlen("Got EACK [");
		eack_ones = strspn(mask, "1");
		eack_end = mask[eack_ones];
	}
	return 0;
}

static void put16(byte *p, uint16 v) { p[0] = (byte)(v >> 8); p[1] = (byte)v; }
static void put32(byte *p, uint32 v) { put16(p, (uint16)(v >> 16)); put16(p + 2, (uint16)v); }

// The peer acks up to the packet before a flight and sets every bit of a
// `sack_len`-byte selective ACK: the flight's first packet is the one lost.
static void check_length(int sack_len)
{
	struct test_conn c = test_connected(&test_ipv4, MTU, 10, SYN_SEQ);
	uint16 first = 0;
	size_t sent = 0;
	for (int round = 0; round < 50; round++) {
		sent = test_conn_fill(&c, &first);
		if (sent >= FLIGHT) break;
		test_now_ms += 10;
		test_conn_ack(&c, test_seq_of(test_sent));
	}
	test_expect(sent >= FLIGHT, "sack %d bytes: a flight of %d packets, got %zu", sack_len, FLIGHT, sent);

	utp_set_callback(c.ctx, UTP_LOG, on_log);
	utp_context_set_option(c.ctx, UTP_LOG_DEBUG, 1);
	eack_ones = 0;
	eack_end = 0;

	struct test_pkt const p = test_conn_pkt(&c, TEST_ST_STATE, c.peer_seq);
	uint16 const ack_nr = (uint16)(first - 1);
	byte pkt[TEST_HEADER + 2 + 255];
	pkt[0] = (byte)(TEST_ST_STATE << 4 | 1);
	pkt[1] = 1; // a selective ACK
	put16(pkt + 2, p.conn_id);
	put32(pkt + 4, p.tv_usec);
	put32(pkt + 8, p.reply_micro);
	put32(pkt + 12, p.window);
	put16(pkt + 16, p.seq_nr);
	put16(pkt + 18, ack_nr);
	pkt[20] = 0; // no further extension
	pkt[21] = (byte)sack_len;
	memset(pkt + 22, 0xff, (size_t)sack_len);

	size_t const before = test_sent_count;
	test_now_ms += 10;
	test_receive(c.ctx, c.peer, pkt, TEST_HEADER + 2 + (size_t)sack_len);
	test_expect(test_sent_count > before && test_seq_of(test_sent_nth(before)->head) == first,
		"sack %d bytes: packet %u resent first, got %zu sends, first %u", sack_len, (unsigned)first,
		test_sent_count - before, test_sent_count > before ? (unsigned)test_seq_of(test_sent_nth(before)->head) : 0u);
#if UTP_DEBUG_LOGGING
	test_expect(eack_ones == (size_t)sack_len * 8 && eack_end == ']',
		"sack %d bytes: a logged mask of %d ones, then ']', got %zu ones, then 0x%02x", sack_len,
		sack_len * 8, eack_ones, (unsigned)(byte)eack_end);
#endif
	utp_destroy(c.ctx);
}

int main(void)
{
	check_length(4);
	check_length(128); // 1024 digits
	check_length(255);
	return test_result();
}
