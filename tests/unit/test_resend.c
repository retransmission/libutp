#include "utp_test.h"

enum { UDP_MTU = 576, FLIGHT = 5 }; // the IPv4 floor: no MTU probes

struct flight {
	struct test_conn c;
	uint16_t first, last;
};

// A connection whose SYN has seq_nr `seq`, with FLIGHT or more DATA packets
// unacked. utp_write() sends only what the window allows, so ACK each
// flight until one is that large.
static struct flight send_flight(uint16_t seq)
{
	struct flight f;
	f.c = test_connected(&test_ipv4, UDP_MTU, 10, seq);
	size_t sent = 0;
	for (int round = 0; round < 50; round++) {
		sent = test_conn_fill(&f.c, &f.first);
		if (sent >= FLIGHT) break;
		test_now_ms += 10;
		test_conn_ack(&f.c, test_seq_of(test_sent));
	}
	test_expect(sent >= FLIGHT, "SYN %u: a flight of %d packets, got %zu",
		(unsigned)seq, FLIGHT, sent);
	f.last = test_seq_of(test_sent);
	return f;
}

// The peer ACKs the packet before the flight and selectively ACKs the three
// after its first: the first is lost (DUPLICATE_ACKS_BEFORE_RESEND).
static void sack_three_after_first(struct flight *f)
{
	const uint16_t ack_nr = (uint16_t)(f->first - 1);
	const uint32_t sack = test_sack_bit(ack_nr, (uint16_t)(f->first + 1)) |
		test_sack_bit(ack_nr, (uint16_t)(f->first + 2)) |
		test_sack_bit(ack_nr, (uint16_t)(f->first + 3));
	test_now_ms += 10;
	test_conn_sack(&f->c, ack_nr, sack);
}

// Check timeouts each second until a packet goes out: it must be the
// flight's first.
static void next_resend(const struct flight *f, uint16_t seq, const char *by)
{
	const size_t before = test_sent_count;
	for (int i = 0; i < 10 && test_sent_count == before; i++) {
		test_now_ms += 1000;
		utp_check_timeouts(f->c.ctx);
	}
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == f->first,
		"SYN %u: %s resends packet %u, got %zu sends, last %u",
		(unsigned)seq, by, (unsigned)f->first, test_sent_count - before,
		(unsigned)test_seq_of(test_sent));
}

// Let the flight time out: first the tail loss probe, then the RTO resends
// its first packet.
static void time_out(const struct flight *f, uint16_t seq)
{
	next_resend(f, seq, "tail loss probe");
	next_resend(f, seq, "timeout");
}

// A selective ACK of three packets after a lost one resends the lost one
// at once, with no timeout.
static void check_sack_resend(uint16_t seq)
{
	struct flight f = send_flight(seq);
	const size_t before = test_sent_count;
	sack_three_after_first(&f);
	test_expect(test_sent_count == before + 1 && test_seq_of(test_sent) == f.first,
		"SYN %u: lost packet %u resent at once, got %zu sends, last %u",
		(unsigned)seq, (unsigned)f.first, test_sent_count - before,
		(unsigned)test_seq_of(test_sent));
	utp_destroy(f.c.ctx);
}

// After a timeout, each ACK inside the timed-out flight resends the next
// packet of it. Slow start may send more after it.
static void check_timeout_resend(uint16_t seq)
{
	struct flight f = send_flight(seq);
	time_out(&f, seq);

	// A duplicate ACK of the packet before the flight acknowledges nothing:
	// the timeout already resent the oldest packet, so nothing goes out.
	size_t before = test_sent_count;
	test_now_ms += 10;
	test_conn_ack(&f.c, (uint16_t)(f.first - 1));
	test_expect(test_sent_count == before, "SYN %u: duplicate ACK resends nothing, got %zu sends",
		(unsigned)seq, test_sent_count - before);
	before = test_sent_count;
	test_now_ms += 10;
	test_conn_ack(&f.c, f.first);
	test_expect(test_sent_count > before &&
		test_seq_of(test_sent_nth(before)->head) == (uint16_t)(f.first + 1),
		"SYN %u: ACK of %u resends packet %u first, got %zu sends, first %u",
		(unsigned)seq, (unsigned)f.first, (unsigned)(uint16_t)(f.first + 1),
		test_sent_count - before, (unsigned)test_seq_of(test_sent_nth(before)->head));
	utp_destroy(f.c.ctx);
}

// A selective ACK the peer sent before the resend by the tail loss probe
// (`timeout` 0) or the timeout reached it does not resend the oldest packet
// a second time. After the timeout, the window it opens resends the rest of
// the flight.
static void check_timeout_sack(uint16_t seq, int timeout)
{
	struct flight f = send_flight(seq);
	if (timeout)
		time_out(&f, seq);
	else
		next_resend(&f, seq, "tail loss probe");
	const size_t before = test_sent_count;
	sack_three_after_first(&f);
	int oldest_again = 0;
	for (size_t i = before; i < test_sent_count; i++)
		oldest_again |= test_seq_of(test_sent_nth(i)->head) == f.first;
	test_expect(!oldest_again && (timeout || test_sent_count == before),
		"SYN %u: SACK sent before the %s resend arrived does not resend %u, got %zu sends, last %u",
		(unsigned)seq, timeout ? "timeout" : "probe", (unsigned)f.first, test_sent_count - before,
		(unsigned)test_seq_of(test_sent));
	utp_destroy(f.c.ctx);
}

int main(void)
{
	check_sack_resend(100);   // near 1: worked before the fix
	check_sack_resend(40000); // more than half the seq_nr space from 1
	check_timeout_resend(100);
	check_timeout_resend(40000);
	check_timeout_sack(100, 0);
	check_timeout_sack(100, 1);
	check_timeout_sack(40000, 0);
	check_timeout_sack(40000, 1);

	// The flight's seq_nrs wrap to zero.
	struct flight f = send_flight(65525);
	test_expect(f.first > f.last, "SYN 65525: flight %u..%u wraps",
		(unsigned)f.first, (unsigned)f.last);
	utp_destroy(f.c.ctx);
	check_sack_resend(65525);
	check_timeout_resend(65525);
	check_timeout_sack(65525, 0);
	check_timeout_sack(65525, 1);
	return test_result();
}
