#include "utp_test.h"

#include <string.h>
#include <time.h>

enum { HEADER = 20, UDP_MTU = 576, DATA_SIZE = UDP_MTU - HEADER, SEND_PAUSE_MS = 2 };

static unsigned us_reads;
static int pause_next_send;

static uint32 packet_timestamp(const byte *p)
{
	return test_be32(p + 4);
}

static uint64 on_ms(utp_callback_arguments *a)
{
	(void)a;
	return test_now_ms;
}

static uint64 on_mtu(utp_callback_arguments *a)
{
	(void)a;
	return UDP_MTU;
}

// Spin SEND_PAUSE_MS of CPU time, so the native clock moves on.
static void pause_send(void)
{
	clock_t const start = clock();
	clock_t now = start;
	if (start != (clock_t)-1) {
		do {
			now = clock();
		// round up: CLOCKS_PER_SEC is 100 or 128 on some BSDs
		} while (now != (clock_t)-1 && now - start <= (CLOCKS_PER_SEC * SEND_PAUSE_MS + 999) / 1000);
	}
	test_expect(now != (clock_t)-1, "read the CPU clock while sending");
}

static uint64 on_slow_callback(utp_callback_arguments *a)
{
	(void)a;
	pause_send();
	return 0;
}

static uint64 on_slow_eof(utp_callback_arguments *a)
{
	if (a->state == UTP_STATE_EOF)
		pause_send();
	return 0;
}

static uint64 on_send(utp_callback_arguments *a)
{
	test_on_sendto(a);
	if (pause_next_send) {
		pause_next_send = 0;
		// Let the native clock advance during the first send. The next
		// packet still uses the timestamp sampled before the write.
		pause_send();
	}
	return 0;
}

// A connection on a context with the native microsecond clock. on_connect,
// if not NULL, is its UTP_ON_CONNECT callback.
static struct test_conn default_clock_conn(utp_callback_t *on_connect)
{
	// Initialize the peer and payload fixtures, then keep a native microsecond clock.
	utp_destroy(test_context(UDP_MTU));
	utp_context *ctx = utp_init(2);
	utp_set_callback(ctx, UTP_GET_MILLISECONDS, on_ms);
	utp_set_callback(ctx, UTP_GET_UDP_MTU, on_mtu);
	utp_set_callback(ctx, UTP_SENDTO, on_send);
	if (on_connect)
		utp_set_callback(ctx, UTP_ON_CONNECT, on_connect);
	// test_connected() would make its own context: build the connection on this one
	struct test_conn c = { .ctx = ctx, .s = test_connect(ctx, &test_ipv4), .peer = &test_ipv4, .peer_seq = 100 };
	memcpy(c.syn, test_sent, sizeof c.syn);
	c.conn_id = test_conn_id_of(c.syn);
	test_conn_ack(&c, test_seq_of(c.syn));
	return c;
}

static void check_default_clock(void)
{
	struct test_conn c = default_clock_conn(NULL);
	utp_context *ctx = c.ctx;
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send RTT sample");
	test_now_ms += 20;
	test_conn_ack(&c, test_seq_of(test_sent));

	size_t const before = test_sent_count;
	pause_next_send = 1;
	test_expect(utp_write(c.s, test_data, 2 * DATA_SIZE) == 2 * DATA_SIZE && test_sent_count == before + 2,
		"one write emits two packets");
	test_expect(packet_timestamp(test_sent_nth(before)->head) == packet_timestamp(test_sent_nth(before + 1)->head),
		"the two packets share the default clock sample");
	utp_destroy(ctx);
}

static uint64 on_slow_connect(utp_callback_arguments *a)
{
	pause_send();
	test_expect(utp_write(a->socket, test_data, 10) == 10, "write from the connect callback");
	return 0;
}

// UTP_ON_CONNECT runs after the SYN is ACKed, so a write from it sends
// immediately and carries the time after any work before the write.
static void check_connect_then_send(void)
{
	struct test_conn c = default_clock_conn(on_slow_connect);
	uint32 const syn_at = packet_timestamp(c.syn);
	uint32 const flushed_at = packet_timestamp(test_sent);
	test_expect(test_type_of(test_sent) == TEST_ST_DATA && flushed_at - syn_at >= SEND_PAUSE_MS * 1000,
		"the write from a slow connect callback is stamped after it (%u us later)", (unsigned)(flushed_at - syn_at));
	utp_destroy(c.ctx);
}

// A packet sent after a slow callback in the same call carries the time
// after the callback: the ACK of a FIN after a slow UTP_ON_DELAY_SAMPLE
// (when the FIN also ACKs our data) and after a slow UTP_STATE_EOF, and the
// SYN-ACK after a slow UTP_ON_ACCEPT.
static void check_callback_then_send(void)
{
	uint32 const pause_us = SEND_PAUSE_MS * 1000;

	struct test_conn c = default_clock_conn(NULL);
	utp_set_callback(c.ctx, UTP_ON_DELAY_SAMPLE, on_slow_callback);
	test_expect(utp_write(c.s, test_data, 10) == 10, "send a packet before the FIN");
	uint32 const sent_at = packet_timestamp(test_sent);
	c.peer_ack = test_seq_of(test_sent);
	struct test_pkt const fin_ack = test_conn_pkt(&c, TEST_ST_FIN, c.peer_seq);
	test_receive_pkt(c.ctx, c.peer, &fin_ack);
	uint32 const acked_after_delay = packet_timestamp(test_sent);
	test_expect(test_type_of(test_sent) == TEST_ST_STATE && acked_after_delay - sent_at >= pause_us,
		"the FIN's ACK after a slow delay sample is stamped after it (%u us later)",
		(unsigned)(acked_after_delay - sent_at));
	utp_destroy(c.ctx);

	c = default_clock_conn(NULL);
	utp_set_callback(c.ctx, UTP_ON_STATE_CHANGE, on_slow_eof);
	test_expect(utp_write(c.s, test_data, 10) == 10, "send a packet just before the FIN");
	uint32 const last_at = packet_timestamp(test_sent);
	struct test_pkt const fin = test_conn_pkt(&c, TEST_ST_FIN, c.peer_seq);
	test_receive_pkt(c.ctx, c.peer, &fin);
	uint32 const acked_at = packet_timestamp(test_sent);
	test_expect(test_type_of(test_sent) == TEST_ST_STATE && acked_at - last_at >= pause_us,
		"the FIN's ACK after a slow EOF is stamped after it (%u us later)", (unsigned)(acked_at - last_at));

	utp_set_callback(c.ctx, UTP_ON_ACCEPT, on_slow_callback);
	struct test_peer const other = test_other_port(c.peer);
	struct test_pkt const syn = test_pkt(TEST_ST_SYN, 0x2000, 300, 0);
	test_receive_pkt(c.ctx, &other, &syn);
	uint32 const accepted_at = packet_timestamp(test_sent);
	test_expect(test_ack_of(test_sent) == 300 && accepted_at - acked_at >= pause_us,
		"the SYN-ACK after a slow accept is stamped after it (%u us later)",
		(unsigned)(accepted_at - acked_at));
	utp_destroy(c.ctx);
}

static uint64 on_socket_us(utp_callback_arguments *a)
{
	++us_reads;
	const uint64 *now = a->socket ? utp_get_userdata(a->socket) : NULL;
	test_expect(now != NULL, "custom microsecond clock receives the socket");
	return now ? *now : 0;
}

static void check_socket_clock(void)
{
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, 20, 1000);
	utp_context *ctx = c.ctx;
	uint64 socket_time = 1030000;
	utp_set_userdata(c.s, &socket_time);
	utp_set_callback(ctx, UTP_GET_MICROSECONDS, on_socket_us);
	struct test_pkt data = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq);
	data.data = test_data;
	data.len = 1;
	test_receive_pkt(ctx, c.peer, &data);

	socket_time += 10000;
	us_reads = 0;
	size_t const before = test_sent_count;
	utp_issue_deferred_acks(ctx);
	test_expect(us_reads == 1 && test_sent_count == before + 1 &&
		packet_timestamp(test_sent) == socket_time, "deferred ACK uses its socket's clock");
	utp_check_timeouts(ctx);
	test_expect(us_reads == 1, "a timeout check with no send does not call the socket clock");
	utp_destroy(ctx);
}

static unsigned ms_reads, clock_us_reads;
static uint64 socket_ahead_ms;

// A socket-specific clock: sockets read socket_ahead_ms ahead of the context.
static uint64 on_count_ms(utp_callback_arguments *a)
{
	++ms_reads;
	return test_now_ms + (a->socket != NULL ? socket_ahead_ms : 0);
}

static uint64 on_count_us(utp_callback_arguments *a)
{
	(void)a;
	++clock_us_reads;
	return test_now_ms * 1000;
}

static void count_clock_reads(utp_context *ctx)
{
	utp_set_callback(ctx, UTP_GET_MILLISECONDS, on_count_ms);
	utp_set_callback(ctx, UTP_GET_MICROSECONDS, on_count_us);
	ms_reads = clock_us_reads = 0;
}

// The calls below read a custom clock no more often than before the cache, and time their timers
// with the context's clock.
static void check_custom_clock_reads(void)
{
	utp_context *ctx = test_context(UDP_MTU);
	count_clock_reads(ctx);
	struct test_peer const other = test_other_port(&test_ipv4);
	test_connect(ctx, &test_ipv4);
	test_connect(ctx, &test_ipv6);
	test_connect(ctx, &other);
	test_now_ms += 500;
	ms_reads = 0;
	utp_check_timeouts(ctx);
	test_expect(ms_reads == 1, "a timeout check reads the clock once, not per socket (%u reads)", ms_reads);
	utp_destroy(ctx);

	// The SYN's 3 s timeout counts from the context's clock, the one the timeout check reads
	ctx = test_context(UDP_MTU);
	count_clock_reads(ctx);
	socket_ahead_ms = 5000;
	test_connect(ctx, &test_ipv4);
	size_t const syns = test_sent_count;
	test_now_ms += 3500;
	utp_check_timeouts(ctx);
	test_expect(test_sent_count == syns + 1,
		"a SYN resend 3.5 s after a connect 5 s ahead on its socket's clock");
	socket_ahead_ms = 0;
	utp_destroy(ctx);

	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, 20, 1000);
	count_clock_reads(c.ctx);
	struct test_pkt data = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq);
	data.data = test_data;
	data.len = 1;
	test_receive_pkt(c.ctx, c.peer, &data);
	ms_reads = 0;
	utp_issue_deferred_acks(c.ctx);
	test_expect(ms_reads == 0, "a deferred ACK does not read the millisecond clock (%u reads)", ms_reads);

	struct test_pkt const fin = test_conn_pkt(&c, TEST_ST_FIN, (uint16)(c.peer_seq + 1));
	test_receive_pkt(c.ctx, c.peer, &fin);
	ms_reads = clock_us_reads = 0;
	utp_close(c.s);
	test_expect(ms_reads == 0 && clock_us_reads == 0,
		"closing after the peer's FIN reads no clock (%u ms, %u us reads)", ms_reads, clock_us_reads);
	utp_destroy(c.ctx);
}

static utp_socket *other_socket;

// other_socket's clock is 5 s behind the context's.
static uint64 on_behind_ms(utp_callback_arguments *a)
{
	return a->socket != NULL && a->socket == other_socket ? test_now_ms - 5000 : test_now_ms;
}

static uint64 on_read_write_other(utp_callback_arguments *a)
{
	(void)a;
	test_expect(utp_write(other_socket, test_data, 10) == 10, "write on the other socket");
	return 0;
}

// A write on another socket, made from UTP_ON_READ, leaves the time of the call: the timeout that
// the FIN then starts counts from the context's clock.
static void check_write_in_callback_keeps_time(void)
{
	struct test_conn c = test_connected(&test_ipv4, UDP_MTU, 20, 1000);
	test_now_ms = 10000; // more than the 5 s the other clock is behind
	struct test_peer const other = test_other_port(&test_ipv4);
	struct test_conn b = { .ctx = c.ctx, .s = test_connect(c.ctx, &other), .peer = &other, .peer_seq = 100 };
	memcpy(b.syn, test_sent, sizeof b.syn);
	b.conn_id = test_conn_id_of(b.syn);
	test_conn_ack(&b, test_seq_of(b.syn));

	// data in flight: a timeout in the FIN's state is an error
	test_expect(utp_write(c.s, test_data, 10) == 10, "send data that stays unacked");
	other_socket = b.s;
	utp_set_callback(c.ctx, UTP_GET_MILLISECONDS, on_behind_ms);
	utp_set_callback(c.ctx, UTP_ON_READ, on_read_write_other);
	// the FIN arrives before the DATA that it follows
	struct test_pkt const fin = test_conn_pkt(&c, TEST_ST_FIN, (uint16)(c.peer_seq + 1));
	test_receive_pkt(c.ctx, c.peer, &fin);
	test_send_seq(&c, c.peer_seq, 10);
	test_now_ms += 10;
	utp_check_timeouts(c.ctx);
	test_expect(test_error == -1, "no error 10 ms after the FIN (error %d)", test_error);
	other_socket = NULL;
	utp_destroy(c.ctx);
}

int main(void)
{
	check_default_clock();
	check_callback_then_send();
	check_connect_then_send();
	check_socket_clock();
	check_custom_clock_reads();
	check_write_in_callback_keeps_time();
	return test_result();
}
