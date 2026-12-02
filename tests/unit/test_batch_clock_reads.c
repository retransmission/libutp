#include "utp_test.h"

#include <string.h>
#include <time.h>

enum { HEADER = 20, UDP_MTU = 1452, DATA_SIZE = UDP_MTU - HEADER, SEND_PAUSE_MS = 2 };

static unsigned us_reads, packets;
static int capture_burst, timestamps_match;
static uint32 first_timestamp;

static uint32 packet_timestamp(const byte *p)
{
	return (uint32)p[4] << 24 | (uint32)p[5] << 16 | (uint32)p[6] << 8 | p[7];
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

static uint64 on_send(utp_callback_arguments *a)
{
	test_sent_len = a->len < sizeof test_sent ? a->len : sizeof test_sent;
	memcpy(test_sent, a->buf, test_sent_len);
	if (!capture_burst)
		return 0;

	uint32 const timestamp = packet_timestamp(a->buf);
	if (++packets == 1) {
		first_timestamp = timestamp;
		// Let the native clock advance during the first send. The next
		// packet still uses the timestamp sampled before the write.
		clock_t const start = clock();
		clock_t now = start;
		if (start != (clock_t)-1) {
			do {
				now = clock();
			} while (now != (clock_t)-1 && now - start <= CLOCKS_PER_SEC * SEND_PAUSE_MS / 1000);
		}
		test_expect(now != (clock_t)-1, "read the CPU clock while sending");
	}
	timestamps_match &= timestamp == first_timestamp;
	return 0;
}

static void check_default_clock(void)
{
	// Initialize the peer and payload fixtures, then keep a native microsecond clock.
	utp_destroy(test_context(UDP_MTU));
	utp_context *ctx = utp_init(2);
	utp_set_callback(ctx, UTP_GET_MILLISECONDS, on_ms);
	utp_set_callback(ctx, UTP_GET_UDP_MTU, on_mtu);
	utp_set_callback(ctx, UTP_SENDTO, on_send);
	// test_connected() would make its own context: build the connection on this one
	struct test_conn c = { .ctx = ctx, .s = test_connect(ctx, &test_ipv4), .peer = &test_ipv4, .peer_seq = 100 };
	memcpy(c.syn, test_sent, sizeof c.syn);
	c.conn_id = test_conn_id_of(c.syn);
	test_conn_ack(&c, test_seq_of(c.syn));
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "send RTT sample");
	test_now_ms += 20;
	test_conn_ack(&c, test_seq_of(test_sent));

	timestamps_match = 1;
	capture_burst = 1;
	test_expect(utp_write(c.s, test_data, 2 * DATA_SIZE) == 2 * DATA_SIZE && packets == 2,
		"one write emits two packets");
	capture_burst = 0;
	test_expect(timestamps_match, "the two packets share the default clock sample");
	utp_destroy(ctx);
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
	utp_context *ctx = test_context(UDP_MTU);
	utp_socket *s = test_connect(ctx, &test_ipv4);
	byte syn[HEADER];
	memcpy(syn, test_sent, sizeof syn);
	uint16 const ack = test_seq_of(syn);
	test_receive_ack(ctx, &test_ipv4, syn, ack);

	uint64 socket_time = 1030000;
	utp_set_userdata(s, &socket_time);
	utp_set_callback(ctx, UTP_GET_MICROSECONDS, on_socket_us);
	byte const data[HEADER + 1] = { 1, 0, syn[2], syn[3], [13] = 1,
		[17] = 100, (byte)(ack >> 8), (byte)ack, 'x' };
	test_receive(ctx, &test_ipv4, data, sizeof data);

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

int main(void)
{
	check_default_clock();
	check_socket_clock();
	return test_result();
}
