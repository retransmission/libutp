#include "utp_test.h"

#include <string.h>

enum { HEADER = 20, UDP_MTU = 1452, DATA_SIZE = UDP_MTU - HEADER };
enum { ST_DATA = 0, ST_FIN = 1, ST_STATE = 2, ST_RESET = 3, ST_SYN = 4 };

static const byte *stable;
static uint32 flags;
static unsigned kind;
static byte packet[UDP_MTU];
static size_t length;

static int capture_batch;
static size_t batch_count;
static const byte *batch[2];
static byte batch_bytes[2][UDP_MTU];

static uint64 on_send(utp_callback_arguments *a)
{
	flags = a->flags;
	kind = a->buf[0] >> 4;
	length = a->len;
	stable = (flags & UTP_UDP_STABLE_BUFFER) ? a->buf : NULL;
	if (length <= sizeof packet)
		memcpy(packet, a->buf, length);
	if (capture_batch && kind == ST_DATA) {
		size_t const index = batch_count++;
		if (index < sizeof batch / sizeof batch[0] && stable != NULL && length == UDP_MTU) {
			batch[index] = stable;
			memcpy(batch_bytes[index], stable, length);
		}
	}
	return 0;
}

static void check_stable(unsigned expected_kind, size_t expected_len)
{
	test_expect(kind == expected_kind && length == expected_len && stable != NULL &&
		memcmp(stable, packet, expected_len) == 0,
		"packet type %u retains its bytes after the send callback", expected_kind);
}

int main(void)
{
	utp_context *ctx = test_context(UDP_MTU);
	utp_set_callback(ctx, UTP_SENDTO, on_send);
	utp_socket *s = test_connect(ctx, &test_ipv4);
	check_stable(ST_SYN, HEADER);
	byte syn[HEADER];
	memcpy(syn, packet, sizeof syn);
	uint16 const ack = test_seq_of(syn);
	test_receive_ack(ctx, &test_ipv4, syn, ack);

	test_expect(utp_write(s, test_data, DATA_SIZE) == DATA_SIZE, "send a full DATA packet");
	check_stable(ST_DATA, UDP_MTU);
	test_now_ms += 20;
	test_receive_ack(ctx, &test_ipv4, syn, test_seq_of(packet));

	// Keep both pointers as a caller batching sends would. The headers
	// carry different sequence numbers even though the payloads match.
	capture_batch = 1;
	test_expect(utp_write(s, test_data, 2 * DATA_SIZE) == 2 * DATA_SIZE && batch_count == 2,
		"one write queues two stable datagrams");
	capture_batch = 0;
	test_expect(batch_count == 2 && batch[0] != NULL && batch[1] != NULL && batch[0] != batch[1] &&
		memcmp(batch[0], batch_bytes[0], UDP_MTU) == 0 &&
		memcmp(batch[1], batch_bytes[1], UDP_MTU) == 0,
		"later sends do not overwrite a datagram still in the batch");
	uint16 const last_data = test_seq_of(packet);
	test_now_ms += 20;
	test_receive_ack(ctx, &test_ipv4, syn, last_data);

	byte incoming[HEADER + 1] = { 1, 0, syn[2], syn[3], [12] = 1,
		[17] = 100, (byte)(last_data >> 8), (byte)last_data, 'x' };
	test_receive(ctx, &test_ipv4, incoming, sizeof incoming);
	utp_issue_deferred_acks(ctx);
	test_expect(kind == ST_STATE && length == HEADER && !(flags & UTP_UDP_STABLE_BUFFER),
		"standalone ACK uses callback-scoped storage");

	utp_close(s);
	check_stable(ST_FIN, HEADER);

	// Sending the same DATA from a different peer address elicits a socketless RESET.
	test_receive(ctx, &test_ipv6, incoming, sizeof incoming);
	test_expect(kind == ST_RESET && length == HEADER && !(flags & UTP_UDP_STABLE_BUFFER),
		"socketless RESET uses callback-scoped storage");

	utp_destroy(ctx);
	return test_result();
}
