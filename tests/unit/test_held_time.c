#include "utp_test.h"

#include <string.h>

enum { HEADER = 20, UDP_MTU = 1452 };

static void store_u32(byte *field, uint32 value)
{
	field[0] = (byte)(value >> 24);
	field[1] = (byte)(value >> 16);
	field[2] = (byte)(value >> 8);
	field[3] = (byte)value;
}

static uint32 load_u32(const byte *field)
{
	return (uint32)field[0] << 24 | (uint32)field[1] << 16 |
		(uint32)field[2] << 8 | field[3];
}

static void receive_and_ack(utp_context *ctx, byte *data, uint64 received_us,
	uint32 expected_send_us, uint32 expected_delay_us)
{
	size_t const before = test_sent_count;
	int const handled = utp_process_udp_received(ctx, data, HEADER + 1,
		(const struct sockaddr *)&test_ipv4.ss, test_ipv4.len, received_us);
	test_expect(handled == 1, "received DATA is recognized");
	utp_issue_deferred_acks(ctx);
	test_expect(test_sent_count == before + 1 && test_sent_len == HEADER && (test_sent[0] >> 4) == 2,
		"receive emits a standalone ACK");
	test_expect(load_u32(test_sent + 4) == expected_send_us,
		"ACK uses processing clock (%u us)", expected_send_us);
	test_expect(load_u32(test_sent + 8) == expected_delay_us,
		"ACK reports one-way delay (%u us)", expected_delay_us);
	++data[17]; // Peer DATA sequence advances; the three cases stay below 256.
}

int main(void)
{
	utp_context *ctx = test_context(UDP_MTU);
	test_connect(ctx, &test_ipv4);
	byte syn[HEADER];
	memcpy(syn, test_sent, sizeof syn);
	uint16 const ack = test_seq_of(syn);
	test_receive_ack(ctx, &test_ipv4, syn, ack);

	// STATE from the harness advertises peer sequence 100, so its first DATA is 100.
	byte data[HEADER + 1] = { 1, 0, syn[2], syn[3], [12] = 1,
		[17] = 100, (byte)(ack >> 8), (byte)ack, 'x' };
	test_now_ms = 1020;
	int const held = utp_context_hold_time(ctx);
	int const held_again = utp_context_hold_time(ctx);
	test_expect(held == 1 && held_again == 0, "holding twice keeps the first sample");
	test_now_ms = 1030;
	store_u32(data + 4, 1000000);
	receive_and_ack(ctx, data, 1010000, 1020000, 10000);
	store_u32(data + 4, 1015000);
	receive_and_ack(ctx, data, 0, 1020000, 5000);

	utp_context_clear_time(ctx);
	store_u32(data + 4, 1020000);
	receive_and_ack(ctx, data, 0, 1030000, 10000);

	utp_destroy(ctx);
	return test_result();
}
