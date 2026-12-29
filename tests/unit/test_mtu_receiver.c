/*
 * libutp as the receiver of MTU probes: a data packet padded with header
 * extensions (extension bits, then type 255) must be delivered as its data
 * alone, and a broken extension chain must be dropped without harm to the
 * connection. Here the test is the remote sender: it opens the connection
 * with a SYN and sends DATA packets to the context.
 */
#include "utp_test.h"

#include <stdlib.h>
#include <string.h>

enum { CONN_ID = 0x1234, SYN_SEQ = 500 };

static uint8_t got[4096];
static size_t got_len;

static uint64_t on_accept(utp_callback_arguments *a) { (void)a; return 0; }

static uint64_t on_read(utp_callback_arguments *a)
{
	if (got_len + a->len <= sizeof got) memcpy(got + got_len, a->buf, a->len);
	got_len += a->len;
	utp_read_drained(a->socket);
	return 0;
}

static void header(uint8_t *pkt, int type, uint16_t conn_id,
	uint16_t seq, uint16_t ack, uint8_t ext)
{
	memset(pkt, 0, TEST_HEADER);
	pkt[0] = (uint8_t)(type << 4 | 1);
	pkt[1] = ext;
	pkt[2] = (uint8_t)(conn_id >> 8); pkt[3] = (uint8_t)conn_id;
	pkt[12] = 0x00; pkt[13] = 0x10; // 1 MiB receive window
	pkt[16] = (uint8_t)(seq >> 8); pkt[17] = (uint8_t)seq;
	pkt[18] = (uint8_t)(ack >> 8); pkt[19] = (uint8_t)ack;
}

// A context that accepted our SYN; returns the ack_nr our packets carry: the
// SYN-ACK's seq_nr less 1, the last packet it sent (a STATE packet carries
// the next seq_nr).
static uint16_t accept_syn(utp_context **ctx, const struct test_peer *peer)
{
	*ctx = test_context(1452);
	utp_set_callback(*ctx, UTP_ON_ACCEPT, on_accept);
	utp_set_callback(*ctx, UTP_ON_READ, on_read);
	got_len = 0;
	uint8_t syn[TEST_HEADER];
	header(syn, TEST_ST_SYN, CONN_ID, SYN_SEQ, 0, 0);
	test_receive(*ctx, peer, syn, sizeof syn);
	return (uint16_t)(test_seq_of(test_sent) - 1);
}

// A DATA packet: header, `ext_len` bytes of extensions starting with type
// `ext`, then `payload` bytes of 'a' + seq_nr.
static int send_data(utp_context *ctx, const struct test_peer *peer, uint16_t seq, uint16_t ack,
	uint8_t ext, const uint8_t *exts, size_t ext_len, size_t payload)
{
	size_t const len = TEST_HEADER + ext_len + payload;
	uint8_t *pkt = (uint8_t *)malloc(len);
	header(pkt, TEST_ST_DATA, CONN_ID + 1, seq, ack, ext);
	if (ext_len) memcpy(pkt + TEST_HEADER, exts, ext_len); // exts is NULL when there are none
	if (payload) memset(pkt + TEST_HEADER + ext_len, 'a' + seq % 26, payload);
	int const taken = utp_process_udp_received(ctx, pkt, len, (const struct sockaddr *)&peer->ss, peer->len,
		test_received_us);
	free(pkt);
	return taken;
}

static int got_all(size_t len, uint16_t seq)
{
	if (got_len != len) return 0;
	for (size_t i = 0; i < len; i++)
		if (got[i] != 'a' + seq % 26) return 0;
	return 1;
}

// As libutp pads a probe: extension bits (8 zeros), then type-255 padding.
static size_t padding(uint8_t *p, size_t pad_len)
{
	p[0] = 255; p[1] = 8; memset(p + 2, 0, 8);
	p[10] = 0; p[11] = (uint8_t)pad_len; memset(p + 12, 0, pad_len);
	return 12 + pad_len;
}

static void check_padded(const struct test_peer *peer)
{
	utp_context *ctx;
	uint16_t const their = accept_syn(&ctx, peer);
	uint8_t exts[300];
	size_t const n = padding(exts, 250);
	int const taken = send_data(ctx, peer, SYN_SEQ + 1, their, 2, exts, n, 100);
	test_expect(taken == 1 && got_all(100, SYN_SEQ + 1),
		"padded probe %s: taken (%d) and its 100 bytes of data delivered (got %zu)", peer->name, taken,
		got_len);
	utp_destroy(ctx);
}

// A broken chain, followed by `payload` bytes, is not taken for uTP; the same
// seq_nr sent intact afterwards arrives.
static void check_broken(const struct test_peer *peer, const char *what, uint8_t ext, const uint8_t *exts, size_t n,
	size_t payload)
{
	utp_context *ctx;
	uint16_t const their = accept_syn(&ctx, peer);
	int const taken = send_data(ctx, peer, SYN_SEQ + 1, their, ext, exts, n, payload);
	test_expect(taken == 0 && got_len == 0, "%s %s: dropped (taken %d, got %zu bytes)", what, peer->name,
		taken, got_len);
	(void)send_data(ctx, peer, SYN_SEQ + 1, their, 0, NULL, 0, 100);
	test_expect(got_all(100, SYN_SEQ + 1), "%s %s: the connection still delivers (got %zu)", what, peer->name, got_len);
	utp_destroy(ctx);
}

int main(void)
{
	// extension bits, then a padding extension whose length runs past the end
	static const uint8_t past_end[] = { 255, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 200 };
	// extension bits of the wrong length
	static const uint8_t short_bits[] = { 0, 4, 0, 0, 0, 0 };
	// the chain says another extension follows, but the packet ends
	static const uint8_t no_next[] = { 255, 8, 0, 0, 0, 0, 0, 0, 0, 0 };
	// a padding extension of the packet's whole remaining length, then data
	// that is not there
	static const uint8_t exact[] = { 255, 8, 0, 0, 0, 0, 0, 0, 0, 0, 255, 0 };
	static const uint8_t one_byte[] = { 0 };
	for (int i = 0; i < TEST_FAMILIES; i++) {
		const struct test_peer *peer = test_families[i].peer;
		check_padded(peer);
		check_broken(peer, "padding past the end", 2, past_end, sizeof past_end, 10);
		check_broken(peer, "short extension bits", 2, short_bits, sizeof short_bits, 10);
		check_broken(peer, "chain without its next extension", 2, no_next, sizeof no_next, 0);
		check_broken(peer, "chain that does not end", 2, exact, sizeof exact, 0);
		check_broken(peer, "padding first, missing", 255, NULL, 0, 0);
		check_broken(peer, "padding first, 1-byte header", 255, one_byte, sizeof one_byte, 0);
		check_broken(peer, "padding first, past the end", 255, past_end + 10, 2, 10);
	}
	return test_result();
}
