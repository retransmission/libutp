/*
 * Helpers for libutp's unit tests; see utp_test.h.
 */
#include "utp_test.h"

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

uint64_t test_udp_mtu;
uint64_t test_now_ms;
uint64_t test_now_extra_us;
uint64_t test_received_us;
uint8_t test_sent[2048];
size_t test_sent_len;
uint8_t test_dontfrag[2048];
size_t test_dontfrag_len;
size_t test_sent_count, test_sent_bytes, test_dontfrag_count;
size_t test_fragment_count, test_fragment_len;
uint32_t test_peer_window;
void (*test_sendto_hook)(utp_callback_arguments *a);
void (*test_log_hook)(utp_callback_arguments *a);
uint8_t test_data[64 * 1024];
long test_max_window;
size_t test_timeouts;
size_t test_tlp_repairs;
utp_socket *test_accepted;
int test_accept_count;
uint8_t test_read[64 * 1024];
size_t test_read_len;
int test_on_connect, test_on_writable, test_on_eof, test_on_destroying;
void (*test_on_state)(utp_socket *s, int state);
int test_error;
struct test_peer test_ipv4, test_ipv6, test_v4_mapped;
const struct test_family test_families[TEST_FAMILIES] = {
	{ &test_ipv4, 576 }, { &test_ipv6, 1232 }, { &test_v4_mapped, 576 },
};

static struct test_sent_packet history[TEST_HISTORY];
static uint32_t next_random;
static char mtu_lines[32][128];
static size_t mtu_line_count;
static char icmp_line[160];
static int failures;

uint64_t test_on_sendto(utp_callback_arguments *a)
{
	test_sent_len = a->len < sizeof test_sent ? a->len : sizeof test_sent;
	memcpy(test_sent, a->buf, test_sent_len);
	test_sent_count++;
	test_sent_bytes += a->len;
	struct test_sent_packet *h = &history[(test_sent_count - 1) % TEST_HISTORY];
	h->len = a->len;
	h->flags = a->flags;
	h->buf = a->buf;
	memcpy(h->head, a->buf, a->len < sizeof h->head ? a->len : sizeof h->head);
	if (a->flags & UTP_UDP_DONTFRAG) {
		test_dontfrag_len = test_sent_len;
		test_dontfrag_count++;
		memcpy(test_dontfrag, a->buf, test_sent_len);
	}
	if (a->flags & UTP_UDP_FRAGMENT) {
		test_fragment_count++;
		test_fragment_len = a->len;
	}
	if (test_sendto_hook != NULL) test_sendto_hook(a);
	return 0;
}

static uint64_t on_log(utp_callback_arguments *a)
{
	const char *line = strstr((const char *)a->buf, "MTU [");
	if (line != NULL) {
		(void)snprintf(mtu_lines[mtu_line_count % 32], sizeof mtu_lines[0], "%s", line);
		mtu_line_count++;
	}
	const char *icmp = strstr((const char *)a->buf, "ICMP ");
	if (icmp != NULL) (void)snprintf(icmp_line, sizeof icmp_line, "%s", icmp);
	const char *window = strstr((const char *)a->buf, " max_window:");
	if (strstr((const char *)a->buf, "Packet timeout") != NULL) test_timeouts++;
	if (window != NULL) test_max_window = strtol(window + strlen(" max_window:"), NULL, 10);
	if (strstr((const char *)a->buf, "Tail loss probe repaired") != NULL) test_tlp_repairs++;
	if (test_log_hook != NULL) test_log_hook(a);
	return 0;
}

static uint64_t on_get_random(utp_callback_arguments *a) { (void)a; return next_random++; }

static uint64_t on_accept(utp_callback_arguments *a)
{
	test_accepted = a->socket;
	test_accept_count++;
	return 0;
}

static uint64_t on_read(utp_callback_arguments *a)
{
	size_t const room = sizeof test_read - test_read_len;
	memcpy(test_read + test_read_len, a->buf, a->len < room ? a->len : room);
	test_read_len += a->len < room ? a->len : room;
	return 0;
}

static uint64_t on_state_change(utp_callback_arguments *a)
{
	switch (a->state) {
	case UTP_STATE_CONNECT: test_on_connect++; break;
	case UTP_STATE_WRITABLE: test_on_writable++; break;
	case UTP_STATE_EOF: test_on_eof++; break;
	case UTP_STATE_DESTROYING: test_on_destroying++; break;
	default: break;
	}
	if (test_on_state != NULL) test_on_state(a->socket, a->state);
	return 0;
}

static uint64_t on_error(utp_callback_arguments *a)
{
	test_error = a->error_code;
	return 0;
}

size_t test_udp_mtu_calls;
static uint64_t on_get_udp_mtu(utp_callback_arguments *a)
{
	(void)a;
	test_udp_mtu_calls++;
	return test_udp_mtu;
}
static uint64_t on_get_milliseconds(utp_callback_arguments *a) { (void)a; return test_now_ms; }
static uint64_t on_get_microseconds(utp_callback_arguments *a) { (void)a; return test_now_ms * 1000 + test_now_extra_us; }

void test_advance_us(uint64_t us)
{
	test_now_extra_us += us;
	test_now_ms += test_now_extra_us / 1000;
	test_now_extra_us %= 1000;
}

// Documentation addresses (RFC 5737, RFC 3849); filled in by bytes, so no
// winsock call is needed before WSAStartup().
static void init_peers(void)
{
	static const uint8_t v4[4] = { 192, 0, 2, 1 };
	static const uint8_t v6[16] = { 0x20, 0x01, 0x0d, 0xb8, [15] = 1 };
	static const uint8_t mapped[16] = { [10] = 0xff, 0xff, 192, 0, 2, 1 };
	struct sockaddr_in *sin = (struct sockaddr_in *)&test_ipv4.ss;
	struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&test_ipv6.ss;
	struct sockaddr_in6 *sin6_mapped = (struct sockaddr_in6 *)&test_v4_mapped.ss;

	test_ipv4.name = "IPv4";
	test_ipv4.len = sizeof *sin;
	sin->sin_family = AF_INET;
	sin->sin_port = 0x1a1a; // same in both byte orders
	memcpy(&sin->sin_addr, v4, sizeof v4);

	test_ipv6.name = "IPv6";
	test_ipv6.len = sizeof *sin6;
	sin6->sin6_family = AF_INET6;
	sin6->sin6_port = 0x1a1a;
	memcpy(&sin6->sin6_addr, v6, sizeof v6);

	// a dual-stack socket sees an IPv4 peer as v4-mapped IPv6
	test_v4_mapped = test_ipv6;
	test_v4_mapped.name = "v4-mapped";
	memcpy(&sin6_mapped->sin6_addr, mapped, sizeof mapped);
}

struct test_peer test_other_port(const struct test_peer *peer)
{
	struct test_peer other = *peer;
	// sin_port and sin6_port share their offset; bytes, as other.ss is not a sockaddr_in
	unsigned char *port = (unsigned char *)&other.ss + offsetof(struct sockaddr_in, sin_port);
	port[0] ^= 1;
	port[1] ^= 1;
	return other;
}

utp_context *test_context(uint64_t udp_mtu)
{
	static int once;
	if (!once) {
		once = 1;
		// unbuffered, so the lines before a failed assert() are not lost;
		// only before the first output, as C requires
		(void)setvbuf(stdout, NULL, _IONBF, 0);
		init_peers();
		memset(test_data, 'x', sizeof test_data);
	}
	utp_context *ctx = utp_init(2);
	utp_set_callback(ctx, UTP_SENDTO, test_on_sendto);
	utp_set_callback(ctx, UTP_LOG, on_log);
	if (udp_mtu != 0) utp_set_callback(ctx, UTP_GET_UDP_MTU, on_get_udp_mtu);
	utp_set_callback(ctx, UTP_GET_MILLISECONDS, on_get_milliseconds);
	utp_set_callback(ctx, UTP_GET_MICROSECONDS, on_get_microseconds);
	utp_context_set_option(ctx, UTP_LOG_MTU, 1);
	utp_context_set_option(ctx, UTP_LOG_NORMAL, 1);
	test_udp_mtu = udp_mtu;
	test_now_ms = 1000;
	test_now_extra_us = 0;
	test_received_us = 0;
	test_sent_len = 0;
	test_dontfrag_len = 0;
	test_sent_count = test_sent_bytes = test_dontfrag_count = 0;
	test_fragment_count = test_fragment_len = 0;
	test_udp_mtu_calls = 0;
	test_peer_window = 1 << 20;
	test_sendto_hook = NULL;
	test_log_hook = NULL;
	mtu_line_count = 0;
	icmp_line[0] = '\0';
	test_max_window = -1;
	test_timeouts = 0;
	test_tlp_repairs = 0;
	test_accepted = NULL;
	test_accept_count = 0;
	test_read_len = 0;
	test_on_connect = test_on_writable = test_on_eof = test_on_destroying = 0;
	test_error = -1;
	return ctx;
}

void test_track(utp_context *ctx)
{
	utp_set_callback(ctx, UTP_ON_ACCEPT, on_accept);
	utp_set_callback(ctx, UTP_ON_READ, on_read);
	utp_set_callback(ctx, UTP_ON_STATE_CHANGE, on_state_change);
	utp_set_callback(ctx, UTP_ON_ERROR, on_error);
}

void test_set_random(utp_context *ctx, uint32_t first)
{
	next_random = first;
	utp_set_callback(ctx, UTP_GET_RANDOM, on_get_random);
}

const struct test_sent_packet *test_sent_nth(size_t n) { return &history[n % TEST_HISTORY]; }

uint16_t test_be16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
uint32_t test_be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
int test_type_of(const uint8_t *pkt) { return pkt[0] >> 4; }
uint16_t test_conn_id_of(const uint8_t *pkt) { return test_be16(pkt + 2); }
uint32_t test_tv_usec_of(const uint8_t *pkt) { return test_be32(pkt + 4); }
uint32_t test_reply_micro_of(const uint8_t *pkt) { return test_be32(pkt + 8); }
uint32_t test_wnd_size_of(const uint8_t *pkt) { return test_be32(pkt + 12); }
uint16_t test_ack_of(const uint8_t *pkt) { return test_be16(pkt + 18); }

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v)
{
	put16(p, (uint16_t)(v >> 16));
	put16(p + 2, (uint16_t)v);
}

void test_put_header(uint8_t *pkt, const struct test_pkt *p, int ext)
{
	pkt[0] = (uint8_t)(p->type << 4 | 1);
	pkt[1] = (uint8_t)ext;
	put16(pkt + 2, p->conn_id);
	put32(pkt + 4, p->tv_usec);
	put32(pkt + 8, p->reply_micro);
	put32(pkt + 12, p->window);
	put16(pkt + 16, p->seq_nr);
	put16(pkt + 18, p->ack_nr);
}

utp_socket *test_connect(utp_context *ctx, const struct test_peer *peer)
{
	utp_socket *s = utp_create_socket(ctx);
	utp_connect(s, (const struct sockaddr *)&peer->ss, peer->len);
	return s;
}

void test_receive(utp_context *ctx, const struct test_peer *peer, const uint8_t *buf, size_t len)
{
	(void)utp_process_udp_received(ctx, buf, len, (const struct sockaddr *)&peer->ss, peer->len, test_received_us);
}

struct test_pkt test_pkt(int type, uint16_t conn_id, uint16_t seq_nr, uint16_t ack_nr)
{
	struct test_pkt p;
	memset(&p, 0, sizeof p);
	p.type = type;
	p.conn_id = conn_id;
	// the peer's clock, and a reply_micro of 1 ms: libutp grows the window
	// only on a non-zero delay sample. The clock is 1 ms ahead, so the ACK
	// echoes a copy sent now: the last one, as a real peer's ACK does
	p.tv_usec = (uint32_t)((test_now_ms + 1) * 1000);
	p.reply_micro = TEST_REPLY_MICRO;
	p.window = test_peer_window;
	p.seq_nr = seq_nr;
	p.ack_nr = ack_nr;
	return p;
}

void test_receive_pkt(utp_context *ctx, const struct test_peer *peer, const struct test_pkt *p)
{
	if (p->ext != 0 && (p->ext < 3 || p->ext > 255)) abort();
	if (p->sack_len < 0 || p->sack_len > (p->mask != NULL ? 255 : 8)) abort();
	// A header, a 255-byte selective ACK and a 4-byte extension, each with its 2-byte extension
	// header. Stack-allocate normal packets (not static: a callback may receive another packet
	// while libutp reads this one) and heap-allocate oversized test payloads.
	enum { MAX_HDR = TEST_HEADER + 257 + 6 };
	if (p->len > SIZE_MAX - MAX_HDR) abort();
	uint8_t small[MAX_HDR + 1500];
	size_t const need = MAX_HDR + p->len;
	uint8_t *const pkt = need <= sizeof small ? small : (uint8_t *)malloc(need);
	if (pkt == NULL) abort();
	test_put_header(pkt, p, p->sack_len ? 1 : p->ext);
	size_t len = TEST_HEADER;
	if (p->sack_len) {
		pkt[len++] = (uint8_t)p->ext;
		pkt[len++] = (uint8_t)p->sack_len;
		for (int i = 0; i < p->sack_len; i++)
			pkt[len++] = p->mask != NULL ? p->mask[i] : (uint8_t)(p->sack >> (8 * i));
	}
	if (p->ext) {
		pkt[len++] = 0; // no further extension
		pkt[len++] = 4;
		put32(pkt + len, 0xffffffff);
		len += 4;
	}
	if (p->len != 0)
		memcpy(pkt + len, p->data, p->len);
	test_receive(ctx, peer, pkt, len + p->len);
	if (pkt != small)
		free(pkt);
}

uint16_t test_seq_of(const uint8_t *pkt) { return (uint16_t)(pkt[16] << 8 | pkt[17]); }

int test_data_seq(const utp_callback_arguments *a)
{
	enum { ST_DATA = 0, HEADER = 20 };
	if (a->len < HEADER || (a->buf[0] >> 4) != ST_DATA) return -1;
	return test_seq_of(a->buf);
}

uint32_t test_sack_bit(uint16_t ack_nr, uint16_t seq) { return 1u << (uint16_t)(seq - ack_nr - 2); }

size_t test_data_offset(const uint8_t *pkt, size_t len)
{
	if (pkt[1] != 2) return 0; // first: extension bits, which every libutp accepts
	size_t off = TEST_HEADER;
	for (uint8_t next = pkt[1]; next != 0;) {
		if (off + 2 > len) return 0;
		next = pkt[off];
		size_t const ext_len = pkt[off + 1];
		for (size_t i = 0; i < ext_len; i++)
			if (pkt[off + 2 + i] != 0) return 0;
		off += 2 + ext_len;
		if (next != 0 && next != 255) return 0;
	}
	return off;
}

uint16_t test_write_until_probe(struct test_conn *c, size_t len, int acks)
{
	// An ACK since the last call may have flushed a queued packet as the new probe
	if (test_dontfrag_len == 0 || test_seq_of(test_dontfrag) == c->probe
		|| (uint16_t)(test_seq_of(test_dontfrag) - c->peer_ack - 1) >= 0x8000)
		test_dontfrag_len = 0;
	for (int round = 0; round < 50; round++) {
		(void)utp_write(c->s, test_data, len);
		if (test_dontfrag_len != 0) break;
		for (int i = 0; i < acks; i++) {
			test_now_ms += 10;
			test_conn_ack(c, test_seq_of(test_sent));
			if (test_dontfrag_len != 0) break;
		}
	}
	c->probe = test_seq_of(test_dontfrag);
	return c->probe;
}

uint16_t test_skip_ceiling_try(struct test_conn *c, uint64_t udp_mtu)
{
	uint16_t probe = test_write_until_probe(c, sizeof test_data, 1);
	for (int i = 0; i < TEST_MTU_PROBE_TRIES && test_dontfrag_len == udp_mtu; i++) {
		test_lose_probe_sack(c);
		probe = test_write_until_probe(c, sizeof test_data, 1);
	}
	return probe;
}

struct test_conn test_probe_out(const struct test_peer *peer, uint64_t udp_mtu, uint16_t syn_seq)
{
	struct test_conn c = test_connected(peer, udp_mtu, 0, syn_seq);
	(void)test_skip_ceiling_try(&c, udp_mtu);
	return c;
}

struct test_conn test_done_at_ceiling(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	(void)test_write_until_probe(&c, sizeof test_data, 1);
	test_conn_ack(&c, c.probe);
	test_conn_ack(&c, test_seq_of(test_sent));
	test_expect_mtu("done at the ceiling", peer, "DONE", 1452, 1452, 1452);
	return c;
}

size_t test_ack_old_packets(struct test_conn *c)
{
	for (int round = 0; round < 50; round++) {
		size_t const sent = test_sent_count;
		test_now_ms += 10;
		test_conn_ack(c, test_seq_of(test_sent));
		if (test_sent_count == sent) return test_fragment_count;
	}
	test_expect(0, "ack old packets %s: still sending after 50 ACKs", c->peer->name);
	return test_fragment_count;
}

int test_ip_overhead(const struct test_peer *peer) { return peer == &test_ipv6 ? 48 : 28; }

int test_common_size(int ipv6, int lo, int hi)
{
	static const int common[] = { 9000, 1500, 1492, 1480, 1476, 1472, 1460, 1440, 1420, 1412, 1400, 1380, 1280, 1006 };
	for (size_t i = 0; i < sizeof common / sizeof common[0]; i++) {
		int const size = common[i] - test_ip_overhead(ipv6 ? &test_ipv6 : &test_ipv4);
		if (lo <= size && size < hi) return size;
	}
	return 0;
}

int test_first_probe(int floor) { return floor == 1232 ? 1412 : 1252; }

struct test_conn test_syn_sent(const struct test_peer *peer, uint64_t udp_mtu, uint16_t syn_seq)
{
	struct test_conn c;
	memset(&c, 0, sizeof c);
	c.ctx = test_context(udp_mtu);
	test_track(c.ctx);
	// utp_connect() draws the receive id, then seq_nr
	test_set_random(c.ctx, (uint16_t)(syn_seq - 1));
	c.s = test_connect(c.ctx, peer);
	c.peer = peer;
	memcpy(c.syn, test_sent, sizeof c.syn);
	c.conn_id = test_conn_id_of(c.syn);
	// a STATE packet's seq_nr is the peer's next one, so its first DATA
	// carries the SYN-ACK's seq_nr
	c.peer_seq = 100;
	return c;
}

struct test_conn test_connected(const struct test_peer *peer, uint64_t udp_mtu, uint64_t rtt_ms, uint16_t syn_seq)
{
	struct test_conn c = test_syn_sent(peer, udp_mtu, syn_seq);
	test_now_ms += rtt_ms;
	test_conn_ack(&c, syn_seq);
	return c;
}

struct test_conn test_accept(const struct test_peer *peer, uint16_t id, uint16_t seq)
{
	struct test_conn c;
	memset(&c, 0, sizeof c);
	c.ctx = test_context(1452);
	test_track(c.ctx);
	c.peer = peer;
	struct test_pkt const syn = test_pkt(TEST_ST_SYN, id, seq, 0);
	test_receive_pkt(c.ctx, peer, &syn);
	c.s = test_accepted;
	memcpy(c.syn, test_sent, sizeof c.syn);
	// the SYN's id is libutp's send id; it receives on id + 1
	c.conn_id = (uint16_t)(id + 1);
	c.peer_seq = (uint16_t)(seq + 1);
	// the SYN-ACK's seq_nr is that of libutp's first DATA: the SYN-ACK
	// itself is not acked
	c.peer_ack = (uint16_t)(test_seq_of(c.syn) - 1);
	return c;
}

struct test_pkt test_conn_pkt(const struct test_conn *c, int type, uint16_t seq)
{
	return test_pkt(type, c->conn_id, seq, c->peer_ack);
}

void test_send_seq(struct test_conn *c, uint16_t seq, size_t len)
{
	static uint8_t payload[sizeof test_data];
	memset(payload, 'a' + seq % 26, len);
	struct test_pkt p = test_conn_pkt(c, TEST_ST_DATA, seq);
	p.data = payload;
	p.len = len;
	test_receive_pkt(c->ctx, c->peer, &p);
}

void test_send_str(struct test_conn *c, int type, uint16_t seq, const char *data)
{
	struct test_pkt p = test_conn_pkt(c, type, seq);
	p.data = (const uint8_t *)data;
	p.len = data ? strlen(data) : 0;
	test_receive_pkt(c->ctx, c->peer, &p);
}

int test_flush_ack(struct test_conn *c)
{
	size_t const before = test_sent_count;
	utp_issue_deferred_acks(c->ctx);
	return test_sent_count != before && test_type_of(test_sent) == TEST_ST_STATE;
}

const uint8_t *test_sent_sack(size_t *len)
{
	*len = 0;
	if (test_sent[1] != 1 || test_sent_len < TEST_HEADER + 2) return NULL;
	size_t const n = test_sent[TEST_HEADER + 1];
	if (test_sent_len < TEST_HEADER + 2 + n) return NULL;
	*len = n;
	return test_sent + TEST_HEADER + 2;
}

uint32_t test_sack_of_sent(size_t *len)
{
	size_t n;
	const uint8_t *m = test_sent_sack(&n);
	if (len != NULL) *len = n;
	if (m == NULL || n < 4) return 0;
	return (uint32_t)m[0] | (uint32_t)m[1] << 8 | (uint32_t)m[2] << 16 | (uint32_t)m[3] << 24;
}

size_t test_sack_bit_count(size_t *len)
{
	size_t n;
	const uint8_t *m = test_sent_sack(&n);
	if (len != NULL) *len = n;
	if (m == NULL) return 0;
	size_t set = 0;
	for (size_t i = 0; i < n * 8; i++) set += (m[i / 8] >> (i % 8)) & 1;
	return set;
}

void test_conn_state(struct test_conn *c, uint16_t ack_nr, uint64_t sack, uint32_t reply_micro)
{
	c->peer_ack = ack_nr;
	struct test_pkt p = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	p.reply_micro = reply_micro;
	p.sack = sack;
	p.sack_len = sack == 0 ? 0 : sack >> 32 == 0 ? 4 : 8;
	test_receive_pkt(c->ctx, c->peer, &p);
}

void test_conn_set_delay(struct test_conn *c, uint32_t reply_micro)
{
	// Fill CUR_DELAY_SIZE (3) samples of our_hist without advancing c->peer_ack, triggering
	// duplicate ACKs, updating max_window_user, or running RACK. Two behind peer_ack is within
	// ACK_NR_ALLOWED_WINDOW (3) and avoids the keepalive window-update check at peer_ack - 1.
	struct test_pkt p = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	p.ack_nr = (uint16_t)(c->peer_ack - 2);
	p.reply_micro = reply_micro;
	for (int i = 0; i < 3; ++i)
		test_receive_pkt(c->ctx, c->peer, &p);
}

void test_conn_sack(struct test_conn *c, uint16_t ack_nr, uint32_t sack)
{
	test_conn_state(c, ack_nr, sack, TEST_REPLY_MICRO);
}

void test_conn_ack(struct test_conn *c, uint16_t ack_nr)
{
	test_conn_sack(c, ack_nr, 0);
}

void test_conn_icmp(const struct test_conn *c, const uint8_t *pkt)
{
	(void)utp_process_icmp_error(c->ctx, pkt, TEST_HEADER,
		(const struct sockaddr *)&c->peer->ss, c->peer->len);
}

void test_conn_sack_lost(struct test_conn *c, uint16_t lost)
{
	uint16_t const before = (uint16_t)(lost - 1);
	test_conn_sack(c, before, test_sack_bit(before, (uint16_t)(lost + 1)) | test_sack_bit(before, (uint16_t)(lost + 2))
		| test_sack_bit(before, (uint16_t)(lost + 3)));
}

void test_lose_probe_sack(struct test_conn *c)
{
	uint16_t const last = test_seq_of(test_sent);
	test_expect((uint16_t)(last - c->probe) >= 3, "lose probe %s: 3 packets after it (last %u, probe %u)",
		c->peer->name, last, c->probe);
	test_conn_sack_lost(c, c->probe);
	test_now_ms += 10;
	test_conn_ack(c, last);
}

void test_lose_probe_dupack(struct test_conn *c)
{
	// an ACK of the packet before the probe, then 3 duplicates, 10 ms after
	// the packets they answer; each selectively acks one more packet after
	// the probe, as a peer that has sent selective ACKs does as they arrive
	test_now_ms += 10;
	uint16_t const ack = (uint16_t)(c->probe - 1);
	uint32_t sack = 0;
	for (int j = 0; j < 4; j++) {
		if (j > 0) sack |= test_sack_bit(ack, (uint16_t)(c->probe + j));
		test_conn_sack(c, ack, sack);
	}
}

size_t test_conn_fill(struct test_conn *c, uint16_t *first)
{
	size_t const before = test_sent_count;
	(void)utp_write(c->s, test_data, sizeof test_data);
	*first = test_seq_of(test_sent_nth(before)->head);
	return test_sent_count - before;
}

void test_conn_grow(struct test_conn *c, int rounds)
{
	for (int round = 0; round < rounds; round++) {
		uint16_t first;
		(void)test_conn_fill(c, &first);
		test_now_ms += 10;
		test_conn_ack(c, test_seq_of(test_sent));
	}
}

long test_conn_round_trip(struct test_conn *c, uint64_t rtt_ms, uint32_t delay_us)
{
	uint16_t first;
	(void)test_conn_fill(c, &first);
	test_now_ms += rtt_ms;
	test_conn_state(c, test_seq_of(test_sent), 0, delay_us);
	return test_max_window;
}

double test_ledbat_gain(size_t acked, size_t round_trip, uint32_t delay_us, uint32_t target_us)
{
	enum { BYTES_PER_ROUND_TRIP = 3000 }; // MAX_CWND_INCREASE_BYTES_PER_RTT in utp_ccontrol.cpp
	double const part = (double)acked / round_trip;
	return BYTES_PER_ROUND_TRIP * part * ((double)target_us - delay_us) / target_us;
}

static int field(const char *line, const char *name)
{
	const char *p = strstr(line, name);
	return p ? (int)strtol(p + strlen(name), NULL, 10) : -1;
}

struct test_mtu test_parse_mtu(const char *line)
{
	struct test_mtu const m = { 1, field(line, "floor:"), field(line, "ceiling:"), field(line, "current:") };
	return m;
}

struct test_mtu test_last_mtu(const char *tag)
{
	struct test_mtu m = { 0, -1, -1, -1 };
	char prefix[32];
	(void)snprintf(prefix, sizeof prefix, "MTU [%s]", tag);
	size_t const first = mtu_line_count > 32 ? mtu_line_count - 32 : 0;
	for (size_t i = mtu_line_count; i-- > first;) {
		const char *line = mtu_lines[i % 32];
		if (strncmp(line, prefix, strlen(prefix)) == 0) return test_parse_mtu(line);
	}
	return m;
}

void test_expect(int ok, const char *format, ...)
{
	va_list args;
	va_start(args, format);
	printf("%s ", ok ? "ok  " : "FAIL");
	vprintf(format, args);
	printf("\n");
	va_end(args);
	if (!ok) failures++;
}

void test_expect_mtu(const char *what, const struct test_peer *peer, const char *tag,
	int floor, int ceiling, int current)
{
	struct test_mtu const m = test_last_mtu(tag);
	int const ok = m.seen && m.floor <= m.ceiling
		&& (floor < 0 || m.floor == floor)
		&& (ceiling < 0 || m.ceiling == ceiling)
		&& (current < 0 || m.current == current);
	test_expect(ok, "%s %s: [%s] floor:%d ceiling:%d current:%d (want %d %d %d)",
		what, peer->name, tag, m.floor, m.ceiling, m.current, floor, ceiling, current);
}

void test_expect_search_delayed(struct test_conn *c, const char *what)
{
	size_t const before = test_udp_mtu_calls;
	test_now_ms += 12 * 60 * 1000;
	(void)utp_write(c->s, test_data, sizeof test_data);
	size_t const early = test_udp_mtu_calls - before;
	(void)test_ack_old_packets(c);
	test_now_ms += 19 * 60 * 1000;
	(void)utp_write(c->s, test_data, sizeof test_data);
	test_expect(early == 0 && test_udp_mtu_calls == before + 1,
		"%s %s: %zu searches at 12 min, %zu by 31 min", what, c->peer->name,
		early, test_udp_mtu_calls - before);
}

int test_result(void)
{
	return failures ? 1 : 0;
}

int test_family_floor(const struct test_peer *peer)
{
	for (int i = 0; i < TEST_FAMILIES; i++)
		if (test_families[i].peer == peer) return test_families[i].floor;
	abort();
}

size_t test_initial_packets(const struct test_peer *peer)
{
	return peer == &test_ipv6 ? 3 : 4;
}

int test_each_family(void (*checks)(const struct test_peer *peer))
{
	for (int i = 0; i < TEST_FAMILIES; i++) checks(test_families[i].peer);
	return test_result();
}

const char *test_last_icmp(void) { return icmp_line; }
