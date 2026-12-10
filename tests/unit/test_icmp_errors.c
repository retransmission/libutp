/*
 * utp_process_icmp(): "too big" goes to the MTU search, port and protocol
 * unreachable for a packet in flight reset the connection (hard), and
 * every other report leaves it alone (soft). IPv4 and v4-mapped peers use
 * ICMPv4 numbers, IPv6 peers ICMPv6.
 */
#include "utp_test.h"

#include <string.h>

struct icmp_report {
	uint8 type, code;
};

static int is_v4(const struct test_peer *peer) { return peer != &test_ipv6; }

static int report(utp_context *ctx, const struct test_peer *peer, const byte *pkt,
	struct icmp_report r, uint32 mtu)
{
	return utp_process_icmp(ctx, pkt, TEST_HEADER, (const struct sockaddr *)&peer->ss,
		peer->len, r.type, r.code, mtu);
}

// A hard report through either entry point.
typedef int (*hard_report_fn)(utp_context *ctx, const struct test_peer *peer, const byte *pkt);

static struct icmp_report port_unreachable(const struct test_peer *peer)
{
	struct icmp_report const v4 = { 3, 3 }, v6 = { 1, 4 };
	return is_v4(peer) ? v4 : v6;
}

static int new_api(utp_context *ctx, const struct test_peer *peer, const byte *pkt)
{
	return report(ctx, peer, pkt, port_unreachable(peer), 0);
}

static int old_api(utp_context *ctx, const struct test_peer *peer, const byte *pkt)
{
	return utp_process_icmp_error(ctx, pkt, TEST_HEADER, (const struct sockaddr *)&peer->ss, peer->len);
}

static struct icmp_report too_big(const struct test_peer *peer)
{
	struct icmp_report const v4 = { 3, 4 }, v6 = { 2, 0 };
	return is_v4(peer) ? v4 : v6;
}

// A context with a socket connecting to `peer`; its SYN's header goes to `syn`.
static utp_context *connecting(const struct test_peer *peer, byte *syn)
{
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	test_connect(ctx, peer);
	memcpy(syn, test_sent, TEST_HEADER);
	return ctx;
}

// Send one byte on the open connection; its DATA header, unacked, goes to `pkt`.
static void in_flight(struct test_conn *c, byte *pkt)
{
	test_expect(utp_write(c->s, test_data, 1) == 1, "%s: one byte written", c->peer->name);
	test_expect(test_type_of(test_sent) == TEST_ST_DATA, "%s: a DATA packet went out", c->peer->name);
	memcpy(pkt, test_sent, TEST_HEADER);
}

// A DATA packet from the peer is read: the connection is still open.
static int still_reads(struct test_conn *c)
{
	struct test_pkt p = test_conn_pkt(c, TEST_ST_DATA, c->peer_seq++);
	p.data = (const byte *)"x";
	p.len = 1;
	size_t const before = test_read_len;
	test_receive_pkt(c->ctx, c->peer, &p);
	return test_read_len == before + 1;
}

static void check_hard_while_connecting(const struct test_peer *peer, struct icmp_report r)
{
	byte syn[TEST_HEADER];
	utp_context *ctx = connecting(peer, syn);
	test_expect(report(ctx, peer, syn, r, 0) == 1, "hard %s %u/%u connecting: recognised",
		peer->name, r.type, r.code);
	test_expect(test_error == UTP_ECONNREFUSED, "hard %s %u/%u connecting: error %d, want ECONNREFUSED",
		peer->name, r.type, r.code, test_error);
	utp_destroy(ctx);
}

static void check_hard_when_open(const struct test_peer *peer, struct icmp_report r)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	byte pkt[TEST_HEADER];
	in_flight(&c, pkt);
	test_expect(report(c.ctx, peer, pkt, r, 0) == 1, "hard %s %u/%u open: recognised",
		peer->name, r.type, r.code);
	test_expect(test_error == UTP_ECONNRESET, "hard %s %u/%u open: error %d, want ECONNRESET",
		peer->name, r.type, r.code, test_error);
	utp_destroy(c.ctx);
}

static void check_hard(const struct test_peer *peer)
{
	// IPv4 protocol unreachable; ICMPv6 parameter problem, unrecognized next header
	struct icmp_report const v4_protocol = { 3, 2 }, v6_protocol = { 4, 1 };
	struct icmp_report const protocol = is_v4(peer) ? v4_protocol : v6_protocol;
	check_hard_while_connecting(peer, port_unreachable(peer));
	check_hard_when_open(peer, port_unreachable(peer));
	check_hard_while_connecting(peer, protocol);
	check_hard_when_open(peer, protocol);
}

// A connection that only receives sends only ACKs. A report on one of them
// still ends it: it carries the next seq_nr, not one in flight.
static void check_hard_on_ack(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	still_reads(&c);
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_type_of(test_sent) == TEST_ST_STATE, "hard on ACK %s: an ACK went out", peer->name);
	byte ack[TEST_HEADER];
	memcpy(ack, test_sent, sizeof ack);
	new_api(c.ctx, peer, ack);
	test_expect(test_error == UTP_ECONNRESET, "hard on ACK %s: error %d, want ECONNRESET", peer->name,
		test_error);
	utp_destroy(c.ctx);
}

// A late report on a packet the peer has acked, such as the SYN, is soft
// (RFC 5927 4.1): it may come from a NAT that has opened since.
static void check_stale(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	test_expect(new_api(c.ctx, peer, c.syn) == 1, "stale %s: recognised", peer->name);
	test_expect(test_error == -1, "stale %s: error %d, want none", peer->name, test_error);
	test_expect(still_reads(&c), "stale %s: data is still read", peer->name);
	utp_destroy(c.ctx);
}

static void check_soft_report(const struct test_peer *peer, struct icmp_report r)
{
	byte syn[TEST_HEADER];
	utp_context *ctx = connecting(peer, syn);
	test_expect(report(ctx, peer, syn, r, 0) == 1, "soft %s %u/%u connecting: recognised",
		peer->name, r.type, r.code);
	test_expect(test_error == -1, "soft %s %u/%u connecting: error %d, want none",
		peer->name, r.type, r.code, test_error);
	struct test_pkt const syn_ack = test_pkt(TEST_ST_STATE, test_conn_id_of(syn), 100, test_seq_of(syn));
	test_receive_pkt(ctx, peer, &syn_ack);
	test_expect(test_on_connect == 1, "soft %s %u/%u connecting: the SYN-ACK still connects",
		peer->name, r.type, r.code);
	utp_destroy(ctx);

	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	byte pkt[TEST_HEADER];
	in_flight(&c, pkt);
	test_expect(report(c.ctx, peer, pkt, r, 0) == 1, "soft %s %u/%u open: recognised",
		peer->name, r.type, r.code);
	test_expect(test_error == -1, "soft %s %u/%u open: error %d, want none",
		peer->name, r.type, r.code, test_error);
	test_expect(still_reads(&c), "soft %s %u/%u open: data is still read", peer->name, r.type, r.code);
	utp_destroy(c.ctx);
}

static void check_soft(const struct test_peer *peer)
{
	// host and net unreachable, administratively prohibited, time exceeded
	static const struct icmp_report v4[] = { { 3, 0 }, { 3, 1 }, { 3, 9 }, { 3, 10 }, { 3, 13 }, { 11, 0 } };
	static const struct icmp_report v6[] = { { 1, 0 }, { 1, 1 }, { 1, 3 }, { 3, 0 }, { 4, 0 } };
	const struct icmp_report *list = is_v4(peer) ? v4 : v6;
	size_t const n = is_v4(peer) ? sizeof v4 / sizeof v4[0] : sizeof v6 / sizeof v6[0];
	for (size_t i = 0; i < n; i++)
		check_soft_report(peer, list[i]);
}

// "Too big" with next-hop MTU `mtu` through utp_process_icmp() on an open
// connection, with UTP_ICMP_SOFT set to `soft`, logs what
// utp_process_icmp_fragmentation() logs for `want_mtu`.
static void check_too_big(const struct test_peer *peer, int soft, uint32 mtu, uint16 want_mtu)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	utp_setsockopt(c.s, UTP_ICMP_SOFT, soft);
	test_expect(report(c.ctx, peer, c.syn, too_big(peer), mtu) == 1, "too big %s soft %d mtu %u: recognised",
		peer->name, soft, (unsigned)mtu);
	test_expect(test_error == -1, "too big %s soft %d mtu %u: error %d, want none", peer->name, soft,
		(unsigned)mtu, test_error);
	struct test_mtu const got = test_last_mtu("ICMP");
	utp_destroy(c.ctx);

	c = test_connected(peer, 1452, 0, 1000);
	utp_process_icmp_fragmentation(c.ctx, c.syn, TEST_HEADER, (const struct sockaddr *)&peer->ss,
		peer->len, want_mtu);
	struct test_mtu const want = test_last_mtu("ICMP");
	utp_destroy(c.ctx);
	test_expect(got.seen && got.floor == want.floor && got.ceiling == want.ceiling
		&& got.current == want.current,
		"too big %s soft %d mtu %u: MTU [ICMP] %d/%d/%d, want %d/%d/%d as utp_process_icmp_fragmentation(%u)",
		peer->name, soft, (unsigned)mtu, got.floor, got.ceiling, got.current, want.floor, want.ceiling,
		want.current, (unsigned)want_mtu);
}

static void check_not_utp(const struct test_peer *peer)
{
	byte pkt[TEST_HEADER];
	utp_context *ctx = connecting(peer, pkt);
	const struct sockaddr *to = (const struct sockaddr *)&peer->ss;
	struct icmp_report const r = port_unreachable(peer);
	test_expect(utp_process_icmp(ctx, pkt, TEST_HEADER - 1, to, peer->len, r.type, r.code, 0) == 0,
		"not uTP %s: a 19-byte payload is ignored", peer->name);
	pkt[2] ^= 0x55;
	test_expect(new_api(ctx, peer, pkt) == 0, "not uTP %s: an unknown connection id is ignored",
		peer->name);
	test_expect(test_error == -1, "not uTP %s: error %d, want none", peer->name, test_error);
	utp_destroy(ctx);
}

// With UTP_ICMP_SOFT, port unreachable leaves the connection alone.
static void check_soft_option(const struct test_peer *peer)
{
	byte syn[TEST_HEADER];
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	utp_socket *soft = test_connect(ctx, peer);
	memcpy(syn, test_sent, sizeof syn);
	test_expect(utp_setsockopt(soft, UTP_ICMP_SOFT, 1) == 0, "soft option %s: set", peer->name);
	test_expect(utp_getsockopt(soft, UTP_ICMP_SOFT) == 1, "soft option %s: read back", peer->name);
	test_expect(new_api(ctx, peer, syn) == 1, "soft option %s: recognised", peer->name);
	test_expect(test_error == -1, "soft option %s: error %d, want none", peer->name, test_error);

	// a second socket, to another port, without the option
	struct test_peer const other = test_other_port(peer);
	utp_socket *hard = test_connect(ctx, &other);
	test_expect(utp_getsockopt(hard, UTP_ICMP_SOFT) == 0, "soft option %s: off by default", peer->name);
	memcpy(syn, test_sent, sizeof syn);
	report(ctx, &other, syn, port_unreachable(peer), 0);
	test_expect(test_error == UTP_ECONNREFUSED, "soft option %s: the other socket gets %d, want ECONNREFUSED",
		peer->name, test_error);
	utp_destroy(ctx);
}

// utp_process_icmp_error() still resets on any report.
static void check_old_api(const struct test_peer *peer)
{
	byte syn[TEST_HEADER];
	utp_context *ctx = connecting(peer, syn);
	test_expect(old_api(ctx, peer, syn) == 1, "old API %s: recognised", peer->name);
	test_expect(test_error == UTP_ECONNREFUSED, "old API %s: error %d, want ECONNREFUSED", peer->name,
		test_error);
	utp_destroy(ctx);
}

// A socket the user closed is freed, with no error, whatever reports come.
static void expect_freed(utp_context *ctx, const char *what, const struct test_peer *peer, const char *api)
{
	test_expect(test_error == -1, "%s %s %s: error %d, want none", what, peer->name, api, test_error);
	test_now_ms += 60 * 1000;
	utp_check_timeouts(ctx);
	test_expect(test_on_destroying == 1, "%s %s %s: freed %d times, want 1", what, peer->name, api,
		test_on_destroying);
}

// A peer that goes away often sends several reports. One after the socket
// is reset and closed must not bring it back.
static void check_hard_after_close(const struct test_peer *peer, hard_report_fn hard, const char *api)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	byte pkt[TEST_HEADER];
	in_flight(&c, pkt);
	hard(c.ctx, peer, pkt);
	utp_close(c.s);
	test_error = -1;
	test_expect(hard(c.ctx, peer, pkt) == 1, "hard after close %s %s: recognised", peer->name, api);
	expect_freed(c.ctx, "hard after close", peer, api);
	utp_destroy(c.ctx);
}

// Closed while connecting (CS_DESTROY_DELAY), then port unreachable.
static void check_close_while_connecting(const struct test_peer *peer, hard_report_fn hard, const char *api)
{
	byte syn[TEST_HEADER];
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	utp_socket *s = test_connect(ctx, peer);
	memcpy(syn, test_sent, sizeof syn);
	utp_close(s);
	test_expect(hard(ctx, peer, syn) == 1, "close while connecting %s %s: recognised", peer->name, api);
	expect_freed(ctx, "close while connecting", peer, api);
	utp_destroy(ctx);
}

// Closed with data in flight (CS_FIN_SENT), then port unreachable.
static void check_close_with_data(const struct test_peer *peer, hard_report_fn hard, const char *api)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	byte pkt[TEST_HEADER];
	in_flight(&c, pkt);
	utp_close(c.s);
	test_expect(hard(c.ctx, peer, pkt) == 1, "close with data %s %s: recognised", peer->name, api);
	expect_freed(c.ctx, "close with data", peer, api);
	utp_destroy(c.ctx);
}

static void check_closed(const struct test_peer *peer)
{
	check_hard_after_close(peer, new_api, "new");
	check_hard_after_close(peer, old_api, "old");
	check_close_while_connecting(peer, new_api, "new");
	check_close_while_connecting(peer, old_api, "old");
	check_close_with_data(peer, new_api, "new");
	check_close_with_data(peer, old_api, "old");
}

static void checks(const struct test_peer *peer)
{
	check_hard(peer);
	check_hard_on_ack(peer);
	check_stale(peer);
	check_closed(peer);
	check_soft(peer);
	check_too_big(peer, 0, 1420, 1420);
	check_too_big(peer, 1, 1420, 1420);
	// an IPv6 jumbogram path; ee_info is 32 bits
	check_too_big(peer, 0, 66816, 0xffff);
	check_not_utp(peer);
	check_soft_option(peer);
	check_old_api(peer);
}

int main(void)
{
	return test_each_family(checks);
}
