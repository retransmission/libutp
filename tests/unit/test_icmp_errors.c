/*
 * utp_process_icmp(): "too big" goes to the MTU search, port and protocol
 * unreachable for a packet in flight reset the connection (hard), and
 * every other report leaves it alone (soft). IPv4 and v4-mapped peers use
 * ICMPv4 numbers, IPv6 peers ICMPv6.
 */
#include "utp_test.h"

#include <string.h>

struct icmp_report {
	uint8_t type, code;
};

// IPv4, or IPv6 with a v4-mapped address (::ffff:a.b.c.d)
static int is_v4(const struct test_peer *peer)
{
	if (peer->ss.ss_family != AF_INET6) return 1;
	static const uint8_t mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
	return memcmp(&((const struct sockaddr_in6 *)&peer->ss)->sin6_addr, mapped, sizeof mapped) == 0;
}

// The report a host makes of ICMP `r` quoting `len` bytes of `pkt`; a
// v4-mapped peer is reached over IPv4, so ICMPv4 reports on it.
static utp_icmp_report make_report(const struct test_peer *peer, const uint8_t *pkt, size_t len,
	struct icmp_report r, uint32_t mtu)
{
	utp_icmp_report const report = { pkt, len, (const struct sockaddr *)&peer->ss, peer->len, NULL, 0,
		is_v4(peer) ? 0u : UTP_ICMP_V6, r.type, r.code, mtu };
	return report;
}

static int report(utp_context *ctx, const struct test_peer *peer, const uint8_t *pkt,
	struct icmp_report r, uint32_t mtu)
{
	utp_icmp_report const report = make_report(peer, pkt, TEST_HEADER, r, mtu);
	return utp_process_icmp(ctx, &report);
}

// A hard report through either entry point.
typedef int (*hard_report_fn)(utp_context *ctx, const struct test_peer *peer, const uint8_t *pkt);

static struct icmp_report port_unreachable(const struct test_peer *peer)
{
	struct icmp_report const v4 = { 3, 3 }, v6 = { 1, 4 };
	return is_v4(peer) ? v4 : v6;
}

static int new_api(utp_context *ctx, const struct test_peer *peer, const uint8_t *pkt)
{
	return report(ctx, peer, pkt, port_unreachable(peer), 0);
}

static int old_api(utp_context *ctx, const struct test_peer *peer, const uint8_t *pkt)
{
	return utp_process_icmp_error(ctx, pkt, TEST_HEADER, (const struct sockaddr *)&peer->ss, peer->len);
}

static struct icmp_report too_big(const struct test_peer *peer)
{
	struct icmp_report const v4 = { 3, 4 }, v6 = { 2, 0 };
	return is_v4(peer) ? v4 : v6;
}

// A context with a socket connecting to `peer`; its SYN's header goes to `syn`.
static utp_context *connecting(const struct test_peer *peer, uint8_t *syn)
{
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	test_connect(ctx, peer);
	memcpy(syn, test_sent, TEST_HEADER);
	return ctx;
}

// Send one byte on the open connection; its DATA header, unacked, goes to `pkt` if non-NULL.
static void in_flight(struct test_conn *c, uint8_t *pkt)
{
	test_expect(utp_write(c->s, test_data, 1) == 1, "%s: one byte written", c->peer->name);
	test_expect(test_type_of(test_sent) == TEST_ST_DATA, "%s: a DATA packet went out", c->peer->name);
	if (pkt) memcpy(pkt, test_sent, TEST_HEADER);
}

// A DATA packet from the peer is read: the connection is still open.
static int still_reads(struct test_conn *c)
{
	struct test_pkt p = test_conn_pkt(c, TEST_ST_DATA, c->peer_seq++);
	p.data = (const uint8_t *)"x";
	p.len = 1;
	size_t const before = test_read_len;
	test_receive_pkt(c->ctx, c->peer, &p);
	return test_read_len == before + 1;
}

static void check_hard_while_connecting(const struct test_peer *peer, struct icmp_report r)
{
	uint8_t syn[TEST_HEADER];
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
	uint8_t pkt[TEST_HEADER];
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
	uint8_t ack[TEST_HEADER];
	memcpy(ack, test_sent, sizeof ack);
	new_api(c.ctx, peer, ack);
	test_expect(test_error == UTP_ECONNRESET, "hard on ACK %s: error %d, want ECONNRESET", peer->name,
		test_error);
	utp_destroy(c.ctx);
}

// A connection with a window of 0, a write that waits, and a report `r` on each
// packet of the window probe.
static struct test_conn window_probe_reported(const struct test_peer *peer, struct icmp_report r)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	(void)utp_write(c.s, test_data, 1);
	test_peer_window = 0;
	test_conn_ack(&c, test_seq_of(test_sent));
	test_expect(utp_write(c.s, test_data, 1) == 0, "window probe %s: a write waits", peer->name);
	size_t const first = test_sent_count;
	test_now_ms += 250;
	utp_check_timeouts(c.ctx);
	size_t const end = test_sent_count;
	test_expect(end > first, "window probe %s: it goes out", peer->name);
	for (size_t i = first; i < end; i++) report(c.ctx, peer, test_sent_nth(i)->head, r, 0);
	return c;
}

// The peer's port closes while its window is 0: the reports on a window probe
// end the connection.
static void check_hard_on_window_probe(const struct test_peer *peer)
{
	struct test_conn c = window_probe_reported(peer, port_unreachable(peer));
	test_expect(test_error == UTP_ECONNRESET, "hard on window probe %s: error %d, want ECONNRESET",
		peer->name, test_error);
	utp_destroy(c.ctx);
}

// A receiving connection; its first ACK, two behind the latest, goes to `ack`.
static struct test_conn older_ack(const struct test_peer *peer, uint8_t *ack)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	still_reads(&c);
	utp_issue_deferred_acks(c.ctx);
	memcpy(ack, test_sent, TEST_HEADER);
	for (int i = 0; i < 2; i++) {
		still_reads(&c);
		utp_issue_deferred_acks(c.ctx);
	}
	return c;
}

// An older ACK of a receiving connection carries the same seq_nr as the
// latest: a late report on it is soft.
static void check_stale_ack(const struct test_peer *peer)
{
	uint8_t ack[TEST_HEADER];
	struct test_conn c = older_ack(peer, ack);
	test_expect(new_api(c.ctx, peer, ack) == 1, "stale ACK %s: recognised", peer->name);
	test_expect(test_error == -1, "stale ACK %s: error %d, want none", peer->name, test_error);
	test_expect(still_reads(&c), "stale ACK %s: data is still read", peer->name);
	utp_destroy(c.ctx);
}

// A report on an older ACK asks again with a keep-alive; a report on that ends the connection.
static void check_hard_on_older_ack(const struct test_peer *peer)
{
	uint8_t ack[TEST_HEADER];
	struct test_conn c = older_ack(peer, ack);
	uint16_t const last = test_ack_of(test_sent);
	size_t const sent = test_sent_count;
	new_api(c.ctx, peer, ack);
	test_expect(test_error == -1, "older ACK %s: error %d, want none", peer->name, test_error);
	test_expect(test_sent_count == sent + 1 && test_type_of(test_sent) == TEST_ST_STATE
		&& test_ack_of(test_sent) == (uint16_t)(last - 1), "older ACK %s: a keep-alive went out", peer->name);
	uint8_t keep_alive[TEST_HEADER];
	memcpy(keep_alive, test_sent, sizeof keep_alive);
	new_api(c.ctx, peer, keep_alive);
	test_expect(test_error == UTP_ECONNRESET, "older ACK %s: error %d on the keep-alive, want ECONNRESET",
		peer->name, test_error);
	utp_destroy(c.ctx);
}

// A report on an older ACK while an ACK is due sends the due ACK, not a
// keep-alive; a report on that ends the connection.
static void check_hard_on_older_ack_with_ack_due(const struct test_peer *peer)
{
	uint8_t ack[TEST_HEADER];
	struct test_conn c = older_ack(peer, ack);
	uint16_t const last = test_ack_of(test_sent);
	still_reads(&c);
	size_t const sent = test_sent_count;
	new_api(c.ctx, peer, ack);
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_sent_count == sent + 1 && test_type_of(test_sent) == TEST_ST_STATE
		&& test_ack_of(test_sent) == (uint16_t)(last + 1), "ACK due %s: ack_nr %u, want %u", peer->name,
		test_ack_of(test_sent), (uint16_t)(last + 1));
	uint8_t due[TEST_HEADER];
	memcpy(due, test_sent, sizeof due);
	new_api(c.ctx, peer, due);
	test_expect(test_error == UTP_ECONNRESET, "ACK due %s: error %d on the ACK, want ECONNRESET",
		peer->name, test_error);
	utp_destroy(c.ctx);
}

// The report can be the first event after an idle gap: the next keep-alive
// is due 29 s after the one that asks, not after the last packet before the gap.
static void check_hard_on_older_ack_after_idle(const struct test_peer *peer)
{
	uint8_t ack[TEST_HEADER];
	struct test_conn c = older_ack(peer, ack);
	size_t const sent = test_sent_count;
	test_now_ms += 20000;
	new_api(c.ctx, peer, ack);
	test_expect(test_sent_count == sent + 1, "older ACK after idle %s: a keep-alive went out", peer->name);
	test_now_ms += 10000;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == sent + 1, "older ACK after idle %s: no second keep-alive after 10 s",
		peer->name);
	utp_destroy(c.ctx);
}

// A connection the peer has closed (CS_GOT_FIN), its FIN acked.
static struct test_conn fin_acked(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	struct test_pkt const fin = test_conn_pkt(&c, TEST_ST_FIN, c.peer_seq++);
	test_receive_pkt(c.ctx, peer, &fin);
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_type_of(test_sent) == TEST_ST_STATE, "after FIN %s: the FIN is acked", peer->name);
	return c;
}

// The peer closed (CS_GOT_FIN) and nothing of ours is in flight: a report on
// our last ACK ends the connection without an error, as a timeout does.
static void check_hard_after_fin(const struct test_peer *peer)
{
	struct test_conn c = fin_acked(peer);
	uint8_t ack[TEST_HEADER];
	memcpy(ack, test_sent, sizeof ack);
	test_expect(new_api(c.ctx, peer, ack) == 1, "hard after FIN %s: recognised", peer->name);
	test_expect(test_error == -1, "hard after FIN %s: error %d, want none", peer->name, test_error);
	// Ended (CS_RESET): close destroys at the next tick instead of waiting 4 s in CS_DESTROY_DELAY.
	utp_close(c.s);
	test_now_ms += 100;
	utp_check_timeouts(c.ctx);
	test_expect(test_on_destroying == 1, "hard after FIN %s: destroyed at once on close",
		peer->name);
	utp_destroy(c.ctx);
}

// The peer closed (CS_GOT_FIN) and then sends a RESET, as when an ACK of its
// FIN arrives after it is gone. That is an error only with DATA in flight,
// which may be lost.
static void check_reset_after_fin(const struct test_peer *peer, int data_in_flight)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	if (data_in_flight) in_flight(&c, NULL);
	test_send_str(&c, TEST_ST_FIN, c.peer_seq++, NULL);
	test_expect(test_on_eof == 1, "reset after FIN %s, data in flight %d: EOF",
		peer->name, data_in_flight);
	struct test_pkt const rst = test_conn_pkt(&c, TEST_ST_RESET, c.peer_seq);
	test_receive_pkt(c.ctx, peer, &rst);
	int const want = data_in_flight ? UTP_ECONNRESET : -1;
	test_expect(test_error == want, "reset after FIN %s, data in flight %d: err %d, want %d",
		peer->name, data_in_flight, test_error, want);
	// Ended (CS_RESET): close destroys at the next tick instead of waiting 4 s in CS_DESTROY_DELAY.
	utp_close(c.s);
	test_now_ms += 100;
	utp_check_timeouts(c.ctx);
	test_expect(test_on_destroying == 1, "reset after FIN %s, data %d: destroyed on close",
		peer->name, data_in_flight);
	utp_destroy(c.ctx);
}

// A late report on a packet the peer has acked, such as the SYN, is soft
// (RFC 5927 4.1): it may come from a NAT that has opened since.
static void check_stale(const struct test_peer *peer, hard_report_fn hard, const char *api)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	test_expect(hard(c.ctx, peer, c.syn) == 1, "stale %s %s: recognised", peer->name, api);
	test_expect(test_error == -1, "stale %s %s: error %d, want none", peer->name, api, test_error);
	test_expect(still_reads(&c), "stale %s %s: data is still read", peer->name, api);
	utp_destroy(c.ctx);
}

// Fill a flight of at least two packets and selectively ACK the second while
// leaving the first unacked; copies their headers to `unacked` (if non-NULL)
// and `sacked`.
static struct test_conn sacked_flight(const struct test_peer *peer, const char *what,
	uint8_t *unacked, uint8_t *sacked)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	size_t const before = test_sent_count;
	uint16_t first;
	test_expect(test_conn_fill(&c, &first) >= 2, "%s %s: two packets go out", what, peer->name);
	if (unacked) memcpy(unacked, test_sent_nth(before)->head, TEST_HEADER);
	memcpy(sacked, test_sent_nth(before + 1)->head, TEST_HEADER);
	uint16_t const ack = (uint16_t)(first - 1);
	test_conn_sack(&c, ack, test_sack_bit(ack, (uint16_t)(first + 1)));
	return c;
}

// A report about a packet not in flight is recognised, does not change MTU
// (under utp_process_icmp()), and does not raise an error.
static void expect_icmp_ignored(utp_context *ctx, const struct test_peer *peer, const uint8_t *pkt,
	hard_report_fn hard, const char *what, const char *api)
{
	if (hard == new_api) {
		test_expect(report(ctx, peer, pkt, too_big(peer), 1300) == 1,
			"%s %s %s: too big recognised", what, peer->name, api);
		test_expect(!test_last_mtu("ICMP").seen,
			"%s %s %s: no MTU change", what, peer->name, api);
	}
	test_expect(hard(ctx, peer, pkt) == 1, "%s %s %s: recognised", what, peer->name, api);
	test_expect(test_error == -1, "%s %s %s: error %d, want none",
		what, peer->name, api, test_error);
}

// A selective ACK acks a packet too: a report on it is late, while one on the
// unacked packet before it ends the connection.
static void check_stale_sacked(const struct test_peer *peer, hard_report_fn hard, const char *api)
{
	uint8_t unacked[TEST_HEADER], sacked[TEST_HEADER];
	struct test_conn c = sacked_flight(peer, "SACKed", unacked, sacked);
	expect_icmp_ignored(c.ctx, peer, sacked, hard, "SACKed", api);
	test_expect(still_reads(&c), "SACKed %s %s: data is still read", peer->name, api);
	hard(c.ctx, peer, unacked);
	test_expect(test_error == UTP_ECONNRESET,
		"SACKed %s %s: error %d on the unacked packet, want ECONNRESET",
		peer->name, api, test_error);
	utp_destroy(c.ctx);
}

// A selectively ACKed ST_FIN (behind a lost ST_DATA) is no longer in flight.
static void check_stale_sacked_fin(const struct test_peer *peer, hard_report_fn hard,
	const char *api)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	utp_setsockopt(c.s, UTP_NODELAY, 1);
	uint8_t data[TEST_HEADER], fin[TEST_HEADER];
	in_flight(&c, data);
	uint16_t const data_seq = test_seq_of(data);
	utp_close(c.s);
	test_expect(test_type_of(test_sent) == TEST_ST_FIN, "SACKed FIN %s %s: FIN went out",
		peer->name, api);
	memcpy(fin, test_sent, sizeof fin);
	uint16_t const fin_seq = test_seq_of(fin);
	test_conn_sack(&c, (uint16_t)(data_seq - 1), test_sack_bit((uint16_t)(data_seq - 1), fin_seq));
	expect_icmp_ignored(c.ctx, peer, fin, hard, "SACKed FIN", api);
	hard(c.ctx, peer, data);
	test_expect(test_error == UTP_ECONNRESET,
		"SACKed FIN %s %s: error %d on unacked DATA, want ECONNRESET",
		peer->name, api, test_error);
	utp_destroy(c.ctx);
}

// A selectively ACKed MTU probe (behind a lost packet) raised mtu.floor; a late
// "too big" or hard report quoting it is ignored and leaves mtu.floor alone.
static void check_stale_sacked_probe(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	uint16_t first;
	size_t const n = test_conn_fill(&c, &first);
	test_expect(n >= 3 && test_dontfrag_count == 0,
		"SACKed probe %s: initial flight %zu without probe (%zu)",
		peer->name, n, test_dontfrag_count);
	// SACK everything after `first` so max_window grows enough to emit an MTU probe
	// while `first` stays unacked (keeping the probe inside cur_window_packets).
	uint32_t sack = 0;
	for (size_t i = 1; i < n; i++)
		sack |= test_sack_bit((uint16_t)(first - 1), (uint16_t)(first + i));
	test_now_ms += 10;
	test_conn_sack(&c, (uint16_t)(first - 1), sack);
	(void)utp_write(c.s, test_data, sizeof test_data);
	test_expect(test_dontfrag_count == 1, "SACKed probe %s: probe went out (%zu)",
		peer->name, test_dontfrag_count);
	uint8_t probe[TEST_HEADER];
	memcpy(probe, test_dontfrag, sizeof probe);
	uint16_t const probe_seq = test_seq_of(probe);
	test_now_ms += 10;
	test_conn_sack(&c, (uint16_t)(first - 1), test_sack_bit((uint16_t)(first - 1), probe_seq));
	struct test_mtu const acked = test_last_mtu("ACK");
	test_expect(acked.seen && acked.floor >= 0 && (size_t)acked.floor == test_dontfrag_len,
		"SACKed probe %s: SACK raised floor to %d (want %zu)",
		peer->name, acked.floor, test_dontfrag_len);

	expect_icmp_ignored(c.ctx, peer, probe, new_api, "SACKed probe", "new");
	test_expect(utp_get_stats(c.s)->mtu_guess == test_dontfrag_len,
		"SACKed probe %s: mtu_guess stayed %u (want %zu)",
		peer->name, utp_get_stats(c.s)->mtu_guess, test_dontfrag_len);
	utp_destroy(c.ctx);
}

// A queued packet that has never been sent (transmissions == 0, held by Nagle)
// is not in flight: ICMP quoting its seq_nr is ignored.
static void check_unsent_packet(const struct test_peer *peer, hard_report_fn hard, const char *api)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	uint8_t sent_hdr[TEST_HEADER];
	in_flight(&c, sent_hdr);
	size_t const before = test_sent_count;
	test_expect(utp_write(c.s, test_data, 1) == 1 && test_sent_count == before,
		"unsent %s %s: second short write held by Nagle", peer->name, api);

	// Build a quoted header matching the queued (unsent) packet's seq_nr.
	uint8_t unsent[TEST_HEADER];
	struct test_pkt const p = test_pkt(TEST_ST_DATA, test_conn_id_of(sent_hdr),
		(uint16_t)(test_seq_of(sent_hdr) + 1), 0);
	test_put_header(unsent, &p, 0);
	expect_icmp_ignored(c.ctx, peer, unsent, hard, "unsent", api);
	test_expect(still_reads(&c), "unsent %s %s: data is still read", peer->name, api);
	utp_destroy(c.ctx);
}

// An ICMP report whose quoted packet type or connection id does not match what
// libutp sent is ignored (and a spoofed ST_STATE on conn_id_recv sends no keep-alive).
static void check_mismatched_header(const struct test_peer *peer, hard_report_fn hard,
	const char *api)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	uint8_t data[TEST_HEADER];
	in_flight(&c, data);
	uint16_t const data_seq = test_seq_of(data);
	uint16_t const send_id = test_conn_id_of(data);

	// ST_DATA carrying conn_id_recv (libutp sends DATA on conn_id_send)
	uint8_t bad_data[TEST_HEADER];
	struct test_pkt const pd = test_pkt(TEST_ST_DATA, c.conn_id, data_seq, 0);
	test_put_header(bad_data, &pd, 0);
	expect_icmp_ignored(c.ctx, peer, bad_data, hard, "mismatch DATA connid", api);

	// ST_FIN carrying conn_id_send at an in-flight ST_DATA's seq_nr (type-only mismatch)
	uint8_t bad_fin[TEST_HEADER];
	struct test_pkt const pf = test_pkt(TEST_ST_FIN, send_id, data_seq, 0);
	test_put_header(bad_fin, &pf, 0);
	expect_icmp_ignored(c.ctx, peer, bad_fin, hard, "mismatch FIN type", api);

	// ST_SYN reusing an in-flight ST_DATA's seq_nr (e.g. after 65,536-packet wrap)
	uint8_t bad_syn[TEST_HEADER];
	struct test_pkt const ps = test_pkt(TEST_ST_SYN, c.conn_id, data_seq, 0);
	test_put_header(bad_syn, &ps, 0);
	expect_icmp_ignored(c.ctx, peer, bad_syn, hard, "mismatch SYN type", api);

	// ST_STATE carrying conn_id_recv must neither reset nor trigger a keep-alive probe
	uint8_t bad_state[TEST_HEADER];
	struct test_pkt const pst = test_pkt(TEST_ST_STATE, c.conn_id, (uint16_t)(data_seq + 1),
		(uint16_t)(c.peer_seq - 1));
	test_put_header(bad_state, &pst, 0);
	size_t const sent_before = test_sent_count;
	expect_icmp_ignored(c.ctx, peer, bad_state, hard, "mismatch STATE connid", api);
	test_expect(test_sent_count == sent_before,
		"mismatch STATE connid %s %s: sent %zu keep-alives, want 0",
		peer->name, api, test_sent_count - sent_before);
	utp_destroy(c.ctx);
}

// An ST_STATE sent before a packet that has since been selectively ACKed is
// stale: hard reports do not end the connection, and too-big is ignored.
static void check_stale_ack_before_sack(const struct test_peer *peer, hard_report_fn hard,
	const char *api)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	utp_setsockopt(c.s, UTP_NODELAY, 1);
	uint8_t d1[TEST_HEADER];
	in_flight(&c, d1);
	uint16_t const seq1 = test_seq_of(d1);

	// Send an ACK (ST_STATE) whose seq_nr is seq1 + 1, then send DATA(seq1 + 1).
	test_send_str(&c, TEST_ST_DATA, c.peer_seq++, "a");
	test_expect(test_flush_ack(&c), "ACK before SACK %s %s: ACK sent", peer->name, api);
	uint8_t ack_hdr[TEST_HEADER];
	memcpy(ack_hdr, test_sent, sizeof ack_hdr);
	test_expect(test_seq_of(ack_hdr) == (uint16_t)(seq1 + 1),
		"ACK before SACK %s %s: ACK seq_nr %u, want %u",
		peer->name, api, test_seq_of(ack_hdr), (uint16_t)(seq1 + 1));

	uint8_t d2[TEST_HEADER];
	in_flight(&c, d2);
	uint16_t const seq2 = test_seq_of(d2);
	test_expect(seq2 == (uint16_t)(seq1 + 1), "ACK before SACK %s %s: DATA2 seq_nr %u",
		peer->name, api, seq2);

	// Peer SACKs DATA2 (leaving DATA1 unacked, without advancing conn->ack_nr).
	test_conn_sack(&c, (uint16_t)(seq1 - 1), test_sack_bit((uint16_t)(seq1 - 1), seq2));
	size_t const before = test_sent_count;
	expect_icmp_ignored(c.ctx, peer, ack_hdr, hard, "ACK before SACK", api);
	if (hard == new_api) {
		test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_STATE,
			"ACK before SACK %s %s: probes with keep-alive (%zu sent)",
			peer->name, api, test_sent_count - before);
	}
	test_expect(still_reads(&c), "ACK before SACK %s %s: data is still read", peer->name, api);
	utp_destroy(c.ctx);
}

static void check_soft_report(const struct test_peer *peer, struct icmp_report r)
{
	uint8_t syn[TEST_HEADER];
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
	uint8_t pkt[TEST_HEADER];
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
static void check_too_big(const struct test_peer *peer, int soft, uint32_t mtu, uint16_t want_mtu)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	uint8_t pkt[TEST_HEADER];
	in_flight(&c, pkt);
	utp_setsockopt(c.s, UTP_ICMP_SOFT, soft);
	test_expect(report(c.ctx, peer, pkt, too_big(peer), mtu) == 1, "too big %s soft %d mtu %u: recognised",
		peer->name, soft, (unsigned)mtu);
	test_expect(test_error == -1, "too big %s soft %d mtu %u: error %d, want none", peer->name, soft,
		(unsigned)mtu, test_error);
	struct test_mtu const got = test_last_mtu("ICMP");
	utp_destroy(c.ctx);

	c = test_connected(peer, 1452, 0, 1000);
	in_flight(&c, pkt);
	utp_process_icmp_fragmentation(c.ctx, pkt, TEST_HEADER, (const struct sockaddr *)&peer->ss,
		peer->len, want_mtu);
	struct test_mtu const want = test_last_mtu("ICMP");
	utp_destroy(c.ctx);
	test_expect(got.seen && got.floor == want.floor && got.ceiling == want.ceiling
		&& got.current == want.current,
		"too big %s soft %d mtu %u: MTU [ICMP] %d/%d/%d, want %d/%d/%d as utp_process_icmp_fragmentation(%u)",
		peer->name, soft, (unsigned)mtu, got.floor, got.ceiling, got.current, want.floor, want.ceiling,
		want.current, (unsigned)want_mtu);
}

// "Too big" quoting the acked SYN is late (RFC 5927 4.1): the MTU search
// does not act on it.
static void check_stale_too_big(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	test_expect(report(c.ctx, peer, c.syn, too_big(peer), 1300) == 1, "late too big %s: recognised", peer->name);
	test_expect(!test_last_mtu("ICMP").seen, "late too big %s: no MTU change", peer->name);
	utp_destroy(c.ctx);
}

// A jumbo next-hop MTU, above the ceiling, leaves the ceiling as it is.
static void check_jumbo_too_big(const struct test_peer *peer)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	uint8_t pkt[TEST_HEADER];
	in_flight(&c, pkt);
	report(c.ctx, peer, pkt, too_big(peer), 66816);
	test_expect_mtu("jumbo too big", peer, "ICMP", -1, 1452, -1);
	utp_destroy(c.ctx);
}

static void check_not_utp(const struct test_peer *peer)
{
	uint8_t pkt[TEST_HEADER];
	utp_context *ctx = connecting(peer, pkt);
	utp_icmp_report const short_report = make_report(peer, pkt, TEST_HEADER - 1, port_unreachable(peer), 0);
	test_expect(utp_process_icmp(ctx, &short_report) == 0,
		"not uTP %s: a 19-byte payload is ignored", peer->name);
	pkt[1] = 3;
	test_expect(new_api(ctx, peer, pkt) == 0
		&& utp_process_icmp_fragmentation(ctx, pkt, TEST_HEADER,
			(const struct sockaddr *)&peer->ss, peer->len, 576) == 0
		&& !test_last_mtu("ICMP").seen,
		"not uTP %s: an extension libutp never sends is ignored", peer->name);
	pkt[1] = 0;
	pkt[2] ^= 0x55;
	test_expect(new_api(ctx, peer, pkt) == 0, "not uTP %s: an unknown connection id is ignored",
		peer->name);
	test_expect(test_error == -1, "not uTP %s: error %d, want none", peer->name, test_error);
	utp_destroy(ctx);
}

// Whether the last ICMP log line ends with `what`.
static int logged(const char *what)
{
	const char *line = test_last_icmp();
	size_t const n = strlen(line), w = strlen(what);
	return n >= w && strcmp(line + n - w, what) == 0;
}

// With UTP_ICMP_SOFT, port unreachable leaves a connecting socket alone;
// once open, it ends the connection as without the option.
static void check_soft_option(const struct test_peer *peer)
{
	uint8_t syn[TEST_HEADER];
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	utp_socket *soft = test_connect(ctx, peer);
	memcpy(syn, test_sent, sizeof syn);
	test_expect(utp_setsockopt(soft, UTP_ICMP_SOFT, 1) == 0, "soft option %s: set", peer->name);
	test_expect(utp_getsockopt(soft, UTP_ICMP_SOFT) == 1, "soft option %s: read back", peer->name);
	test_expect(new_api(ctx, peer, syn) == 1, "soft option %s: recognised", peer->name);
	test_expect(test_error == -1, "soft option %s: error %d, want none", peer->name, test_error);
	test_expect(logged(": hard, ignored (UTP_ICMP_SOFT)"), "soft option %s: logged \"%s\"",
		peer->name, test_last_icmp());

	// a second socket, to another port, without the option
	struct test_peer const other = test_other_port(peer);
	utp_socket *hard = test_connect(ctx, &other);
	test_expect(utp_getsockopt(hard, UTP_ICMP_SOFT) == 0, "soft option %s: off by default", peer->name);
	memcpy(syn, test_sent, sizeof syn);
	new_api(ctx, &other, syn);
	test_expect(test_error == UTP_ECONNREFUSED, "soft option %s: the other socket gets %d, want ECONNREFUSED",
		peer->name, test_error);
	test_expect(logged(": hard, ends the connection"), "soft option %s: logged \"%s\"", peer->name,
		test_last_icmp());
	utp_destroy(ctx);

	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	utp_setsockopt(c.s, UTP_ICMP_SOFT, 1);
	uint8_t pkt[TEST_HEADER];
	in_flight(&c, pkt);
	new_api(c.ctx, peer, pkt);
	test_expect(test_error == UTP_ECONNRESET, "soft option %s open: error %d, want ECONNRESET", peer->name,
		test_error);
	test_expect(logged(": hard, ends the connection"), "soft option %s open: logged \"%s\"",
		peer->name, test_last_icmp());
	utp_destroy(c.ctx);
}

// The sender of a report: the peer's own address with port 0, with `other`
// 1 a router on the path, with 2 none the host knows (AF_UNSPEC).
static struct sockaddr_storage offender_of(const struct test_peer *peer, int other)
{
	struct sockaddr_storage offender = peer->ss;
	if (offender.ss_family == AF_INET) {
		struct sockaddr_in *sin = (struct sockaddr_in *)&offender;
		sin->sin_port = 0;
		if (other == 1) sin->sin_addr.s_addr ^= htonl(1);
	} else {
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&offender;
		sin6->sin6_port = 0;
		if (other == 1) sin6->sin6_addr.s6_addr[15] ^= 1;
	}
	if (other == 2) offender.ss_family = AF_UNSPEC;
	return offender;
}

// Port unreachable quoting `pkt`, sent by offender_of(peer, other).
static int port_unreachable_from(utp_context *ctx, const struct test_peer *peer, const uint8_t *pkt, int other)
{
	struct sockaddr_storage const offender = offender_of(peer, other);
	utp_icmp_report report = make_report(peer, pkt, TEST_HEADER, port_unreachable(peer), 0);
	report.offender = (const struct sockaddr *)&offender;
	report.offenderlen = peer->len;
	return utp_process_icmp(ctx, &report);
}

// Port unreachable on an open connection, from the peer, a router or an
// unknown sender, which may be the peer.
static void check_offender_is(const struct test_peer *peer, int other)
{
	const char *const name = other == 1 ? "router" : other == 2 ? "unknown" : "peer";
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	uint8_t pkt[TEST_HEADER];
	in_flight(&c, pkt);
	test_expect(port_unreachable_from(c.ctx, peer, pkt, other) == 1, "offender %s %s: recognised", name,
		peer->name);
	if (other == 1) {
		test_expect(test_error == -1 && still_reads(&c), "offender %s %s: error %d, want none and still open",
			name, peer->name, test_error);
		test_expect(logged(": hard, not from the peer, ignored"), "offender %s %s: logged \"%s\"", name,
			peer->name, test_last_icmp());
	} else {
		test_expect(test_error == UTP_ECONNRESET, "offender %s %s: error %d, want ECONNRESET", name, peer->name,
			test_error);
	}
	utp_destroy(c.ctx);
}

// A sender shorter than sockaddr_in is ignored, as one with an unknown family.
static void check_short_offender(const struct test_peer *peer, socklen_t len)
{
	uint8_t const offender[1] = { 0 };
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	uint8_t pkt[TEST_HEADER];
	in_flight(&c, pkt);
	utp_icmp_report report = make_report(peer, pkt, TEST_HEADER, port_unreachable(peer), 0);
	report.offender = (const struct sockaddr *)offender;
	report.offenderlen = len;
	test_expect(utp_process_icmp(c.ctx, &report) == 1, "short offender %u %s: recognised",
		(unsigned)len, peer->name);
	test_expect(test_error == UTP_ECONNRESET, "short offender %u %s: error %d, want ECONNRESET",
		(unsigned)len, peer->name, test_error);
	utp_destroy(c.ctx);
}

static void check_offender(const struct test_peer *peer)
{
	check_offender_is(peer, 0);
	check_offender_is(peer, 1);
	check_offender_is(peer, 2);
	check_short_offender(peer, 0);
	check_short_offender(peer, 1);
}

static struct icmp_report host_unreachable(const struct test_peer *peer)
{
	struct icmp_report const v4 = { 3, 1 }, v6 = { 1, 3 };
	return is_v4(peer) ? v4 : v6;
}

static struct icmp_report net_unreachable(const struct test_peer *peer)
{
	struct icmp_report const v4 = { 3, 0 }, v6 = { 1, 0 };
	return is_v4(peer) ? v4 : v6;
}

// Run the timeouts until the connection ends.
static void time_out(utp_context *ctx)
{
	for (int i = 0; i < 20 && test_error == -1; i++) {
		test_now_ms += 10 * 1000;
		utp_check_timeouts(ctx);
	}
}

// A report that leaves the connect alone, then the connect times out: the
// error says why, `want`.
static void check_connect_timeout(const struct test_peer *peer, const char *what, struct icmp_report r,
	int soft_option, int want)
{
	uint8_t syn[TEST_HEADER];
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	utp_socket *s = test_connect(ctx, peer);
	memcpy(syn, test_sent, sizeof syn);
	utp_setsockopt(s, UTP_ICMP_SOFT, soft_option);
	report(ctx, peer, syn, r, 0);
	test_expect(test_error == -1, "%s then timeout %s: error %d at the report, want none", what, peer->name,
		test_error);
	time_out(ctx);
	test_expect(test_error == want, "%s then timeout %s: error %d, want %d", what, peer->name, test_error, want);
	utp_destroy(ctx);
}

// Port unreachable from a router while connecting: the peer never refused,
// so the timeout gives UTP_EHOSTUNREACH.
static void check_router_timeout(const struct test_peer *peer)
{
	uint8_t syn[TEST_HEADER];
	utp_context *ctx = connecting(peer, syn);
	port_unreachable_from(ctx, peer, syn, 1);
	time_out(ctx);
	test_expect(test_error == UTP_EHOSTUNREACH, "router then timeout %s: error %d, want UTP_EHOSTUNREACH",
		peer->name, test_error);
	utp_destroy(ctx);
}

// On an open connection: host unreachable, then, with `peer_sends`, a
// packet from the peer, which shows it is there; then the timeout.
static void check_open_timeout(const struct test_peer *peer, int peer_sends)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	uint8_t pkt[TEST_HEADER];
	in_flight(&c, pkt);
	report(c.ctx, peer, pkt, host_unreachable(peer), 0);
	if (peer_sends) {
		test_expect(still_reads(&c), "open timeout %s: the peer's packet is read", peer->name);
		in_flight(&c, pkt);
	}
	time_out(c.ctx);
	int const want = peer_sends ? UTP_ETIMEDOUT : UTP_EHOSTUNREACH;
	test_expect(test_error == want, "open timeout %s, peer sends %d: error %d, want %d", peer->name, peer_sends,
		test_error, want);
	utp_destroy(c.ctx);
}

// Host unreachable for a window probe, and no answer to the ones after it.
static void check_window_probe_timeout(const struct test_peer *peer)
{
	struct test_conn c = window_probe_reported(peer, host_unreachable(peer));
	time_out(c.ctx);
	test_expect(test_error == UTP_EHOSTUNREACH,
		"window probe timeout %s: error %d, want UTP_EHOSTUNREACH",
		peer->name, test_error);
	utp_destroy(c.ctx);
}

// A soft ICMP report on a selectively ACKed packet is ignored, so a later
// timeout still reports UTP_ETIMEDOUT instead of the soft error.
static void check_stale_sacked_soft(const struct test_peer *peer)
{
	uint8_t sacked[TEST_HEADER];
	struct test_conn c = sacked_flight(peer, "SACKed soft", NULL, sacked);
	test_expect(report(c.ctx, peer, sacked, host_unreachable(peer), 0) == 1,
		"SACKed soft %s: recognised", peer->name);
	time_out(c.ctx);
	test_expect(test_error == UTP_ETIMEDOUT,
		"SACKed soft %s: timeout error %d, want ETIMEDOUT", peer->name, test_error);
	utp_destroy(c.ctx);
}

static void check_soft_error(const struct test_peer *peer)
{
	check_connect_timeout(peer, "host unreachable", host_unreachable(peer), 0, UTP_EHOSTUNREACH);
	check_connect_timeout(peer, "net unreachable", net_unreachable(peer), 0, UTP_ENETUNREACH);
	check_connect_timeout(peer, "port unreachable, UTP_ICMP_SOFT", port_unreachable(peer), 1, UTP_ECONNREFUSED);
	check_router_timeout(peer);
	check_open_timeout(peer, 0);
	check_open_timeout(peer, 1);
	check_window_probe_timeout(peer);
	check_stale_sacked_soft(peer);
}

// utp_process_icmp_error() resets on any report about a packet in flight.
static void check_old_api(const struct test_peer *peer)
{
	uint8_t syn[TEST_HEADER];
	utp_context *ctx = connecting(peer, syn);
	test_expect(old_api(ctx, peer, syn) == 1, "old API %s: recognised", peer->name);
	test_expect(test_error == UTP_ECONNREFUSED, "old API %s: error %d, want ECONNREFUSED", peer->name,
		test_error);
	utp_destroy(ctx);
}

// A socket the user closed is freed, whatever reports come. A report ends
// it with error `want` (-1: none), as a RESET or a timeout does, and only once.
static void expect_freed(utp_context *ctx, int want, const char *what, const struct test_peer *peer,
	const char *api)
{
	test_expect(test_error == want, "%s %s %s: error %d, want %d", what, peer->name, api, test_error, want);
	test_error = -1;
	test_now_ms += 60 * 1000;
	utp_check_timeouts(ctx);
	test_expect(test_error == -1, "%s %s %s: error %d after the timeouts, want none", what, peer->name, api,
		test_error);
	test_expect(test_on_destroying == 1, "%s %s %s: freed %d times, want 1", what, peer->name, api,
		test_on_destroying);
}

// A peer that goes away often sends several reports. One after the socket
// is reset and closed must not bring it back.
static void check_hard_after_close(const struct test_peer *peer, hard_report_fn hard, const char *api)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	uint8_t pkt[TEST_HEADER];
	in_flight(&c, pkt);
	hard(c.ctx, peer, pkt);
	utp_close(c.s);
	test_error = -1;
	test_expect(hard(c.ctx, peer, pkt) == 1, "hard after close %s %s: recognised", peer->name, api);
	expect_freed(c.ctx, -1, "hard after close", peer, api);
	utp_destroy(c.ctx);
}

// Closed while connecting (CS_DESTROY_DELAY), then port unreachable.
static void check_close_while_connecting(const struct test_peer *peer, hard_report_fn hard, const char *api)
{
	uint8_t syn[TEST_HEADER];
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	utp_socket *s = test_connect(ctx, peer);
	memcpy(syn, test_sent, sizeof syn);
	utp_close(s);
	test_expect(hard(ctx, peer, syn) == 1, "close while connecting %s %s: recognised", peer->name, api);
	expect_freed(ctx, UTP_ECONNRESET, "close while connecting", peer, api);
	utp_destroy(ctx);
}

// Closed with data in flight (CS_FIN_SENT), then port unreachable.
static void check_close_with_data(const struct test_peer *peer, hard_report_fn hard, const char *api)
{
	struct test_conn c = test_connected(peer, 1452, 0, 1000);
	uint8_t pkt[TEST_HEADER];
	in_flight(&c, pkt);
	utp_close(c.s);
	test_expect(hard(c.ctx, peer, pkt) == 1, "close with data %s %s: recognised", peer->name, api);
	expect_freed(c.ctx, UTP_ECONNRESET, "close with data", peer, api);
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
	check_hard_on_window_probe(peer);
	check_stale_ack(peer);
	check_hard_on_older_ack(peer);
	check_hard_on_older_ack_with_ack_due(peer);
	check_hard_on_older_ack_after_idle(peer);
	check_hard_after_fin(peer);
	check_reset_after_fin(peer, 0);
	check_reset_after_fin(peer, 1);
	check_stale(peer, new_api, "new");
	check_stale(peer, old_api, "old");
	check_stale_sacked(peer, new_api, "new");
	check_stale_sacked(peer, old_api, "old");
	check_stale_sacked_fin(peer, new_api, "new");
	check_stale_sacked_fin(peer, old_api, "old");
	check_stale_sacked_probe(peer);
	check_unsent_packet(peer, new_api, "new");
	check_unsent_packet(peer, old_api, "old");
	check_mismatched_header(peer, new_api, "new");
	check_mismatched_header(peer, old_api, "old");
	check_stale_ack_before_sack(peer, new_api, "new");
	check_stale_ack_before_sack(peer, old_api, "old");
	check_closed(peer);
	check_soft(peer);
	check_too_big(peer, 0, 1420, 1420);
	check_too_big(peer, 1, 1420, 1420);
	// an IPv6 jumbogram path; ee_info is 32 bits
	check_too_big(peer, 0, 66816, 0xffff);
	check_jumbo_too_big(peer);
	check_stale_too_big(peer);
	check_not_utp(peer);
	check_soft_option(peer);
	check_offender(peer);
	check_soft_error(peer);
	check_old_api(peer);
}

int main(void)
{
	return test_each_family(checks);
}
