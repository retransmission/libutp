/*
 * For each peer address and port, a connection id belongs to one socket. A
 * connection uses two ids, so a new one is refused if another socket receives
 * or sends on either of them: utp_connect() draws again, and a SYN is ignored.
 */
#include "utp_test.h"

#include <string.h>

// Open a connection on `ctx` to `peer` with ids `low` and low + 1: libutp
// receives on the lower id if it connected, and on the higher one if it
// accepted. When `complete` is non-zero, finish an accepted handshake with DATA
// so the socket is in CS_CONNECTED.
static struct test_conn open_on(utp_context *ctx, const struct test_peer *peer,
	int accepted, uint16_t low, int complete)
{
	struct test_conn c;
	memset(&c, 0, sizeof c);
	c.ctx = ctx;
	c.peer = peer;
	if (accepted) {
		struct test_pkt const syn = test_pkt(TEST_ST_SYN, low, 500, 0);
		test_receive_pkt(ctx, peer, &syn);
		c.s = test_accepted;
		memcpy(c.syn, test_sent, sizeof c.syn);
		c.conn_id = (uint16_t)(low + 1);
		c.peer_seq = 501;
		c.peer_ack = (uint16_t)(test_seq_of(c.syn) - 1);
		if (complete) test_send_str(&c, TEST_ST_DATA, c.peer_seq++, "x");
		return c;
	}
	test_set_random(ctx, low);
	c.s = test_connect(ctx, peer);
	memcpy(c.syn, test_sent, sizeof c.syn);
	c.conn_id = test_conn_id_of(c.syn);
	c.peer_seq = 100;
	test_conn_ack(&c, test_seq_of(c.syn));
	return c;
}

static struct test_conn open_first(const struct test_peer *peer, int accepted, uint16_t low)
{
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	return open_on(ctx, peer, accepted, low, 0);
}

// utp_connect() draws conn_seed (low + `offset`) and init_seq_nr, then redraws
// conn_seed until neither of its ids is in use.
static void check_connect(const struct test_peer *peer, const struct test_peer *to, int accepted,
	uint16_t low, int offset, int in_use)
{
	struct test_conn c = open_first(peer, accepted, low);
	test_set_random(c.ctx, (uint16_t)(low + offset));
	(void)test_connect(c.ctx, to);
	uint16_t const want = (uint16_t)(low + (in_use ? (offset == 1 ? 3 : 2) : offset));
	test_expect(test_type_of(test_sent) == TEST_ST_SYN && test_conn_id_of(test_sent) == want,
		"%s: %s socket has ids %u and %u, connect draws %u: SYN on id %u, want %u", peer->name,
		accepted ? "accepted" : "connected", low, (uint16_t)(low + 1), (uint16_t)(low + offset),
		test_conn_id_of(test_sent), want);
	test_expect(test_on_destroying == 0,
		"%s: connect on id %u destroyed %d sockets", peer->name, (uint16_t)(low + offset),
		test_on_destroying);

	test_send_str(&c, TEST_ST_DATA, c.peer_seq, "hello");
	test_expect(test_read_len == 5 && test_error == -1,
		"%s: connect on id %u: the first connection reads %zu bytes, error %d", peer->name,
		(uint16_t)(low + offset), test_read_len, test_error);
	utp_destroy(c.ctx);
}

// The peer sends a SYN with id low + `offset`: that connection also uses the id after it.
static void check_syn(const struct test_peer *peer, const struct test_peer *from, int accepted,
	uint16_t low, int offset, int in_use)
{
	struct test_conn c = open_first(peer, accepted, low);
	size_t const sent = test_sent_count;
	int const accepts = test_accept_count;
	struct test_pkt const syn = test_pkt(TEST_ST_SYN, (uint16_t)(low + offset), 700, 0);
	test_receive_pkt(c.ctx, from, &syn);
	int const want = in_use ? 0 : 1; // packets sent: a SYN-ACK, or none, not even a RESET
	test_expect(test_sent_count - sent == (size_t)want && test_accept_count - accepts == want,
		"%s: %s socket has ids %u and %u, SYN on id %u: %zu sent, %d accepted, want %d",
		peer->name, accepted ? "accepted" : "connected", low, (uint16_t)(low + 1), syn.conn_id,
		test_sent_count - sent, test_accept_count - accepts, want);

	test_send_str(&c, TEST_ST_DATA, c.peer_seq, "hello");
	test_expect(test_read_len == 5 && test_error == -1,
		"%s: SYN on id %u: the first connection reads %zu bytes, error %d", peer->name,
		syn.conn_id, test_read_len, test_error);
	utp_destroy(c.ctx);
}

static void expect_only_target_aborted(const struct test_peer *peer, const char *what,
	int acc1, int acc2, uint16_t low, int detail,
	struct test_conn *target, struct test_conn *other)
{
	test_expect(test_error == UTP_ECONNRESET,
		"%s: adjacent %s (%d/%d) low %u #%d: err %d, want ECONNRESET",
		peer->name, what, acc1, acc2, low, detail, test_error);

	size_t const before = test_read_len;
	test_send_str(target, TEST_ST_DATA, target->peer_seq++, "drop");
	test_expect(test_read_len == before,
		"%s: adjacent %s (%d/%d) low %u #%d: ended socket read %zu",
		peer->name, what, acc1, acc2, low, detail, test_read_len - before);
	test_send_str(other, TEST_ST_DATA, other->peer_seq++, "live");
	test_expect(test_read_len == before + 4,
		"%s: adjacent %s (%d/%d) low %u #%d: neighbor read %zu, want 4",
		peer->name, what, acc1, acc2, low, detail, test_read_len - before);
}

// Two coexisting connections with adjacent allowed id pairs {low, low + 1} and
// {low + 2, low + 3}: RESET on any of the four ids and ICMP quoting either
// connection's packet end only the connection that owns that id.
static void check_adjacent_pair(const struct test_peer *peer, int acc1, int acc2, uint16_t low)
{
	uint16_t const low2 = (uint16_t)(low + 2);
	uint16_t const ids[4] = { low, (uint16_t)(low + 1), low2, (uint16_t)(low2 + 1) };
	for (int i = 0; i < 6; i++) {
		utp_context *ctx = test_context(1452);
		test_track(ctx);
		struct test_conn c1 = open_on(ctx, peer, acc1, low, 1);
		struct test_conn c2 = open_on(ctx, peer, acc2, low2, 1);
		int const first_target = i < 4 ? i < 2 : i == 4;
		struct test_conn *target = first_target ? &c1 : &c2;
		struct test_conn *other = first_target ? &c2 : &c1;

		if (i < 4) {
			struct test_pkt const rst = test_pkt(TEST_ST_RESET, ids[i], target->peer_seq,
				target->peer_ack);
			test_receive_pkt(ctx, peer, &rst);
			expect_only_target_aborted(peer, "RESET", acc1, acc2, low, ids[i], target, other);
		} else {
			test_expect(utp_write(target->s, test_data, 10) == 10,
				"%s: adjacent ICMP (%d/%d) low %u: wrote 10 bytes",
				peer->name, acc1, acc2, low);
			uint8_t pkt[TEST_HEADER];
			memcpy(pkt, test_sent, sizeof pkt);
			test_conn_icmp(target, pkt);
			expect_only_target_aborted(peer, "ICMP", acc1, acc2, low, i - 4, target, other);
		}
		utp_destroy(ctx);
	}
}

static uint32_t alt_toggle;
static uint64_t on_alternating_random(utp_callback_arguments *a)
{
	(void)a;
	return 100u + (alt_toggle++ & 1u);
}

// A broken or low-entropy UTP_GET_RANDOM (NULL returning 0, or alternating
// between two occupied ids) must not hang utp_connect().
static void check_stuck_random(const struct test_peer *peer)
{
	// UTP_GET_RANDOM == NULL (returns 0) with an accepted socket on {0, 1}
	struct test_conn c = test_accept(peer, 0, 300);
	utp_set_callback(c.ctx, UTP_GET_RANDOM, NULL);
	utp_socket *s = utp_create_socket(c.ctx);
	int const r1 = utp_connect(s, (const struct sockaddr *)&peer->ss, peer->len);
	uint16_t const id1 = test_conn_id_of(test_sent);
	test_expect(r1 == 0 && id1 != 0xffff && id1 != 0 && id1 != 1,
		"%s: NULL random after accept(0): ret %d id %u", peer->name, r1, id1);
	utp_destroy(c.ctx);

	// Alternating {100, 101} after an outgoing socket on {100, 101}
	c = test_connected(peer, 1452, 0, 101);
	alt_toggle = 0;
	utp_set_callback(c.ctx, UTP_GET_RANDOM, on_alternating_random);
	s = utp_create_socket(c.ctx);
	int const r2 = utp_connect(s, (const struct sockaddr *)&peer->ss, peer->len);
	uint16_t const id2 = test_conn_id_of(test_sent);
	test_expect(r2 == 0 && id2 != 99 && id2 != 100 && id2 != 101,
		"%s: alternating random after connect(100): ret %d id %u", peer->name, r2, id2);
	utp_destroy(c.ctx);
}

// Connect and ACK the SYN so its outgoing packet returns to packet_pool.
static int connect_and_ack(utp_context *ctx, uint16_t seed)
{
	test_set_random(ctx, seed);
	utp_socket *s = utp_create_socket(ctx);
	if (utp_connect(s, (const struct sockaddr *)&test_ipv4.ss, test_ipv4.len) != 0) {
		utp_close(s);
		return -1;
	}
	uint8_t ack[TEST_HEADER];
	// test_set_random(seed) drew conn_seed = seed and init_seq_nr = seed + 1.
	struct test_pkt const synack = test_pkt(TEST_ST_STATE, seed, 100, (uint16_t)(seed + 1));
	test_put_header(ack, &synack, 0);
	test_receive(ctx, &test_ipv4, ack, sizeof ack);
	return 0;
}

// 21,846 sockets spaced 3 apart cover all 65,536 seeds for one peer: the next
// utp_connect() returns -1 and leaves the socket closable instead of hanging.
static void check_exhausted(void)
{
	utp_context *ctx = test_context(1452);
	test_track(ctx);
	// Suppress per-socket logs and sendto copies while creating 21,846 sockets.
	utp_context_set_option(ctx, UTP_LOG_NORMAL, 0);
	utp_context_set_option(ctx, UTP_LOG_MTU, 0);
	utp_set_callback(ctx, UTP_LOG, NULL);
	utp_set_callback(ctx, UTP_SENDTO, NULL);

	for (uint32_t k = 0; k < 65535; k += 3) {
		if (connect_and_ack(ctx, (uint16_t)k) != 0) {
			test_expect(0, "exhausted: connect failed early at seed %u", k);
			utp_destroy(ctx);
			return;
		}
	}
	test_expect(connect_and_ack(ctx, 65534) == 0,
		"exhausted: 21846th socket at seed 65534 connects");

	test_set_random(ctx, 0);
	utp_socket *extra = utp_create_socket(ctx);
	int const ret = utp_connect(extra, (const struct sockaddr *)&test_ipv4.ss, test_ipv4.len);
	test_expect(ret == -1, "exhausted: utp_connect returned %d, want -1", ret);
	int const before_destroy = test_on_destroying;
	utp_close(extra);
	test_expect(test_on_destroying == before_destroy + 1,
		"exhausted: utp_close freed unconnected socket (%d -> %d)",
		before_destroy, test_on_destroying);
	utp_destroy(ctx);
}

static void check_all(const struct test_peer *peer)
{
	static uint16_t const lows[] = { 100, 0xffff, 0 }; // the ids wrap: 0xffff and 0 are a pair too
	for (int accepted = 0; accepted <= 1; accepted++) {
		for (size_t i = 0; i < sizeof lows / sizeof *lows; i++) {
			for (int offset = -2; offset <= 2; offset++) {
				int const in_use = offset >= -1 && offset <= 1;
				check_connect(peer, peer, accepted, lows[i], offset, in_use);
				check_syn(peer, peer, accepted, lows[i], offset, in_use);
			}
			// open_first() above called test_context(), so `peer` is initialized now.
			struct test_peer const other = test_other_port(peer);
			check_connect(peer, &other, accepted, lows[i], 0, 0);
			check_syn(peer, &other, accepted, lows[i], 0, 0);
		}
	}
	static uint16_t const adj_lows[] = { 100, 0xfffe, 0xffff, 0 };
	for (int acc1 = 0; acc1 <= 1; acc1++) {
		for (int acc2 = 0; acc2 <= 1; acc2++) {
			for (size_t i = 0; i < sizeof adj_lows / sizeof *adj_lows; i++)
				check_adjacent_pair(peer, acc1, acc2, adj_lows[i]);
		}
	}
	check_stuck_random(peer);
}

int main(void)
{
	int const r = test_each_family(check_all);
	check_exhausted();
	return r || test_result();
}
