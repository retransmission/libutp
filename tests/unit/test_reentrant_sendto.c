/*
 * An application calls libutp from its UTP_SENDTO callback: an in-memory link
 * hands over the peer's next packet at once, or sends the deferred ACKs. DATA
 * that arrives there gets an ACK of its own, as the packet being sent has the
 * older ack_nr. A deferred ACK goes out once. DATA that arrives while a
 * keepalive goes out, with the ack_nr of one packet less, is read in order.
 * A packet that libutp is processing is read once and in order, though a copy
 * of it, or the packet before it, arrives in the callback: also when
 * UTP_ON_READ, which has the packet, makes libutp send.
 */
#include "utp_test.h"

#include <string.h>

enum { ID = 0x2000, DATA_LEN = 5, WRITE_LEN = 400, MAX_DEPTH = 3 };
// KEEPALIVE_INTERVAL in utp_timeout.cpp
enum { KEEPALIVE_MS = 29000 };

static struct test_conn c;
static int depth;
static uint16_t handed_seq; // what hand_over_in_sendto() hands libutp

// The peer's next DATA arrives.
static void receive_data(void)
{
	test_send_seq(&c, c.peer_seq++, DATA_LEN);
}

static void receive_in_sendto(utp_callback_arguments *a)
{
	(void)a;
	test_sendto_hook = NULL;
	receive_data();
}

static void hand_over_in_sendto(utp_callback_arguments *a)
{
	(void)a;
	test_sendto_hook = NULL;
	test_send_seq(&c, handed_seq, DATA_LEN);
}

static uint64_t hand_over_and_ack_in_delay_sample(utp_callback_arguments *a)
{
	utp_set_callback(a->context, UTP_ON_DELAY_SAMPLE, NULL);
	hand_over_in_sendto(a);
	utp_issue_deferred_acks(a->context);
	return 0;
}

// Keep what is read, and write an answer to the DATA of handed_seq.
static uint64_t write_on_read(utp_callback_arguments *a)
{
	memcpy(test_read + test_read_len, a->buf, a->len);
	test_read_len += a->len;
	if (a->buf[0] == 'a' + handed_seq % 26) (void)utp_write(a->socket, test_data, WRITE_LEN);
	return 0;
}

static void write_on_writable(utp_socket *s, int state)
{
	if (state == UTP_STATE_WRITABLE) (void)utp_write(s, test_data, WRITE_LEN);
}

static void issue_in_sendto(utp_callback_arguments *a)
{
	if (++depth < MAX_DEPTH) utp_issue_deferred_acks(a->context);
	depth--;
}

// A connection that has read DATA and acked it.
static void open_conn(const struct test_peer *peer)
{
	c = test_accept(peer, ID, 300);
	receive_data();
	utp_issue_deferred_acks(c.ctx);
}

// The same, and the next write goes out as an MTU probe: there is an RTT sample, and the peer's
// window is too small to wait for packets after the probe.
static void open_conn_for_probe(const struct test_peer *peer)
{
	open_conn(peer);
	test_peer_window = 3000;
	(void)utp_write(c.s, test_data, WRITE_LEN);
	test_now_ms += 10;
	test_conn_ack(&c, test_seq_of(test_sent));
}

// A partial packet waits for the ACK in the peer's next DATA (Nagle).
static void write_and_wait(void)
{
	(void)utp_write(c.s, test_data, WRITE_LEN);
	c.peer_ack = test_seq_of(test_sent);
	(void)utp_write(c.s, test_data, WRITE_LEN / 4);
}

// The ACKs scheduled now cover the peer's last DATA.
static void expect_acked(const char *what)
{
	uint16_t const last = (uint16_t)(c.peer_seq - 1);
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_type_of(test_sent) == TEST_ST_STATE && test_ack_of(test_sent) == last,
		"DATA %u arrives as %s goes out %s: then a packet of type %d acks %u",
		last, what, c.peer->name, test_type_of(test_sent), test_ack_of(test_sent));
}

static void check_data_arrives(const struct test_peer *peer)
{
	open_conn(peer);
	receive_data();
	test_sendto_hook = receive_in_sendto;
	utp_issue_deferred_acks(c.ctx);
	expect_acked("an ACK");
	utp_destroy(c.ctx);

	open_conn(peer);
	test_sendto_hook = receive_in_sendto;
	(void)utp_write(c.s, test_data, WRITE_LEN);
	test_expect(test_dontfrag_count == 0, "a data packet, no probe, goes out %s", peer->name);
	expect_acked("a data packet");
	utp_destroy(c.ctx);

	open_conn_for_probe(peer);
	test_sendto_hook = receive_in_sendto;
	(void)utp_write(c.s, test_data, WRITE_LEN);
	test_expect(test_dontfrag_count == 1, "a probe goes out %s", peer->name);
	expect_acked("a probe");
	utp_destroy(c.ctx);
}

static void check_issue_acks(const struct test_peer *peer)
{
	open_conn(peer);
	receive_data();
	size_t before = test_sent_count;
	test_sendto_hook = issue_in_sendto;
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_sent_count == before + 1,
		"ACKs issued as an ACK goes out %s: %zu packets, want 1", peer->name, test_sent_count - before);
	utp_destroy(c.ctx);

	open_conn(peer);
	receive_data();
	before = test_sent_count;
	test_sendto_hook = issue_in_sendto;
	(void)utp_write(c.s, test_data, WRITE_LEN);
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_DATA,
		"ACKs issued as a data packet goes out %s: %zu packets, want 1, which carries the ACK",
		peer->name, test_sent_count - before);
	utp_destroy(c.ctx);

	open_conn_for_probe(peer);
	receive_data();
	before = test_sent_count;
	test_sendto_hook = issue_in_sendto;
	(void)utp_write(c.s, test_data, WRITE_LEN);
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_sent_count == before + 2 && test_dontfrag_count == 1
		&& test_type_of(test_sent) == TEST_ST_STATE,
		"ACKs issued as a probe goes out %s: %zu packets, want 2, the probe and one ACK",
		peer->name, test_sent_count - before);
	utp_destroy(c.ctx);
}

static void check_data_arrives_in_keepalive(const struct test_peer *peer)
{
	open_conn(peer);
	uint16_t const acked = test_ack_of(test_sent);
	size_t const before = test_sent_count, read = test_read_len;
	test_sendto_hook = receive_in_sendto;
	test_now_ms += KEEPALIVE_MS;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count == before + 1 && test_ack_of(test_sent) == (uint16_t)(acked - 1),
		"a keepalive goes out %s: ack_nr %u after an ACK of %u", peer->name,
		test_ack_of(test_sent), acked);
	test_expect(test_read_len == read + DATA_LEN,
		"DATA arrives as a keepalive goes out %s: %zu bytes read, want %d", peer->name,
		test_read_len - read, DATA_LEN);
	expect_acked("a keepalive");
	utp_destroy(c.ctx);
}

// The ACK in DATA gives a delay sample, and its callback hands over a copy of the DATA and acks it.
// The DATA is then a duplicate: counted, and acked again, as the first ACK may be lost.
static void check_duplicate_of_handed_over(const struct test_peer *peer)
{
	open_conn(peer);
	write_and_wait();
	handed_seq = c.peer_seq;
	uint32_t const duplicates = utp_get_stats(c.s)->nduprecv;
	utp_set_callback(c.ctx, UTP_ON_DELAY_SAMPLE, hand_over_and_ack_in_delay_sample);
	receive_data();
	test_expect(utp_get_stats(c.s)->nduprecv == duplicates + 1,
		"%s: DATA after its copy from UTP_ON_DELAY_SAMPLE: %u duplicates counted, want 1", peer->name,
		utp_get_stats(c.s)->nduprecv - duplicates);
	size_t const before = test_sent_count;
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_STATE
		&& test_ack_of(test_sent) == handed_seq,
		"%s: DATA after its copy from UTP_ON_DELAY_SAMPLE: %zu ACKs, want 1; the last packet acks %u, want %u",
		peer->name, test_sent_count - before, test_ack_of(test_sent), handed_seq);
	utp_destroy(c.ctx);
}

// Whether test_read holds the DATA of 3 seq_nrs from `first` on after its first `at` bytes, and
// nothing else.
static int read_three(size_t at, uint16_t first)
{
	uint8_t want[3 * DATA_LEN];
	for (int i = 0; i < 3; i++) memset(want + i * DATA_LEN, 'a' + (first + i) % 26, DATA_LEN);
	return test_read_len == at + sizeof want && memcmp(test_read + at, want, sizeof want) == 0;
}

// The peer sends DATA n, n + 1 and n + 2. The ACK in the one numbered n + `arrives` makes libutp
// send, and UTP_SENDTO hands over the one numbered n + `handed`.
static void check_handed_over(const struct test_peer *peer, int writable, int arrives, int handed)
{
	open_conn(peer);
	uint16_t const n = c.peer_seq;
	if (writable) { // the ACK makes room in a full window, and UTP_STATE_WRITABLE writes
		uint16_t first;
		(void)test_conn_fill(&c, &first);
		c.peer_ack = test_seq_of(test_sent);
		test_on_state = write_on_writable;
	} else {
		write_and_wait();
	}
	test_now_ms += 10;
	size_t const at = test_read_len;
	handed_seq = (uint16_t)(n + handed);
	test_sendto_hook = hand_over_in_sendto;
	test_send_seq(&c, (uint16_t)(n + arrives), DATA_LEN);
	test_expect(test_sendto_hook == NULL, "%s: DATA n+%d makes libutp send", peer->name, arrives);
	for (int i = 0; i < 3; i++)
		if (i != arrives && i != handed) test_send_seq(&c, (uint16_t)(n + i), DATA_LEN);
	test_expect(read_three(at, n),
		"%s, %s: DATA n+%d arrives, UTP_SENDTO hands over n+%d: each read once, in order (%zu bytes)",
		peer->name, writable ? "writable" : "Nagle", arrives, handed, test_read_len - at);
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_ack_of(test_sent) == (uint16_t)(n + 2), "%s: ack_nr %u, want %u", peer->name,
		test_ack_of(test_sent), (uint16_t)(n + 2));
	test_on_state = NULL;
	utp_destroy(c.ctx);
}

// The peer sends DATA n, n + 1 and n + 2. UTP_ON_READ has the one numbered n + `handed` and writes,
// and UTP_SENDTO hands over a copy. With `held`, n arrives last, and the others are read after it.
static void check_handed_over_in_read(const struct test_peer *peer, int held, int handed)
{
	open_conn(peer);
	utp_set_callback(c.ctx, UTP_ON_READ, write_on_read);
	uint16_t const n = c.peer_seq;
	size_t const at = test_read_len;
	handed_seq = (uint16_t)(n + handed);
	test_sendto_hook = hand_over_in_sendto;
	for (int i = 0; i < 3; i++) test_send_seq(&c, (uint16_t)(n + (held ? 2 - i : i)), DATA_LEN);
	test_expect(test_sendto_hook == NULL && read_three(at, n),
		"%s, %s: a copy of DATA n+%d arrives in its UTP_ON_READ: each read once, in order (%zu bytes)",
		peer->name, held ? "held" : "in order", handed, test_read_len - at);
	utp_issue_deferred_acks(c.ctx);
	test_expect(test_ack_of(test_sent) == (uint16_t)(n + 2), "%s: ack_nr %u, want %u", peer->name,
		test_ack_of(test_sent), (uint16_t)(n + 2));
	utp_destroy(c.ctx);
}

static void checks(const struct test_peer *peer)
{
	check_data_arrives(peer);
	check_issue_acks(peer);
	check_data_arrives_in_keepalive(peer);
	check_duplicate_of_handed_over(peer);
	for (int writable = 0; writable < 2; writable++)
		for (int arrives = 0; arrives < 2; arrives++)
			for (int handed = 0; handed < 2; handed++)
				check_handed_over(peer, writable, arrives, handed);
	for (int held = 0; held < 2; held++)
		for (int handed = 0; handed < 3; handed++) check_handed_over_in_read(peer, held, handed);
}

int main(void)
{
	return test_each_family(checks);
}
