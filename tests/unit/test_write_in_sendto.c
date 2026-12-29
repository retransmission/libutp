/*
 * UTP_SENDTO may call utp_writev() while utp_writev() sends. Both calls send
 * their own bytes, on two sockets and on one.
 */
#include "utp_test.h"

enum {
	UDP_MTU = 576,
	PACKET = UDP_MTU - TEST_HEADER,
	// Full packets go out before the rest is copied, so the callback runs in between.
	OUTER = 2 * PACKET + PACKET / 2,
	INNER = 100,
	INNER_MARK = 0x80
};

static uint8_t outer[OUTER], inner[INNER];
static struct test_conn outer_conn, inner_conn;
static int inner_written;
static size_t outer_sent, inner_sent, wrong;

// Two iovecs, split where the outer write's last full packet ends.
static ssize_t write_split(utp_socket *s, uint8_t *data, size_t len, size_t split)
{
	struct utp_iovec iovec[2] = { { data, split }, { data + split, len - split } };
	return utp_writev(s, iovec, 2);
}

static void on_send(utp_callback_arguments *a)
{
	if (test_type_of(a->buf) != TEST_ST_DATA) return;

	// libutp opened the connection, so it sends with the id after the one it receives
	uint16_t const id = test_conn_id_of(a->buf);
	for (size_t i = TEST_HEADER; i < a->len; i++) {
		int const is_inner = (a->buf[i] & INNER_MARK) != 0;
		const struct test_conn *const c = is_inner ? &inner_conn : &outer_conn;
		const uint8_t *const data = is_inner ? inner : outer;
		size_t *const sent = is_inner ? &inner_sent : &outer_sent;
		size_t const size = is_inner ? INNER : OUTER;
		if (id != (uint16_t)(c->conn_id + 1) || *sent >= size || a->buf[i] != data[*sent])
			wrong++;
		++*sent;
	}

	if (inner_written == 0) {
		inner_written = -1; // the inner write sends too: write only once
		inner_written = (int)write_split(inner_conn.s, inner, INNER, INNER / 2);
	}
}

static void check(const char *what, int two_sockets)
{
	outer_conn = test_connected(&test_ipv4, UDP_MTU, 20, 1000);
	inner_conn = outer_conn;
	struct test_peer const other = test_other_port(&test_ipv4);
	if (two_sockets) {
		inner_conn.peer = &other;
		inner_conn.s = test_connect(inner_conn.ctx, &other);
		inner_conn.conn_id = test_conn_id_of(test_sent);
		test_conn_ack(&inner_conn, test_seq_of(test_sent));
	}
	inner_written = 0;
	outer_sent = inner_sent = wrong = 0;
	test_sendto_hook = on_send;

	ssize_t const written = write_split(outer_conn.s, outer, OUTER, 2 * PACKET);
	test_expect(written == OUTER && inner_written == INNER,
		"%s: both writes are accepted, got %d and %d", what, (int)written, inner_written);

	// the last packet is a partial one: it waits for the ACK of the ones before it
	test_now_ms += 20;
	test_conn_ack(&outer_conn, 1002);
	test_expect(outer_sent == OUTER && inner_sent == INNER && wrong == 0,
		"%s: each write sends its own bytes in order, got %zu and %zu, %zu wrong",
		what, outer_sent, inner_sent, wrong);
	utp_destroy(outer_conn.ctx);
}

int main(void)
{
	for (size_t i = 0; i < OUTER; i++)
		outer[i] = (uint8_t)(i % 127);
	for (size_t i = 0; i < INNER; i++)
		inner[i] = (uint8_t)(INNER_MARK | i);

	check("another socket", 1);
	check("the same socket", 0);
	return test_result();
}
