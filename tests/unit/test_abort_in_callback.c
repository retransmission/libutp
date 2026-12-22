/*
 * An ICMP error that the application reports from inside UTP_ON_READ or
 * UTP_SENDTO ends the connection there and then. The libutp call that made the
 * callback does not bring it back: one UTP_ON_ERROR, no UTP_STATE_EOF or
 * UTP_STATE_WRITABLE after it, and a closed socket is destroyed.
 * After a utp_close() in UTP_SENDTO, the write that sent the packet stops, and
 * the FIN goes out.
 */
#include "utp_test.h"

// When the application closes the socket.
enum close_when { CLOSE_AFTER, CLOSE_ON_ERROR, CLOSE_BEFORE_ABORT };
static const char *const close_names[] = {
	"closed later", "closed in UTP_ON_ERROR", "closed before the abort"
};

static struct test_conn conn;
static enum close_when closing;
static int errors;

// The peer's port is closed, says an ICMP error that quotes `pkt`.
static void report_icmp(const byte *pkt)
{
	(void)utp_process_icmp_error(conn.ctx, pkt, TEST_HEADER,
		(const struct sockaddr *)&conn.peer->ss, conn.peer->len);
}

static uint64 on_error(utp_callback_arguments *a)
{
	errors++;
	if (closing == CLOSE_ON_ERROR) utp_close(a->socket);
	return 0;
}

static uint64 abort_on_read(utp_callback_arguments *a)
{
	if (a->buf[0] != 'F') return 0;
	(void)utp_write(a->socket, test_data, 1);
	if (closing == CLOSE_BEFORE_ABORT) utp_close(a->socket); // the FIN waits for the DATA's ACK
	report_icmp(test_sent);
	return 0;
}

static void abort_on_data_sent(utp_callback_arguments *a)
{
	if (test_data_seq(a) >= 0) report_icmp(a->buf);
}

static void close_on_data_sent(utp_callback_arguments *a)
{
	if (test_data_seq(a) < 0) return;
	test_sendto_hook = NULL;
	utp_close(conn.s);
}

static void open_conn(const struct test_peer *peer, enum close_when when)
{
	conn = test_connected(peer, 1452, 0, 1000);
	utp_set_callback(conn.ctx, UTP_ON_ERROR, on_error);
	closing = when;
	errors = 0;
}

// The peer sends one byte: 'F' in a FIN, 'D' in a DATA packet.
static void receive_byte(int type, uint16 seq)
{
	struct test_pkt p = test_conn_pkt(&conn, type, seq);
	p.data = (const byte *)(type == TEST_ST_FIN ? "F" : "D");
	p.len = 1;
	test_receive_pkt(conn.ctx, conn.peer, &p);
}

// The connection ended with one error, and nothing else follows, also once the
// timers have run.
static void expect_ended(const char *what)
{
	const char *const name = conn.peer->name;
	const char *const when = close_names[closing];
	test_expect(errors == 1, "%s, %s %s: one UTP_ON_ERROR (%d)", what, when, name, errors);
	test_now_ms += 500;
	utp_check_timeouts(conn.ctx);
	test_expect(errors == 1 && test_on_eof == 0 && test_on_writable == 0,
		"%s, %s %s: nothing after the error (%d errors, %d EOF, %d writable)", what, when, name,
		errors, test_on_eof, test_on_writable);
	if (closing == CLOSE_AFTER) {
		test_expect(test_on_destroying == 0,
			"%s, %s %s: kept until it is closed", what, when, name);
		utp_close(conn.s);
		test_now_ms += 500;
		utp_check_timeouts(conn.ctx);
	}
	test_expect(test_on_destroying == 1, "%s, %s %s: destroyed", what, when, name);
	utp_destroy(conn.ctx);
}

// The read that aborts is the payload of the peer's FIN: `held`, the FIN came
// before the DATA it follows, and is read from the reorder buffer.
static void check_abort_in_read(const struct test_peer *peer, enum close_when when, int held)
{
	open_conn(peer, when);
	utp_set_callback(conn.ctx, UTP_ON_READ, abort_on_read);
	if (held) {
		receive_byte(TEST_ST_FIN, (uint16)(conn.peer_seq + 1));
		test_expect(errors == 0, "held FIN %s: not read yet", peer->name);
		receive_byte(TEST_ST_DATA, conn.peer_seq);
	} else {
		receive_byte(TEST_ST_FIN, conn.peer_seq);
	}
	expect_ended(held ? "abort in read, held FIN" : "abort in read, FIN");
}

static void check_abort_in_write(const struct test_peer *peer, enum close_when when)
{
	open_conn(peer, when);
	test_sendto_hook = abort_on_data_sent;
	(void)utp_write(conn.s, test_data, sizeof test_data);
	test_sendto_hook = NULL;
	// empties the window: a connection brought back would be writable
	test_conn_ack(&conn, test_seq_of(test_sent));
	expect_ended("abort in write");
}

// The first of two packets closes the socket: the second is not written, and
// the FIN follows the first.
static void check_close_in_write(const struct test_peer *peer)
{
	open_conn(peer, CLOSE_AFTER);
	int const payload = test_family_floor(peer) - TEST_HEADER; // of a full packet
	test_sendto_hook = close_on_data_sent;
	int const written = (int)utp_write(conn.s, test_data, (size_t)payload + 1);
	test_expect(written == payload, "close in write %s: %d bytes written, want %d", peer->name,
		written, payload);
	uint16 const data = test_seq_of(test_sent);
	test_conn_ack(&conn, data);
	test_expect(test_type_of(test_sent) == TEST_ST_FIN
		&& test_seq_of(test_sent) == (uint16)(data + 1),
		"close in write %s: the FIN follows the DATA", peer->name);
	test_conn_ack(&conn, (uint16)(data + 1));
	test_now_ms += 500;
	utp_check_timeouts(conn.ctx);
	test_expect(test_on_destroying == 1 && errors == 0 && test_on_writable == 0,
		"close in write %s: destroyed once the FIN is acked, nothing reported", peer->name);
	utp_destroy(conn.ctx);
}

static void check_all(const struct test_peer *peer)
{
	for (int held = 0; held < 2; held++) {
		check_abort_in_read(peer, CLOSE_AFTER, held);
		check_abort_in_read(peer, CLOSE_ON_ERROR, held);
		check_abort_in_read(peer, CLOSE_BEFORE_ABORT, held);
	}
	check_abort_in_write(peer, CLOSE_AFTER);
	check_abort_in_write(peer, CLOSE_ON_ERROR);
	check_close_in_write(peer);
}

int main(void)
{
	return test_each_family(check_all);
}
