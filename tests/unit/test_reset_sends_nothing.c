/*
 * A connection that ended with UTP_ON_ERROR sends no DATA after it: not for a
 * late ACK, not when a timer runs out, not for the rest of the packets that
 * libutp was sending when the error came, and not as a window probe.
 */
#include "utp_test.h"

#include <string.h>

static struct test_conn conn;
static const char *what;

static size_t data_sent_since(size_t first)
{
	size_t n = 0;
	for (size_t i = first; i < test_sent_count; i++)
		n += test_type_of(test_sent_nth(i)->head) == TEST_ST_DATA;
	return n;
}

static size_t resends_logged;

static void count_resend_logs(utp_callback_arguments *a)
{
	resends_logged += strstr((const char *)a->buf, "lost. Resending") != NULL;
}

// DATA in flight, an ICMP error, then three duplicate ACKs.
static void duplicate_acks(int closed)
{
	what = closed ? "duplicate ACKs, socket closed" : "duplicate ACKs";
	conn = test_connected(&test_ipv4, 576, 10, 1000);
	(void)utp_write(conn.s, test_data, 2000);
	uint8_t pkt[TEST_HEADER];
	memcpy(pkt, test_sent, sizeof pkt);
	if (closed) utp_close(conn.s);
	test_conn_icmp(&conn, pkt);
	test_expect(test_error == UTP_ECONNRESET, "%s: error %d, want UTP_ECONNRESET", what, test_error);
	size_t const before = test_sent_count;
	resends_logged = 0;
	test_log_hook = count_resend_logs;
	for (int i = 0; i < 3; i++) test_conn_ack(&conn, test_seq_of(conn.syn));
	test_log_hook = NULL;
	test_expect(resends_logged == 0, "%s: %zu resends logged, want 0", what, resends_logged);
	test_expect(data_sent_since(before) == 0, "%s: %zu DATA sent after the error", what,
		data_sent_since(before));
	utp_destroy(conn.ctx);
}

// The peer's window is too small for the packet, which waits for the window
// probe's time. A RESET comes before it.
static void window_probe_time(void)
{
	what = "window probe time";
	conn = test_connected(&test_ipv4, 576, 10, 1000);
	test_peer_window = 100;
	test_conn_ack(&conn, test_seq_of(conn.syn));
	(void)utp_write(conn.s, test_data, 50);
	test_expect(data_sent_since(0) == 0, "%s: the DATA waits for the window", what);
	struct test_pkt const rst = test_conn_pkt(&conn, TEST_ST_RESET, conn.peer_seq);
	test_receive_pkt(conn.ctx, conn.peer, &rst);
	test_expect(test_error == UTP_ECONNRESET, "%s: error %d, want UTP_ECONNRESET", what, test_error);
	size_t const before = test_sent_count;
	test_now_ms += 60 * 1000;
	utp_check_timeouts(conn.ctx);
	// a _DEBUG build checks here what the flush left (check_invariant())
	test_now_ms += 1000;
	utp_check_timeouts(conn.ctx);
	test_expect(data_sent_since(before) == 0, "%s: %zu DATA sent after the error", what,
		data_sent_since(before));
	utp_destroy(conn.ctx);
}

static void error_on_first_data(utp_callback_arguments *a)
{
	if (test_data_seq(a) < 0) return;
	test_sendto_hook = NULL;
	test_conn_icmp(&conn, a->buf);
}

// A write queues multiple packets for one flush. The first packet brings
// back an ICMP error from inside UTP_SENDTO.
static void error_in_sendto(void)
{
	what = "error in UTP_SENDTO";
	conn = test_connected(&test_ipv4, 576, 10, 1000);
	size_t const before = test_sent_count;
	test_sendto_hook = error_on_first_data;
	(void)utp_write(conn.s, test_data, 2000);
	test_now_ms += 1000;
	utp_check_timeouts(conn.ctx);
	test_expect(test_error == UTP_ECONNRESET, "%s: error %d, want UTP_ECONNRESET", what, test_error);
	test_expect(data_sent_since(before) == 1, "%s: %zu DATA sent, want only the first", what,
		data_sent_since(before));
	utp_destroy(conn.ctx);
}

// After a timeout, an ICMP error. A late ACK then resends nothing, and counts no
// resend.
static void late_ack_after_timeout(void)
{
	what = "late ACK after a timeout";
	conn = test_connected(&test_ipv4, 576, 10, 1000);
	(void)utp_write(conn.s, test_data, 2000);
	// a tail loss probe first, then the timeout
	for (int i = 0; i < 2; i++) {
		test_now_ms += 3000;
		utp_check_timeouts(conn.ctx);
	}
	test_conn_icmp(&conn, test_sent);
	test_expect(test_error == UTP_ECONNRESET, "%s: error %d, want UTP_ECONNRESET", what, test_error);
	size_t const before = test_sent_count;
	uint32_t const resends = utp_get_stats(conn.s)->rexmit;
	test_conn_ack(&conn, (uint16_t)(test_seq_of(conn.syn) + 1));
	test_expect(utp_get_stats(conn.s)->rexmit == resends, "%s: %u resends counted, want 0", what,
		utp_get_stats(conn.s)->rexmit - resends);
	test_expect(data_sent_since(before) == 0, "%s: %zu DATA sent after the error", what,
		data_sent_since(before));
	utp_destroy(conn.ctx);
}

// Nagle holds a second DATA packet, or the FIN of a closed socket. An ICMP error,
// then a late ACK of the first packet, which releases the held one.
static void late_ack_releases_held(int closed)
{
	what = closed ? "held FIN" : "held DATA";
	conn = test_connected(&test_ipv4, 576, 10, 1000);
	(void)utp_write(conn.s, test_data, 100);
	uint8_t pkt[TEST_HEADER];
	memcpy(pkt, test_sent, sizeof pkt);
	if (closed)
		utp_close(conn.s);
	else
		(void)utp_write(conn.s, test_data, 100);
	test_conn_icmp(&conn, pkt);
	test_expect(test_error == UTP_ECONNRESET, "%s: error %d, want UTP_ECONNRESET", what, test_error);
	size_t const before = test_sent_count;
	test_conn_ack(&conn, test_seq_of(pkt));
	test_expect(test_sent_count == before, "%s: %zu packets sent after the error", what,
		test_sent_count - before);
	utp_destroy(conn.ctx);
}

// Two full packets, 100 ms apart. An ICMP error, then a selective ACK of the
// second shows that the first is lost.
static void late_selective_ack(void)
{
	what = "late selective ACK";
	conn = test_connected(&test_ipv4, 576, 10, 1000);
	int const payload = test_family_floor(&test_ipv4) - TEST_HEADER; // of a full packet
	(void)utp_write(conn.s, test_data, (size_t)payload);
	uint8_t pkt[TEST_HEADER];
	memcpy(pkt, test_sent, sizeof pkt);
	test_now_ms += 100;
	(void)utp_write(conn.s, test_data, (size_t)payload);
	test_conn_icmp(&conn, pkt);
	test_expect(test_error == UTP_ECONNRESET, "%s: error %d, want UTP_ECONNRESET", what, test_error);
	uint16_t const acked = test_seq_of(conn.syn);
	resends_logged = 0;
	test_log_hook = count_resend_logs;
	test_conn_sack(&conn, acked, test_sack_bit(acked, (uint16_t)(acked + 2)));
	test_log_hook = NULL;
	test_expect(resends_logged == 0, "%s: %zu resends logged, want 0", what, resends_logged);
	utp_destroy(conn.ctx);
}

static size_t mtu_timeouts_logged;

static void count_mtu_timeout_logs(utp_callback_arguments *a)
{
	mtu_timeouts_logged += strstr((const char *)a->buf, "MTU [TIMEOUT]") != NULL;
}

static void error_on_ack(utp_callback_arguments *a)
{
	if (test_type_of(a->buf) != TEST_ST_STATE) return;
	test_sendto_hook = NULL;
	test_conn_icmp(&conn, a->buf);
}

// A window probe is an ACK and then one byte of DATA. The ACK brings back an
// ICMP error from inside UTP_SENDTO.
static void error_before_window_probe(void)
{
	what = "error before the window probe";
	conn = test_connected(&test_ipv4, 576, 10, 1000);
	(void)utp_write(conn.s, test_data, 100);
	test_peer_window = 0;
	test_conn_ack(&conn, (uint16_t)(test_seq_of(conn.syn) + 1));
	(void)utp_write(conn.s, test_data, 100);
	size_t const before = test_sent_count;
	test_sendto_hook = error_on_ack;
	mtu_timeouts_logged = 0;
	test_log_hook = count_mtu_timeout_logs;
	test_now_ms += 15000;
	utp_check_timeouts(conn.ctx);
	test_log_hook = NULL;
	test_expect(mtu_timeouts_logged == 0, "%s: %zu MTU timeouts logged, want 0", what,
		mtu_timeouts_logged);
	test_expect(test_error == UTP_ECONNRESET, "%s: error %d, want UTP_ECONNRESET", what, test_error);
	test_expect(data_sent_since(before) == 0, "%s: %zu DATA sent after the error", what,
		data_sent_since(before));
	utp_destroy(conn.ctx);
}

int main(void)
{
	duplicate_acks(0);
	duplicate_acks(1);
	window_probe_time();
	error_in_sendto();
	late_ack_after_timeout();
	late_ack_releases_held(0);
	late_ack_releases_held(1);
	late_selective_ack();
	error_before_window_probe();
	return test_result();
}
