// A bad argument to an API function, or a call in the wrong socket state, returns an
// error. A debug build does not abort.
#include "utp_test.h"

#define EXPECT(cond) test_expect(cond, "line %d: %s", __LINE__, #cond)

static void no_context(void)
{
	uint8_t buf[1] = { 0 };
	// test_context() unbuffers stdout and initializes test_ipv4 before any output.
	utp_context *ctx = test_context(1452);
	const struct sockaddr *addr = (const struct sockaddr *)&test_ipv4.ss;
	utp_icmp_report report = { 0 };

	EXPECT(utp_init(1) == NULL);
	utp_destroy(NULL);
	utp_set_callback(NULL, UTP_SENDTO, NULL);
	EXPECT(utp_context_set_userdata(NULL, buf) == NULL);
	EXPECT(utp_context_get_userdata(NULL) == NULL);
	EXPECT(utp_context_set_time(NULL, 1, 1) == 0);
	EXPECT(utp_context_hold_time(NULL) == 0);
	utp_context_clear_time(NULL);
	EXPECT(utp_get_context_stats(NULL) == NULL);
	EXPECT(utp_context_set_option(NULL, UTP_LOG_NORMAL, 1) == -1);
	EXPECT(utp_context_get_option(NULL, UTP_LOG_NORMAL) == -1);
	utp_check_timeouts(NULL);
	utp_issue_deferred_acks(NULL);
	EXPECT(utp_create_socket(NULL) == NULL);

	EXPECT(utp_process_udp(NULL, buf, sizeof buf, addr, test_ipv4.len) == 0);
	EXPECT(utp_process_udp(ctx, NULL, sizeof buf, addr, test_ipv4.len) == 0);
	EXPECT(utp_process_udp(ctx, buf, sizeof buf, NULL, 0) == 0);
	EXPECT(utp_process_icmp_error(NULL, buf, sizeof buf, addr, test_ipv4.len) == 0);
	EXPECT(utp_process_icmp_error(ctx, NULL, sizeof buf, addr, test_ipv4.len) == 0);
	EXPECT(utp_process_icmp_error(ctx, buf, sizeof buf, NULL, 0) == 0);
	EXPECT(utp_process_icmp_fragmentation(NULL, buf, sizeof buf, addr, test_ipv4.len, 1400) == 0);
	report.buffer = buf;
	report.len = sizeof buf;
	EXPECT(utp_process_icmp(ctx, &report) == 0);
	utp_destroy(ctx);
}

static void no_socket(void)
{
	uint8_t buf[1] = { 0 };
	struct utp_iovec iov = { buf, sizeof buf };
	struct sockaddr_storage ss;
	socklen_t len = sizeof ss;

	EXPECT(utp_set_userdata(NULL, buf) == NULL);
	EXPECT(utp_get_userdata(NULL) == NULL);
	EXPECT(utp_get_context(NULL) == NULL);
	EXPECT(utp_get_stats(NULL) == NULL);
	EXPECT(utp_setsockopt(NULL, UTP_SNDBUF, 1) == -1);
	EXPECT(utp_getsockopt(NULL, UTP_SNDBUF) == -1);
	EXPECT(utp_connect(NULL, (const struct sockaddr *)&test_ipv4.ss, test_ipv4.len) == -1);
	EXPECT(utp_getpeername(NULL, (struct sockaddr *)&ss, &len) == -1);
	EXPECT(utp_get_delays(NULL, NULL, NULL, NULL) == -1);
	EXPECT(utp_get_rtt(NULL, NULL) == -1);
	EXPECT(utp_write(NULL, buf, sizeof buf) == -1);
	EXPECT(utp_writev(NULL, &iov, 1) == -1);
	EXPECT(utp_write_ref(NULL, 1) == -1);
	EXPECT(utp_write_ref_acked(NULL) == 0);
	EXPECT(utp_write_ref_copy(NULL, &iov, 1) == -1);
	utp_read_drained(NULL);
	utp_close(NULL);
}

static void wrong_state(void)
{
	struct sockaddr_storage ss;
	socklen_t len = sizeof ss;
	uint32_t ours = 1, theirs = 1, age = 1;
	uint8_t buf[1] = { 0 };
	struct utp_iovec iov = { buf, sizeof buf };

	utp_context *ctx = test_context(1452);
	utp_socket *s = utp_create_socket(ctx);
	EXPECT(utp_writev(s, &iov, 0) == -1);
	EXPECT(utp_writev(s, NULL, 1) == -1);
	EXPECT(utp_getpeername(s, (struct sockaddr *)&ss, &len) == -1);
	EXPECT(utp_get_delays(s, &ours, &theirs, &age) == -1);
	EXPECT(ours == 0 && theirs == 0 && age == 0);
	utp_read_drained(s);
	EXPECT(test_sent_count == 0);
	utp_close(s);

	utp_socket *conn = test_connect(ctx, &test_ipv4);
	EXPECT(utp_getpeername(conn, NULL, &len) == -1);
	EXPECT(utp_getpeername(conn, (struct sockaddr *)&ss, NULL) == -1);
	utp_destroy(ctx);
}

// A rejected utp_connect() leaves the socket as it was: the caller still owns it, and an open
// connection goes on.
static void rejected_connect(void)
{
	const struct sockaddr *addr = (const struct sockaddr *)&test_ipv4.ss;
	utp_context *ctx = test_context(1452);
	utp_socket *s = utp_create_socket(ctx);
	EXPECT(utp_connect(s, NULL, 0) == -1);
	EXPECT(test_sent_count == 0);
	EXPECT(utp_connect(s, addr, test_ipv4.len) == 0);
	utp_destroy(ctx);

	struct test_conn c = test_syn_sent(&test_ipv4, 1452, 1000);
	EXPECT(utp_connect(c.s, addr, test_ipv4.len) == -1);
	utp_check_timeouts(c.ctx);
	EXPECT(test_on_destroying == 0);
	if (test_on_destroying != 0) {
		utp_destroy(c.ctx);
		return; // c.s is freed
	}

	test_conn_ack(&c, 1000);
	EXPECT(test_on_connect == 1);
	EXPECT(utp_connect(c.s, addr, test_ipv4.len) == -1);
	EXPECT(utp_write(c.s, test_data, 100) == 100);
	EXPECT(test_type_of(test_sent) == TEST_ST_DATA);
	test_conn_ack(&c, 1001); // Nagle holds the FIN while DATA is in flight
	utp_close(c.s);
	EXPECT(test_type_of(test_sent) == TEST_ST_FIN);
	EXPECT(test_error == -1);
	utp_destroy(c.ctx);
}

static uint64_t unknown_callback(utp_callback_arguments *a)
{
	(void)a;
	return 0;
}

// utp_set_callback() with a name below 0, or UTP_ARRAY_SIZE or more, changes nothing.
static void unknown_callback_name(void)
{
	const int names[] = { -1, UTP_ARRAY_SIZE, 1000000 };
	utp_context *ctx = test_context(1452);
	utp_context_set_userdata(ctx, test_data);
	for (size_t i = 0; i < sizeof names / sizeof *names; i++)
		utp_set_callback(ctx, names[i], unknown_callback);
	EXPECT(utp_context_get_userdata(ctx) == test_data);
	utp_destroy(ctx);
}

int main(void)
{
	no_context();
	no_socket();
	wrong_state();
	rejected_connect();
	unknown_callback_name();
	return test_result();
}
