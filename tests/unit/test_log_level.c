// UTP_LOG gives each line's level in `type`.
#include "utp_test.h"

#include <string.h>

static int mtu_lines, normal_lines, debug_lines;

static void on_line(utp_callback_arguments *a)
{
	const char *line = (const char *)a->buf;
	int level;
	if (strstr(line, "MTU [") != NULL) {
		level = UTP_LOG_MTU;
		mtu_lines++;
	} else if (strstr(line, "UTP_Connect") != NULL) {
		level = UTP_LOG_NORMAL;
		normal_lines++;
	} else if (a->socket == NULL) {
		level = UTP_LOG_DEBUG; // only a UTP_DEBUG_LOGGING build logs these
		debug_lines++;
	} else {
		return;
	}
	test_expect(a->type == level, "type %d, expected %d: %s", a->type, level, line);
}

int main(void)
{
	utp_context *ctx = test_context(1452);
	utp_context_set_option(ctx, UTP_LOG_DEBUG, 1);
	test_log_hook = on_line;
	test_connect(ctx, &test_ipv4);
	test_receive(ctx, &test_ipv4, (const uint8_t *)"x", 1);
	test_expect(mtu_lines > 0, "an MTU line was logged");
	test_expect(normal_lines > 0, "a UTP_Connect line was logged");
#if UTP_DEBUG_LOGGING
	test_expect(debug_lines > 0, "a debug line was logged");
#else
	(void)debug_lines;
#endif
	utp_destroy(ctx);
	return test_result();
}
