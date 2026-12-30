#include "utp_test.h"

#include <string.h>

enum { UDP_MTU = 1452 };

static const struct test_sent_packet *last_sent(void)
{
	return test_sent_nth(test_sent_count - 1);
}

// The last packet sent is flagged stable, and its buffer still holds the
// bytes sent after the callback returned.
static void check_stable(int type)
{
	const struct test_sent_packet *p = last_sent();
	test_expect(test_type_of(test_sent) == type && (p->flags & UTP_UDP_STABLE_BUFFER) &&
		memcmp(p->buf, test_sent, test_sent_len) == 0,
		"packet type %d retains its bytes after the send callback", type);
}

static void check_scoped(int type, const char *what)
{
	test_expect(test_type_of(test_sent) == type && !(last_sent()->flags & UTP_UDP_STABLE_BUFFER),
		"%s uses callback-scoped storage", what);
}

int main(void)
{
	utp_context *ctx = test_context(UDP_MTU);
	// test_connected() would hide the SYN: build the connection here
	struct test_conn c = { .ctx = ctx, .s = test_connect(ctx, &test_ipv4), .peer = &test_ipv4, .peer_seq = 100 };
	check_stable(TEST_ST_SYN);
	memcpy(c.syn, test_sent, sizeof c.syn);
	c.conn_id = test_conn_id_of(c.syn);
	test_conn_ack(&c, test_seq_of(c.syn));
	test_conn_grow(&c, 3);

	// The search's first probe went out as the window grew: padded, from a
	// copy libutp frees after the send
	int probes = 0, probes_scoped = 1;
	for (size_t i = test_sent_count > TEST_HISTORY ? test_sent_count - TEST_HISTORY : 0; i < test_sent_count; i++) {
		const struct test_sent_packet *p = test_sent_nth(i);
		if (p->flags & UTP_UDP_DONTFRAG) {
			++probes;
			probes_scoped &= !(p->flags & UTP_UDP_STABLE_BUFFER);
		}
	}
	test_expect(probes != 0 && probes_scoped, "%d MTU probes, all callback-scoped", probes);

	// Keep the pointers as a caller batching sends would. Later sends do
	// not overwrite a datagram still in the batch.
	size_t const before = test_sent_count;
	uint16_t first;
	size_t const n = test_conn_fill(&c, &first);
	int intact = n >= 2;
	for (size_t i = before; i < test_sent_count; i++) {
		const struct test_sent_packet *p = test_sent_nth(i);
		if (test_type_of(p->head) == TEST_ST_DATA && !(p->flags & UTP_UDP_DONTFRAG))
			intact &= (p->flags & UTP_UDP_STABLE_BUFFER) && memcmp(p->buf, p->head, sizeof p->head) == 0;
	}
	test_expect(intact, "%zu DATA packets stay intact in a batch", n);

	test_conn_ack(&c, test_seq_of(test_sent_nth(test_sent_count - 1)->head));

	struct test_pkt incoming = test_conn_pkt(&c, TEST_ST_DATA, c.peer_seq);
	incoming.data = test_data;
	incoming.len = 1;
	test_receive_pkt(ctx, &test_ipv4, &incoming);
	utp_issue_deferred_acks(ctx);
	check_scoped(TEST_ST_STATE, "standalone ACK");

	// The same DATA from another address is for no socket: a RESET
	test_receive_pkt(ctx, &test_ipv6, &incoming);
	check_scoped(TEST_ST_RESET, "socketless RESET");

	utp_close(c.s);
	check_stable(TEST_ST_FIN);

	utp_destroy(ctx);
	return test_result();
}
