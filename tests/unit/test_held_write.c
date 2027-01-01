/*
 * utp_read_drained() sends an ACK for a receive window larger than the one the peer was last sent.
 * A packet that is held back has sent the peer nothing, so its window does not count.
 */
#include "utp_test.h"

enum { RCVBUF = 1 << 20 };

static size_t read_buffered;
static uint64_t on_get_read_buffer_size(utp_callback_arguments *a) { (void)a; return read_buffered; }

// Nagle holds the second write, or with UTP_NODELAY a send window with no room for a full packet.
static void check_held_write(const struct test_peer *peer, int nodelay, uint32_t initial_win)
{
	struct test_conn c = test_accept(peer, 77, 500);
	utp_set_callback(c.ctx, UTP_GET_READ_BUFFER_SIZE, on_get_read_buffer_size);
	// UTP_SNDBUF 1: the send window holds one full packet, not one and more
	test_expect(utp_setsockopt(c.s, UTP_RCVBUF, RCVBUF) == 0
			&& utp_setsockopt(c.s, UTP_NODELAY, nodelay) == 0
			&& (!nodelay || utp_setsockopt(c.s, UTP_SNDBUF, 1) == 0),
		"%s, nodelay %d, win %u: set up", peer->name, nodelay, (unsigned)initial_win);
	read_buffered = RCVBUF - initial_win;
	test_send_seq(&c, c.peer_seq++, 100);
	test_expect(test_flush_ack(&c) && test_wnd_size_of(test_sent) == initial_win,
		"%s, nodelay %d, win %u: the ACK advertises %u", peer->name, nodelay,
		(unsigned)initial_win, (unsigned)initial_win);

	size_t before = test_sent_count;
	test_expect(utp_write(c.s, test_data, 10) == 10 && test_sent_count == before + 1
			&& test_type_of(test_sent) == TEST_ST_DATA
			&& test_wnd_size_of(test_sent) == initial_win,
		"%s, nodelay %d, win %u: the first write goes out", peer->name, nodelay,
		(unsigned)initial_win);
	uint16_t const first_seq = test_seq_of(test_sent);

	read_buffered = 0;
	before = test_sent_count;
	test_expect(utp_write(c.s, test_data, 10) == 10 && test_sent_count == before,
		"%s, nodelay %d, win %u: the second write is held", peer->name, nodelay,
		(unsigned)initial_win);
	utp_read_drained(c.s);
	if (initial_win == 0) {
		test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_STATE
				&& test_wnd_size_of(test_sent) == RCVBUF,
			"%s, nodelay %d, win 0: the update goes out at once", peer->name, nodelay);
	} else {
		test_expect(test_sent_count == before && test_flush_ack(&c)
				&& test_wnd_size_of(test_sent) == RCVBUF,
			"%s, nodelay %d, win %u: the update is scheduled", peer->name, nodelay,
			(unsigned)initial_win);
	}

	// Releasing the held packet stamps the current window onto its header.
	uint32_t const after_win = RCVBUF - 4096;
	read_buffered = RCVBUF - after_win;
	before = test_sent_count;
	test_conn_ack(&c, first_seq);
	test_expect(test_sent_count == before + 1 && test_type_of(test_sent) == TEST_ST_DATA
			&& test_seq_of(test_sent) == (uint16_t)(first_seq + 1)
			&& test_wnd_size_of(test_sent) == after_win,
		"%s, nodelay %d, win %u: the released packet advertises the current window", peer->name,
		nodelay, (unsigned)initial_win);
	utp_destroy(c.ctx);
}

static void check_all(const struct test_peer *peer)
{
	check_held_write(peer, 0, 0);
	check_held_write(peer, 1, 0);
	check_held_write(peer, 0, 2000);
	check_held_write(peer, 1, 2000);
}

int main(void)
{
	return test_each_family(check_all);
}
