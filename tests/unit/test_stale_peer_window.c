#include "utp_test.h"

// The MTU search's floor: every packet is full-size, and none is an MTU probe.
enum { HEADER = 20, UDP_MTU = 576, DATA_SIZE = UDP_MTU - HEADER };

// A socket connected to test_ipv4; the peer acks its SYN.
static struct test_conn connected(void) { return test_connected(&test_ipv4, UDP_MTU, 0, 1000); }

// A packet from the peer, with the peer's timestamp `usec`; a DATA packet
// carries one byte. The harness's own packets take the timestamp from
// test_now_ms, which also drives our own clock.
struct peer_pkt { int type; uint16_t seq, ack; uint32_t window, usec, sack; };
static void receive(const struct test_conn *c, struct peer_pkt p)
{
	struct test_pkt t = test_conn_pkt(c, p.type, p.seq);
	t.ack_nr = p.ack;
	t.window = p.window;
	t.tv_usec = p.usec;
	t.sack = p.sack;
	t.sack_len = p.sack ? 4 : 0;
	if (p.type == TEST_ST_DATA) {
		t.data = test_data;
		t.len = 1;
	}
	test_receive_pkt(c->ctx, c->peer, &t);
}

// A STATE packet from the peer that acks up to `ack_nr` with a receive
// window of `window` bytes.
static void receive_window(struct test_conn *c, uint16_t ack_nr, uint32_t window)
{
	struct test_pkt t = test_conn_pkt(c, TEST_ST_STATE, c->peer_seq);
	t.ack_nr = ack_nr;
	t.window = window;
	test_receive_pkt(c->ctx, c->peer, &t);
}

static void stale_data_packet(void)
{
	struct test_conn c = connected();
	uint16_t const ack = test_seq_of(c.syn);

	// The harness's STATE packets carry seq_nr 100, so the peer's next DATA
	// is 100. Leave a gap there, so both later packets stay in the reorder
	// buffer. The replay of 101 carries the earlier open window.
	struct peer_pkt const old = { TEST_ST_DATA, 101, ack, 64 * 1024, 0, 0 };
	struct peer_pkt const current = { TEST_ST_DATA, 102, ack, 0, 0, 0 };
	receive(&c, old);
	receive(&c, current);
	receive(&c, old);
	size_t const before = test_sent_count;
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == 0 && test_sent_count == before,
		"an older DATA packet cannot reopen a zero receive window");

	test_conn_ack(&c, ack);
	size_t const reopened = test_sent_count;
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE &&
		test_sent_count == reopened + 1 && test_sent_len == UDP_MTU,
		"a current STATE packet reopens the window");

	utp_destroy(c.ctx);
}

// A keepalive acks one packet less than the peer has (send_keep_alive()).
// When the ACK that opened the peer's window was lost and the application does
// not write, so that no window probe goes out, only the keepalive tells us.
static void keepalive_reopens_window(void)
{
	struct test_conn c = connected();

	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE, "the first packet goes out");
	uint16_t const last = test_seq_of(test_sent);
	// The peer's buffer is full: it acks all we sent, with room for less
	// than one packet.
	receive_window(&c, last, 100);
	// The ACK before it arrives after it, and acks one packet less, as a keepalive does. The peer
	// sent it 1 ms earlier, or in the same tick of its clock.
	for (uint32_t age = 0; age <= 1000; age += 1000)
		receive(&c, (struct peer_pkt){ TEST_ST_STATE, 100, (uint16_t)(last - 1), 1 << 20,
			(uint32_t)(test_now_ms + 1) * 1000 - age, 0 }); // the harness clock is 1 ms ahead
	size_t const before = test_sent_count;
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == 0 && test_sent_count == before,
		"a window of 100 bytes holds back a full packet");

	// The ACK that opens the window is lost. 29 s later the peer's
	// keepalive acks `last - 1`, with the open window.
	test_now_ms += 29000;
	utp_check_timeouts(c.ctx);
	receive_window(&c, (uint16_t)(last - 1), 1 << 20);
	size_t const reopened = test_sent_count;
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE &&
		test_sent_count == reopened + 1,
		"a keepalive reopens a window lost with the peer's last ACK");

	utp_destroy(c.ctx);
}

static size_t read_buffered;
static uint64_t on_get_read_buffer_size(utp_callback_arguments *a)
{
	(void)a;
	return read_buffered;
}
static uint32_t window_of(const uint8_t *pkt)
{
	return (uint32_t)pkt[12] << 24 | (uint32_t)pkt[13] << 16 | (uint32_t)pkt[14] << 8 | pkt[15];
}

// A resend advertises our receive window as it is now, not as it was when
// the packet was built: a peer may take the window from any packet.
static void resend_advertises_current_window(void)
{
	read_buffered = 0;
	struct test_conn c = connected();
	utp_set_callback(c.ctx, UTP_GET_READ_BUFFER_SIZE, on_get_read_buffer_size);
	int const rcvbuf = utp_getsockopt(c.s, UTP_RCVBUF);

	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE &&
		window_of(test_sent) == (uint32_t)rcvbuf, "the first send advertises the whole buffer");
	uint16_t const seq = test_seq_of(test_sent);

	// The application stops reading; the packet is lost and times out.
	read_buffered = (size_t)rcvbuf - 1000;
	size_t const before = test_sent_count;
	// well past the RTO, which is 3 s at most here
	test_now_ms += 10000;
	utp_check_timeouts(c.ctx);
	test_expect(test_sent_count > before && test_seq_of(test_sent) == seq &&
		window_of(test_sent) == 1000,
		"the resend advertises the current window: %u (want 1000)", window_of(test_sent));

	utp_destroy(c.ctx);
}

// Two SACKs with the same ack_nr, swapped by the network: the older one
// carries the window from before the peer buffered more out-of-order data.
static void reordered_sack(void)
{
	struct test_conn c = connected();
	uint16_t acked = test_seq_of(c.syn);
	// grow the congestion window past three packets
	for (int round = 0; round < 10; round++) {
		(void)utp_write(c.s, test_data, DATA_SIZE);
		test_now_ms += 10;
		acked = test_seq_of(test_sent);
		test_conn_ack(&c, acked);
	}

	test_expect(utp_write(c.s, test_data, 3 * DATA_SIZE) == 3 * DATA_SIZE,
		"three packets go out");
	// The first packet is lost. The peer SACKs the second, then the third,
	// with less room each time. Its 32-bit clock wraps between the two.
	uint32_t const bit2 = test_sack_bit(acked, (uint16_t)(acked + 2));
	uint32_t const bit3 = test_sack_bit(acked, (uint16_t)(acked + 3));
	uint32_t const before_wrap = 0xffffff00, after_wrap = 0x100;
	receive(&c, (struct peer_pkt){ TEST_ST_STATE, 100, acked, DATA_SIZE, after_wrap, bit2 | bit3 });
	size_t const before = test_sent_count;
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == 0 && test_sent_count == before,
		"a window of one packet, with one in flight, holds back the next");
	receive(&c, (struct peer_pkt){ TEST_ST_STATE, 100, acked, 1 << 20, before_wrap, bit2 });
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == 0 && test_sent_count == before,
		"an older SACK with the same ack_nr, sent before the clock wrapped, cannot reopen the window");

	// The window can come from a DATA packet, too: a SACK sent before it
	// is just as old.
	receive(&c, (struct peer_pkt){ TEST_ST_DATA, 101, acked, DATA_SIZE, after_wrap + 2000, 0 });
	receive(&c, (struct peer_pkt){ TEST_ST_STATE, 100, acked, 1 << 20, after_wrap + 1000, bit2 | bit3 });
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == 0 && test_sent_count == before,
		"a SACK older than the DATA packet the window came from cannot reopen the window");

	// After 71.6 minutes the clock has wrapped again, and a newer ACK looks
	// more than 1 s older.
	receive(&c, (struct peer_pkt){ TEST_ST_STATE, 100, acked, 1 << 20, after_wrap - 2000000, bit2 | bit3 });
	test_expect(utp_write(c.s, test_data, DATA_SIZE) == DATA_SIZE && test_sent_count == before + 1,
		"an ACK more than 1 s behind is newer, and reopens the window");

	utp_destroy(c.ctx);
}

int main(void)
{
	stale_data_packet();
	keepalive_reopens_window();
	resend_advertises_current_window();
	reordered_sack();
	return test_result();
}
