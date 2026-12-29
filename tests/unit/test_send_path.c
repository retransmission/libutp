/*
 * The send path of utp_write(): every byte it accepts goes out once, in
 * order, within the send limit, also when a UTP_SENDTO callback lowers
 * UTP_SNDBUF in the middle of a run of packets, when a write fills a
 * partial packet that Nagle holds, when a run reaches the most packets in
 * flight, when all but one of as many wait for room in UTP_SNDBUF, and when
 * a write follows a packet that waits; after a timeout, every lost packet
 * goes out again.
 */
#include "utp_test.h"

#include <string.h>

enum { HEADER = 20 };

// MAX_FLIGHT_PACKETS in utp_socket.h
enum { MAX_FLIGHT = 1 + 252 * 8, FLIGHT_BUFFER = 4 << 20 };

// Data packets seen by the hook, by seq_nr; length is the payload.
static unsigned transmissions[65536];
static size_t length[65536];
static uint16_t acked;      // every seq_nr up to this one is acked
static uint16_t last_seq;   // the newest data packet sent
static int in_order;      // first transmissions came in seq_nr order
static size_t max_in_flight;
static size_t payload_sent;
static size_t wrong_bytes; // payload bytes that differ from the stream written
static int lossy;                 // the peer misses the first transmission of each new packet
static unsigned char lost[65536]; // seq_nrs whose first transmission the peer missed
static int resends_now;           // resends seen since the counter was last cleared

static utp_socket *hook_socket;
static int hook_lower_after; // lower UTP_SNDBUF after this many data packets, 0: never
static int hook_new_sndbuf;
static int sends_since_lowered; // data packets sent after UTP_SNDBUF was lowered, -1: not lowered yet
static size_t sndbuf_limit; // UTP_SNDBUF after lowering

// Byte `offset` of the stream the tests write; not periodic within a packet.
static uint8_t stream_byte(size_t offset) { return (uint8_t)((offset * 2654435761u) >> 24); }

static size_t stream_written; // bytes utp_write() has accepted

// utp_write() `len` bytes of the stream; returns what it accepted.
static ssize_t write_stream_bytes(utp_socket *s, size_t len)
{
	static uint8_t buf[64 * 1024];
	if (len > sizeof buf) len = sizeof buf;
	for (size_t i = 0; i < len; i++) buf[i] = stream_byte(stream_written + i);
	ssize_t const n = utp_write(s, buf, len);
	if (n > 0) stream_written += (size_t)n;
	return n;
}

static size_t in_flight(void)
{
	size_t sum = 0;
	for (uint16_t seq = (uint16_t)(acked + 1); seq != (uint16_t)(last_seq + 1); seq++) {
		sum += length[seq];
	}
	return sum;
}

static void on_send(utp_callback_arguments *a)
{
	int const data_seq = test_data_seq(a);
	if (data_seq < 0) return;
	uint16_t const seq = (uint16_t)data_seq;
	// newer than last_seq: a first transmission; seq_nr wraps in a long test
	int const first = (int16_t)(seq - last_seq) > 0;
	if (first) transmissions[seq] = 0;
	if (transmissions[seq]++ > 0) resends_now++;
	if (first) {
		if (seq != (uint16_t)(last_seq + 1)) in_order = 0;
		last_seq = seq;
		// an MTU probe carries padding in an extension
		size_t const off = a->buf[1] != 0 ? test_data_offset(a->buf, a->len) : HEADER;
		length[seq] = a->len - off;
		for (size_t i = 0; i < length[seq]; i++) {
			wrong_bytes += a->buf[off + i] != stream_byte(payload_sent + i);
		}
		payload_sent += length[seq];
		lost[seq] = (unsigned char)lossy;
	}
	size_t const now = in_flight();
	if (now > max_in_flight) max_in_flight = now;

	if (sends_since_lowered >= 0) {
		sends_since_lowered++;
		test_expect(now <= sndbuf_limit,
			"after UTP_SNDBUF is lowered, %zu bytes in flight stay within %zu", now, sndbuf_limit);
	}
	if (hook_lower_after > 0) hook_lower_after--;
	else return;
	if (hook_lower_after == 0) {
		utp_setsockopt(hook_socket, UTP_SNDBUF, hook_new_sndbuf);
		sndbuf_limit = (size_t)hook_new_sndbuf;
		sends_since_lowered = 0;
	}
}

static struct test_conn conn; // the connection open_connection() made

// A connected socket to IPv4, with the hook installed and the bookkeeping reset.
// `udp_mtu`: as test_context()'s.
static utp_socket *open_connection(utp_context **ctx, uint64_t udp_mtu)
{
	conn = test_connected(&test_ipv4, udp_mtu, 0, 1000);
	*ctx = conn.ctx;
	test_sendto_hook = on_send;
	acked = test_seq_of(conn.syn);
	last_seq = acked;
	in_order = 1;
	max_in_flight = 0;
	payload_sent = 0;
	wrong_bytes = 0;
	stream_written = 0;
	hook_socket = conn.s;
	hook_lower_after = 0;
	sends_since_lowered = -1;
	memset(transmissions, 0, sizeof transmissions);
	memset(length, 0, sizeof length);
	memset(lost, 0, sizeof lost);
	lossy = 0;
	return conn.s;
}

static void ack_all(void)
{
	test_now_ms += 10;
	acked = last_seq;
	test_conn_ack(&conn, acked);
}

// ACK every packet up to the first one the peer has not received.
static void ack_received(void)
{
	test_now_ms += 10;
	while (acked != last_seq && transmissions[(uint16_t)(acked + 1)] > lost[(uint16_t)(acked + 1)]) acked++;
	test_conn_ack(&conn, acked);
}

// Write until one write sends a run of at least 8 packets; returns the bytes accepted.
static size_t warm_up(utp_socket *s, const char *what)
{
	size_t accepted = 0;
	int run = 0;
	for (int round = 0; round < 200 && run < 8; round++) {
		uint16_t const before = last_seq;
		ssize_t const n = write_stream_bytes(s, sizeof test_data);
		if (n > 0) accepted += (size_t)n;
		run = (uint16_t)(last_seq - before);
		ack_all();
	}
	test_expect(run >= 8, "%s: a write sends a run of 8 packets after warm-up (%d)", what, run);
	return accepted;
}

// Write `total` bytes, acking everything sent after each write; returns the bytes accepted.
static size_t write_stream(utp_socket *s, size_t total)
{
	size_t accepted = 0;
	for (int round = 0; round < 2000 && accepted < total; round++) {
		size_t const want = total - accepted < sizeof test_data ? total - accepted : sizeof test_data;
		ssize_t const n = write_stream_bytes(s, want);
		if (n > 0) accepted += (size_t)n;
		ack_all();
	}
	// let the last packets out: ACKs open the window for what utp_write() queued
	for (int round = 0; round < 100 && payload_sent < stream_written; round++) {
		ack_all();
	}
	return accepted;
}

static void check_peer_window(void)
{
	utp_context *ctx;
	utp_socket *s = open_connection(&ctx, 0);
	test_peer_window = 8 * 1400;
	test_conn_ack(&conn, acked);

	size_t const total = 512 * 1024;
	size_t const accepted = write_stream(s, total);
	test_expect(accepted == total, "peer window: all %zu bytes accepted (%zu)", total, accepted);
	test_expect(payload_sent == accepted, "peer window: %zu bytes sent for %zu accepted", payload_sent, accepted);
	test_expect(wrong_bytes == 0, "peer window: the payload is the stream written (%zu bytes differ)", wrong_bytes);
	test_expect(in_order, "peer window: packets first sent in seq_nr order");
	test_expect(max_in_flight <= test_peer_window,
		"peer window: at most %u bytes in flight (%zu)", test_peer_window, max_in_flight);
	int resent = 0;
	for (size_t i = 0; i < 65536; i++) resent += transmissions[i] > 1;
	test_expect(resent == 0, "peer window: no packet sent twice without loss (%d)", resent);
	utp_destroy(ctx);
}

static void check_sndbuf_lowered_in_callback(void)
{
	utp_context *ctx;
	utp_socket *s = open_connection(&ctx, 0);

	size_t accepted = warm_up(s, "lowered UTP_SNDBUF");

	// the next run lowers UTP_SNDBUF to two packets after its third packet
	hook_lower_after = 3;
	hook_new_sndbuf = 2 * 1400;
	ssize_t const n = write_stream_bytes(s, sizeof test_data);
	if (n > 0) accepted += (size_t)n;
	test_expect(sends_since_lowered == 0,
		"lowered UTP_SNDBUF: no packet sent in the same run after it (%d)", sends_since_lowered);

	// the rest of the run waits for room; the ACK makes it, with nothing more written
	uint16_t const before_ack = last_seq;
	ack_all();
	test_expect(last_seq != before_ack, "lowered UTP_SNDBUF: the ACK sends what the run left unsent");

	accepted += write_stream(s, 256 * 1024);
	test_expect(payload_sent == accepted, "lowered UTP_SNDBUF: %zu bytes sent for %zu accepted", payload_sent, accepted);
	test_expect(in_order, "lowered UTP_SNDBUF: packets first sent in seq_nr order");
	utp_destroy(ctx);
}

// The peer misses a whole run. The retransmission timeout and the ACKs after it resend every
// packet of it, including those behind the point where flush_packets() had stopped.
static void check_resend_after_timeout(void)
{
	utp_context *ctx;
	utp_socket *s = open_connection(&ctx, 0);
	size_t accepted = warm_up(s, "timeout");

	uint16_t const first = (uint16_t)(last_seq + 1);
	lossy = 1;
	ssize_t const n = write_stream_bytes(s, sizeof test_data);
	lossy = 0;
	if (n > 0) accepted += (size_t)n;
	uint16_t const last = last_seq;
	test_expect(last != (uint16_t)(first - 1), "timeout: the write sends packets");

	// The timeout resends the oldest packet, and the ACKs after it the rest.
	for (int round = 0; round < 400 && acked != last_seq; round++) {
		// over TIMEOUT_CHECK_INTERVAL (500 ms), so every round checks timeouts
		test_now_ms += 600;
		utp_check_timeouts(ctx);
		ack_received();
	}
	test_expect(acked == last_seq, "timeout: every packet acked (%u of %u)", acked, last_seq);
	int not_resent = 0;
	for (uint16_t seq = first; seq != (uint16_t)(last + 1); seq++)
		not_resent += transmissions[seq] < 2;
	test_expect(not_resent == 0, "timeout: every lost packet resent (%d not)", not_resent);

	accepted += write_stream(s, 64 * 1024);
	test_expect(payload_sent == accepted, "timeout: %zu bytes sent for %zu accepted", payload_sent, accepted);
	utp_destroy(ctx);
}

// A write ends in a partial packet, which Nagle holds while other packets are in flight. The next
// write fills that packet first, then sends a run of full packets.
static void check_write_onto_held_packet(void)
{
	utp_context *ctx;
	// at the 576-byte MTU floor no MTU probe is sent, so every full packet has one size
	utp_socket *s = open_connection(&ctx, 576);
	uint16_t const first_data = (uint16_t)(acked + 1);
	warm_up(s, "held packet");
	for (int round = 0; round < 10 && payload_sent < stream_written; round++) ack_all();
	size_t const packet = length[first_data];

	write_stream_bytes(s, 4 * packet + packet / 2);
	test_expect(stream_written - payload_sent == packet / 2,
		"held packet: Nagle holds the partial last packet (%zu bytes unsent)", stream_written - payload_sent);

	// ACK all but the newest packet: it stays in flight, so Nagle keeps holding the partial one
	test_now_ms += 10;
	acked = (uint16_t)(last_seq - 1);
	test_conn_ack(&conn, acked);
	test_expect(stream_written - payload_sent == packet / 2,
		"held packet: still held after the ACK (%zu bytes unsent)", stream_written - payload_sent);

	uint16_t const before = last_seq;
	write_stream_bytes(s, 8 * packet);
	test_expect((uint16_t)(last_seq - before) == 8,
		"held packet: the write sends the filled packet and 7 more (%d)", (uint16_t)(last_seq - before));

	write_stream(s, 64 * 1024);
	test_expect(payload_sent == stream_written,
		"held packet: %zu bytes sent for %zu accepted", payload_sent, stream_written);
	test_expect(in_order, "held packet: packets first sent in seq_nr order");
	test_expect(wrong_bytes == 0, "held packet: the payload is the stream written (%zu bytes differ)", wrong_bytes);
	utp_destroy(ctx);
}

// Buffers for more than a full flight: the default UTP_SNDBUF and peer window are too small.
static void take_full_flight(utp_socket *s)
{
	test_expect(utp_setsockopt(s, UTP_SNDBUF, FLIGHT_BUFFER) == 0, "UTP_SNDBUF is set");
	test_peer_window = FLIGHT_BUFFER;
}

// A run stops at MAX_FLIGHT packets in flight, with no packet left waiting. An ACK of one packet
// makes the socket writable, with room for one more.
static void check_full_flight(void)
{
	utp_context *ctx;
	// at the 576-byte MTU floor no MTU probe is sent
	utp_socket *s = open_connection(&ctx, 576);
	take_full_flight(s);
	size_t const packet = 576 - HEADER;

	// ACK after 50 ms: max_send_window() then allows more than a full flight of packets.
	// The window grows by a few packets per round trip. Write whole packets, so no partial
	// packet takes a slot.
	int flight_full = 0;
	for (int round = 0; round < 400 && !flight_full; round++) {
		for (int w = 0; w < 64 && write_stream_bytes(s, 64 * packet) == (ssize_t)(64 * packet); w++) {
		}
		flight_full = (uint16_t)(last_seq - acked) == MAX_FLIGHT;
		if (flight_full) break;
		test_now_ms += 50;
		acked = last_seq;
		test_conn_ack(&conn, acked);
	}
	test_expect(flight_full, "full flight: %u packets in flight", (uint16_t)(last_seq - acked));
	test_expect(payload_sent == stream_written, "full flight: no packet waits (%zu bytes unsent)",
		stream_written - payload_sent);

	uint16_t const before = last_seq;
	int const writable = test_on_writable;
	uint32_t const limited_ms = utp_get_stats(s)->cwnd_limited_ms;
	test_now_ms += 50;
	test_conn_ack(&conn, acked); // acks nothing new
	test_expect(test_on_writable == writable, "full flight: not writable");
	acked = (uint16_t)(acked + 1);
	test_conn_ack(&conn, acked);
	test_expect(test_on_writable == writable + 1, "full flight: writable after an ACK of one packet");
	uint32_t const waited_ms = utp_get_stats(s)->cwnd_limited_ms - limited_ms;
	test_expect(waited_ms == 50, "full flight: %u ms count as waiting for the send window", waited_ms);
	ssize_t const n = write_stream_bytes(s, 64 * packet);
	test_expect(n == (ssize_t)packet && last_seq == (uint16_t)(before + 1),
		"full flight: after an ACK of one packet, one more goes out (%zd bytes accepted)", n);
	test_expect(payload_sent == stream_written,
		"full flight: %zu bytes sent for %zu accepted", payload_sent, stream_written);
	test_expect(in_order, "full flight: packets first sent in seq_nr order");
	test_expect(wrong_bytes == 0, "full flight: the payload is the stream written (%zu bytes differ)", wrong_bytes);
	utp_destroy(ctx);
}

// A small packet in flight leaves UTP_SNDBUF room for a small write, but not for a full packet:
// MAX_FLIGHT packets are queued and only that one is sent. The rest are not in flight, so they go
// out as soon as there is room.
// Not a small peer window: a write counts the bytes that wait behind one.
static void check_full_unsent_queue(void)
{
	utp_context *ctx;
	utp_socket *s = open_connection(&ctx, 576);
	take_full_flight(s);
	size_t const packet = 576 - HEADER;
	for (int round = 0; round < 400 && test_max_window < (long)(MAX_FLIGHT * packet); round++) {
		while (write_stream_bytes(s, 64 * packet) > 0) {
		}
		test_now_ms += 50;
		acked = last_seq;
		test_conn_ack(&conn, acked);
	}

	int const sndbuf = utp_getsockopt(s, UTP_SNDBUF);
	utp_setsockopt(s, UTP_SNDBUF, (int)packet);
	write_stream_bytes(s, 100);
	test_expect(payload_sent == stream_written && last_seq == (uint16_t)(acked + 1),
		"unsent queue: one small packet in flight");
	size_t const sent_before = payload_sent;
	while (write_stream_bytes(s, 100) > 0) {
	}
	test_expect(payload_sent == sent_before && stream_written - sent_before > (MAX_FLIGHT - 2) * packet,
		"unsent queue: %zu bytes wait, %zu sent", stream_written - payload_sent, payload_sent - sent_before);

	utp_setsockopt(s, UTP_SNDBUF, sndbuf);
	test_conn_ack(&conn, acked);
	// Nagle holds the last packet, which is not full, while others are in flight
	test_expect((uint16_t)(last_seq - acked) == MAX_FLIGHT - 1,
		"unsent queue: %u packets go out when there is room", (uint16_t)(last_seq - acked));
	ack_all();
	test_expect(payload_sent == stream_written,
		"unsent queue: %zu bytes sent for %zu accepted", payload_sent, stream_written);
	test_expect(in_order, "unsent queue: packets first sent in seq_nr order");
	test_expect(wrong_bytes == 0, "unsent queue: the payload is the stream written (%zu bytes differ)", wrong_bytes);
	utp_destroy(ctx);
}

// A UTP_SNDBUF lowered in a run leaves its last packet waiting, and raising it sends nothing. The
// next write must count that packet: it accepts only what the window takes with it.
// UTP_SNDBUF is raised to 32 packets, so that the window limits that write, not its size.
static void check_write_behind_waiting_packet(void)
{
	utp_context *ctx;
	// at the 576-byte MTU floor no MTU probe is sent, so every full packet has one size
	utp_socket *s = open_connection(&ctx, 576);
	size_t const packet = 576 - HEADER;
	warm_up(s, "waiting packet");
	write_stream(s, 256 * 1024);

	hook_lower_after = 7;
	hook_new_sndbuf = (int)(7 * packet);
	write_stream_bytes(s, 8 * packet);
	test_expect(stream_written - payload_sent == packet,
		"waiting packet: one packet waits (%zu bytes unsent)",
		stream_written - payload_sent);

	utp_setsockopt(s, UTP_SNDBUF, (int)(32 * packet));
	sends_since_lowered = -1;
	write_stream_bytes(s, sizeof test_data);
	test_expect(payload_sent == stream_written,
		"waiting packet: the write leaves no full packet unsent (%zu bytes)",
		stream_written - payload_sent);
	utp_destroy(ctx);
}

// The peer misses a run that a lowered UTP_SNDBUF left half unsent, and the retransmission
// timeout resends its first packet. From then on ACKs alone, with no write and no other
// timeout, send the resends and the rest of the run.
static void check_unsent_run_after_timeout(void)
{
	utp_context *ctx;
	utp_socket *s = open_connection(&ctx, 0);
	warm_up(s, "unsent run");

	hook_lower_after = 3;
	hook_new_sndbuf = 2 * 1400;
	lossy = 1;
	write_stream_bytes(s, sizeof test_data);
	lossy = 0;
	test_expect(payload_sent < stream_written, "unsent run: the run is left half unsent");
	// in_flight() counts the lost packets, which libutp's window drops at the timeout
	sends_since_lowered = -1;

	// the retransmission timeout is at most 3000 ms here
	uint16_t const before = last_seq;
	resends_now = 0;
	test_now_ms += 3000;
	utp_check_timeouts(ctx);
	test_expect(resends_now > 0 && last_seq == before, "unsent run: the timeout resends, and sends nothing new");

	for (int round = 0; round < 200 && payload_sent < stream_written; round++) ack_received();
	test_expect(payload_sent == stream_written,
		"unsent run: ACKs send the rest (%zu bytes sent for %zu accepted)", payload_sent, stream_written);
	utp_destroy(ctx);
}

int main(void)
{
	check_peer_window();
	check_sndbuf_lowered_in_callback();
	check_write_onto_held_packet();
	check_full_flight();
	check_full_unsent_queue();
	check_write_behind_waiting_packet();
	check_unsent_run_after_timeout();
	check_resend_after_timeout();
	return test_result();
}
