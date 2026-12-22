/*
 * utp_write_ref(): data packets refer to the caller's stream bytes by offset.
 * Each datagram is rebuilt here from the header libutp passes and the bytes
 * of a test-owned stream, the way a caller would send it.
 */
#include "utp_test.h"

#include <string.h>

enum { HEADER = 20, STREAM = 1 << 20 };

static byte stream[STREAM]; // the caller's bytes, by stream offset
static byte received[STREAM]; // the payload of each first transmission, by stream offset

static struct sent_packet {
	unsigned transmissions;
	uint64 offset;
	size_t len;
	int by_ref;
} sent[65536];

static uint16 last_seq;
static uint64 next_offset; // the stream offset after the newest data packet
static uint64 written; // stream bytes written: libutp may hold some unsent
static int tiled; // first transmissions cover the stream with no gap or overlap
static int resend_same; // resends repeat the first transmission's range
static int flags_ok; // by-reference packets carry both flags and a header-only buf
static int ref_probes; // by-reference packets sent as MTU probes
static int bytes_ok; // payload bytes match the stream at their offset
static int copied_after; // data packets sent by copy after utp_write_ref_copy()
static int ref_after; // data packets sent by reference after utp_write_ref_copy()
static int after_copy;

static byte pattern(uint64 offset) { return (byte)(offset * 131 + (offset >> 13)); }

static void on_send(utp_callback_arguments *a)
{
	int const data_seq = test_data_seq(a);
	if (data_seq < 0) return;
	uint16 const seq = (uint16)data_seq;
	struct sent_packet *p = &sent[seq];
	int const by_ref = (a->flags & UTP_UDP_BY_REFERENCE) != 0;
	uint64 offset;
	size_t len;
	const byte *payload;
	// an MTU probe carries padding in an extension, in a copy that is not kept
	size_t const header = a->buf[1] != 0 ? test_data_offset(a->buf, a->len) : HEADER;
	int const probe = (a->flags & UTP_UDP_DONTFRAG) != 0;
	if (by_ref) {
		if (a->len != header || !(probe || (a->flags & UTP_UDP_STABLE_BUFFER)) || a->socket == NULL) flags_ok = 0;
		ref_probes += probe;
		offset = a->ref_offset;
		len = a->ref_len;
		payload = stream + offset;
	} else {
		len = a->len - header;
		payload = a->buf + header;
		offset = p->transmissions ? p->offset : next_offset;
	}
	if (after_copy) {
		if (by_ref) ref_after++;
		else copied_after++;
	}

	if (p->transmissions++ == 0) {
		if (offset != next_offset) tiled = 0;
		p->offset = offset;
		p->len = len;
		p->by_ref = by_ref;
		next_offset = offset + len;
		last_seq = seq;
		memcpy(received + offset, payload, len);
	} else if (p->offset != offset || p->len != len) {
		resend_same = 0;
	}
	for (size_t i = 0; i < len; i++) {
		if (payload[i] != pattern(offset + i)) {
			bytes_ok = 0;
			break;
		}
	}
}

static utp_context *ctx;
static utp_socket *sock;
static struct test_conn conn;

// A connected socket that writes by reference, or by copying. `udp_mtu`: as test_context()'s.
static void open_socket(int by_ref, uint64 udp_mtu)
{
	conn = test_connected(&test_ipv4, udp_mtu, 0, 1000);
	ctx = conn.ctx;
	sock = conn.s;
	test_sendto_hook = on_send;
	if (by_ref) test_expect(utp_setsockopt(sock, UTP_WRITE_REF, 1) == 0, "UTP_WRITE_REF set before any write");
	last_seq = test_seq_of(conn.syn);
	next_offset = written = 0;
	tiled = resend_same = flags_ok = bytes_ok = 1;
	copied_after = ref_after = after_copy = ref_probes = 0;
	memset(sent, 0, sizeof sent);
	memset(received, 0, sizeof received);
	for (size_t i = 0; i < STREAM; i++) stream[i] = pattern(i);
}

static void open_connection(void) { open_socket(1, 0); }

static void ack_all(void)
{
	test_now_ms += 10;
	test_conn_ack(&conn, last_seq);
}

// Write `n` stream bytes by reference, acking after each call; returns the bytes accepted.
static size_t write_ref(size_t n)
{
	size_t done = 0;
	for (int round = 0; round < 1000 && done < n; round++) {
		size_t const want = n - done < 64 * 1024 ? n - done : 64 * 1024;
		ssize_t const w = utp_write_ref(sock, want);
		if (w > 0) done += (size_t)w;
		ack_all();
	}
	written += done;
	return done;
}

static void drain(void)
{
	for (int round = 0; round < 200 && utp_write_ref_acked(sock) < next_offset; round++) ack_all();
	for (int round = 0; round < 50; round++) ack_all();
}

// utp_write_ref_acked() read from UTP_LOG, also while libutp handles an ACK.
static uint64 acked_in_log;
static int acked_in_log_ok;
static void on_log(utp_callback_arguments *a)
{
	(void)a;
	uint64 const acked = utp_write_ref_acked(sock);
	if (acked < acked_in_log) acked_in_log_ok = 0;
	acked_in_log = acked;
}

static void check_tiling(void)
{
	open_connection();
	acked_in_log = 0;
	acked_in_log_ok = 1;
	test_log_hook = on_log;
	size_t const n = write_ref(512 * 1024);
	drain();
	test_expect(n == 512 * 1024, "tiling: all bytes accepted (%zu)", n);
	test_expect(flags_ok, "tiling: by-reference packets carry STABLE_BUFFER (not a probe), a header-only buf and the socket");
	test_expect(ref_probes > 0, "tiling: MTU probes go by reference too (%d)", ref_probes);
	test_expect(tiled, "tiling: first transmissions cover the stream without gap or overlap");
	test_expect(next_offset == n, "tiling: %llu bytes sent for %zu written", (unsigned long long)next_offset, n);
	test_expect(memcmp(received, stream, n) == 0, "tiling: the receiver's bytes match the stream");
	test_expect(utp_write_ref_acked(sock) == n, "tiling: everything acked (%llu)",
		(unsigned long long)utp_write_ref_acked(sock));
	test_expect(acked_in_log_ok, "tiling: utp_write_ref_acked() from UTP_LOG only moves forward (%llu)",
		(unsigned long long)acked_in_log);
	utp_destroy(ctx);
}

static void check_acked_moves_on_ack_only(void)
{
	open_connection();
	(void)write_ref(64 * 1024); // grow the window a little
	drain();
	uint64 const before = utp_write_ref_acked(sock);
	uint16 const first = (uint16)(last_seq + 1);
	ssize_t const w = utp_write_ref(sock, 16 * 1024);
	test_expect(w > 0, "acked: write accepted (%zd)", w);
	test_expect(utp_write_ref_acked(sock) == before, "acked: unchanged by sending (%llu)",
		(unsigned long long)utp_write_ref_acked(sock));
	test_now_ms += 10;
	test_conn_ack(&conn, first);
	test_expect(utp_write_ref_acked(sock) == sent[first].offset + sent[first].len,
		"acked: one ACK moves it past one packet (%llu)", (unsigned long long)utp_write_ref_acked(sock));
	drain();
	utp_destroy(ctx);
}

static void check_resends(void)
{
	open_connection();
	(void)write_ref(128 * 1024);
	drain();

	// selective ACK of everything after `lost`: libutp resends `lost`
	uint16 const lost = (uint16)(last_seq + 1);
	(void)utp_write_ref(sock, 16 * 1024);
	unsigned const before = sent[lost].transmissions;
	uint32 sack = 0;
	for (uint16 seq = (uint16)(lost + 1); seq != (uint16)(last_seq + 1) && seq - lost < 24; seq++) {
		sack |= test_sack_bit((uint16)(lost - 1), seq);
	}
	test_now_ms += 10;
	test_conn_sack(&conn, (uint16)(lost - 1), sack);
	test_expect(sent[lost].transmissions > before, "resend: the lost packet is sent again (%u)", sent[lost].transmissions);

	// a timeout resends the oldest unacked packet: the first one written after a drain
	drain();
	uint16 const timed_out = (uint16)(last_seq + 1);
	(void)utp_write_ref(sock, 4 * 1024);
	unsigned const before_timeout = sent[timed_out].transmissions;
	test_now_ms += 5000;
	utp_check_timeouts(ctx);
	test_expect(sent[timed_out].transmissions > before_timeout, "resend: a timed-out packet is sent again (%u)",
		sent[timed_out].transmissions);

	drain();
	test_expect(resend_same, "resend: every resend repeats its first range");
	test_expect(bytes_ok, "resend: every datagram carries the stream's bytes");
	utp_destroy(ctx);
}

static void check_write_modes(void)
{
	// less than a packet
	enum { N = 500 };
	struct utp_iovec iov = { stream, N };

	// at the 576-byte MTU floor no MTU probe holds the writes back
	open_socket(0, 576);
	test_expect(utp_getsockopt(sock, UTP_WRITE_REF) == 0, "modes: a socket copies by default");
	test_expect(utp_write_ref(sock, N) == -1, "modes: utp_write_ref() refused on a copying socket");
	test_expect(utp_write_ref_copy(sock, &iov, 1) == -1, "modes: utp_write_ref_copy() refused on a copying socket");
	test_expect(utp_write(sock, stream, N) == N, "modes: utp_write() takes the bytes");
	test_expect(utp_setsockopt(sock, UTP_WRITE_REF, 1) == -1, "modes: UTP_WRITE_REF refused after a write");
	utp_destroy(ctx);

	// A zero-byte write writes no stream byte, but queues an empty packet; the second one stays
	// unsent behind the first, and the next write fills it.
	open_socket(0, 576);
	for (int i = 0; i < 2; i++) test_expect(utp_write(sock, stream, 0) == 0, "modes: zero-byte write %d", i);
	test_expect(utp_setsockopt(sock, UTP_WRITE_REF, 1) == 0, "modes: UTP_WRITE_REF set after zero-byte writes");
	test_expect(utp_write_ref(sock, N) == N, "modes: utp_write_ref() after zero-byte writes");
	written = N;
	drain();
	test_expect(flags_ok && bytes_ok && memcmp(received, stream, N) == 0,
		"modes: bytes written by reference after zero-byte writes reach the receiver");
	utp_destroy(ctx);

	open_socket(1, 576);
	test_expect(utp_getsockopt(sock, UTP_WRITE_REF) == 1, "modes: UTP_WRITE_REF reads back");
	test_expect(utp_write(sock, stream, N) == -1, "modes: utp_write() refused on a by-reference socket");
	test_expect(utp_writev(sock, &iov, 1) == -1, "modes: utp_writev() refused on a by-reference socket");
	test_expect(utp_write_ref(sock, N) == N, "modes: utp_write_ref() takes the bytes");
	test_expect(utp_setsockopt(sock, UTP_WRITE_REF, 0) == -1, "modes: the mode stays once written");

	// after utp_write_ref_copy(), libutp holds every unacked byte and the socket copies
	uint64 const acked = utp_write_ref_acked(sock);
	struct utp_iovec rest = { stream + acked, (size_t)(N - acked) };
	test_expect(utp_write_ref_copy(sock, &rest, 1) == 0, "modes: utp_write_ref_copy() takes the rest");
	test_expect(utp_getsockopt(sock, UTP_WRITE_REF) == 0, "modes: the socket copies after utp_write_ref_copy()");
	ssize_t const after = utp_write(sock, stream + N, N);
	test_expect(after == N, "modes: utp_write() takes bytes after the copy (%zd)", after);
	drain();
	test_expect(tiled && bytes_ok && memcmp(received, stream, 2 * N) == 0,
		"modes: the receiver gets both writes in order");
	utp_destroy(ctx);
}

static void check_copy_before_close(void)
{
	open_connection();
	(void)write_ref(64 * 1024);
	drain();
	ssize_t const w = utp_write_ref(sock, 32 * 1024);
	if (w > 0) written += (size_t)w;
	uint64 const acked = utp_write_ref_acked(sock);
	size_t const unacked = (size_t)(written - acked);
	test_expect(unacked > 0, "copy: some bytes unacked (%zu)", unacked);

	// the stream after the ACK point, in two pieces
	struct utp_iovec bad = { stream + acked, unacked - 1 };
	test_expect(utp_write_ref_copy(sock, &bad, 1) == -1, "copy: a wrong length is refused");
	byte held[64 * 1024];
	memcpy(held, stream + acked, unacked);
	struct utp_iovec iov[2] = { { held, 100 }, { held + 100, unacked - 100 } };
	test_expect(utp_write_ref_copy(sock, iov, 2) == 0, "copy: the right length is taken");

	// the caller's bytes are gone; what libutp sends from now on must still be right
	memset(stream + acked, 0xee, unacked);
	memset(held, 0xdd, sizeof held);
	after_copy = 1;
	utp_close(sock);
	test_now_ms += 5000;
	utp_check_timeouts(ctx); // resends what is unacked
	test_expect(copied_after > 0, "copy: unacked data is resent after utp_close() (%d)", copied_after);
	test_expect(ref_after == 0, "copy: nothing is sent by reference after the copy (%d)", ref_after);
	test_expect(bytes_ok, "copy: every datagram carries the stream's bytes");
	utp_destroy(ctx);
}

static void write_some(void)
{
	if (written + 16 * 1024 > STREAM) return;
	ssize_t const w = utp_write_ref(sock, 16 * 1024);
	if (w > 0) written += (size_t)w;
}

// utp_write_ref_copy() replaces each by-reference packet that outgrows the
// pooled 1472-byte buffer, an MTU probe in flight too: the ACK of the copy
// ends the probe
static void check_copy_of_probe(void)
{
	open_socket(1, 16384);
	// lose the ceiling try, so the search ends at the 9000-byte common size
	size_t probes = test_dontfrag_count;
	for (int round = 0; round < 200 && !test_last_mtu("DONE").seen; round++) {
		write_some();
		if (test_dontfrag_count != probes && test_last_mtu("PROBE").current == 16384) {
			conn.probe = test_seq_of(test_dontfrag);
			write_some(); // the packets that SACK the loss
			test_lose_probe_sack(&conn);
		}
		probes = test_dontfrag_count;
		ack_all();
	}
	drain();
	int const floor = test_last_mtu("DONE").floor;
	test_expect(floor > 1472, "copy of probe: the search ends past 1472 bytes (%d)", floor);

	// mtu_reset() keeps that floor, and probes the ceiling again
	test_now_ms += 31 * 60 * 1000;
	probes = test_dontfrag_count;
	write_some();
	test_expect(test_dontfrag_count == probes + 1 && test_last_mtu("PROBE").current == 16384,
		"copy of probe: the probe after the reset is in flight (%d)", test_last_mtu("PROBE").current);

	uint64 const acked = utp_write_ref_acked(sock);
	struct utp_iovec iov = { stream + acked, (size_t)(written - acked) };
	test_expect(utp_write_ref_copy(sock, &iov, 1) == 0, "copy of probe: the unacked bytes are taken");
	ack_all();
	struct test_mtu const m = test_last_mtu("ACK");
	test_expect(m.floor == 16384, "copy of probe: the copy's ACK raises the floor to the probe (%d)", m.floor);
	utp_destroy(ctx);
}

int main(void)
{
	check_tiling();
	check_acked_moves_on_ack_only();
	check_resends();
	check_write_modes();
	check_copy_before_close();
	check_copy_of_probe();
	return test_result();
}
