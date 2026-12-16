/*
 * Two contexts, a sender and a receiver, joined by an in-memory link that
 * drops datagrams larger than a path MTU. The sender's MTU probes reach a
 * receiving libutp, which must skip their padding and deliver the data
 * intact, and the search must end at the largest common size the path
 * carries, or within 16 bytes of the path when no common size is below the
 * host's MTU. The sweep
 * over host UDP MTUs gives probe paddings from 12 bytes to a few hundred,
 * among them those write_padding() splits with one byte left over (268 and
 * 525).
 */
#include "utp_test.h"

#include <string.h>

enum { MAX_DGRAM = 2400, QUEUE = 1024 };

struct dgram {
	int to_receiver;
	size_t len;
	byte buf[MAX_DGRAM];
};

static struct dgram queue[QUEUE];
static size_t queue_head, queue_len;
static size_t path_mtu;
// drop the next probe whatever its size, as a random loss would
static int drop_probe;
// with drop_probe: only a probe of this many bytes; 0 is any size
static size_t drop_len;
static utp_context *sender, *receiver;
static size_t received, wrong;
static int paddings[MAX_DGRAM];

// The stream's bytes: offset * 7 + (offset >> 11), which repeats every
// 512 KiB. One period, and a write's worth past it, so any write or read
// is a slice: built once, compared with memcmp().
enum { PERIOD = 512 * 1024, WRITE = 8192 };
static byte pattern[PERIOD + WRITE];

static void init_pattern(void)
{
	for (size_t i = 0; i < sizeof pattern; i++) pattern[i] = (byte)(i * 7 + (i >> 11));
}

static uint64 on_sendto(utp_callback_arguments *a)
{
	int const to_receiver = a->context == sender;
	if (a->len > MAX_DGRAM) test_expect(0, "loopback: a %zu-byte datagram fits the link", a->len);
	if (a->len > path_mtu || a->len > MAX_DGRAM || queue_len == QUEUE) return 0;
	if (drop_probe && (a->flags & UTP_UDP_DONTFRAG) && (drop_len == 0 || a->len == drop_len)) {
		drop_probe = 0;
		return 0;
	}
	if (to_receiver && (a->flags & UTP_UDP_DONTFRAG)) {
		// the padding: its extension chain, less the header; 0 if malformed
		size_t const off = test_data_offset(a->buf, a->len);
		paddings[off ? off - TEST_HEADER : 0] = 1;
	}
	struct dgram *d = &queue[(queue_head + queue_len++) % QUEUE];
	d->to_receiver = to_receiver;
	d->len = a->len;
	memcpy(d->buf, a->buf, a->len);
	return 0;
}

// libutp drops an incoming SYN unless the context has an accept callback
static uint64 on_accept(utp_callback_arguments *a)
{
	(void)a;
	return 0;
}

static uint64 on_read(utp_callback_arguments *a)
{
	for (size_t done = 0; done < a->len;) {
		size_t const at = (received + done) % PERIOD;
		size_t const n = a->len - done < PERIOD - at ? a->len - done : PERIOD - at;
		if (memcmp(a->buf + done, pattern + at, n) != 0)
			for (size_t i = 0; i < n; i++) wrong += a->buf[done + i] != pattern[at + i];
		done += n;
	}
	received += a->len;
	utp_read_drained(a->socket);
	return 0;
}

// Delivers what was queued before the call; replies wait for the next one.
static void deliver(const struct test_peer *peer)
{
	for (size_t n = queue_len; n > 0; n--) {
		struct dgram const d = queue[queue_head];
		queue_head = (queue_head + 1) % QUEUE;
		queue_len--;
		test_receive(d.to_receiver ? receiver : sender, peer, d.buf, d.len);
	}
	utp_issue_deferred_acks(receiver);
	utp_issue_deferred_acks(sender);
}

// Sends over a path of `path` bytes until the MTU search is done and every
// byte written is received; returns the sender's floor, or 0.
static int transfer(const struct test_peer *peer, uint64 udp_mtu, size_t path)
{
	receiver = test_context(udp_mtu);
	utp_context_set_option(receiver, UTP_LOG_MTU, 0);
	utp_set_callback(receiver, UTP_SENDTO, on_sendto);
	utp_set_callback(receiver, UTP_ON_ACCEPT, on_accept);
	utp_set_callback(receiver, UTP_ON_READ, on_read);
	sender = test_context(udp_mtu);
	utp_set_callback(sender, UTP_SENDTO, on_sendto);
	// utp_connect() leaves fast_resend_seq_nr at 1, and selective_ack()
	// resends nothing when seq_nr starts more than half the space away from
	// it: each lost probe would cost a timeout. Start near it: the SYN at 1000.
	test_set_random(sender, 999);
	queue_head = queue_len = 0;
	path_mtu = path;
	received = wrong = 0;

	utp_socket *s = test_connect(sender, peer);
	size_t written = 0;
	for (int ms = 0; ms < 60 * 1000; ms++) {
		int const done = test_last_mtu("DONE").seen;
		if (done && received == written) break;
		if (!done) written += (size_t)utp_write(s, pattern + written % PERIOD, WRITE);
		// a millisecond on the link: libutp grows its window only on a
		// non-zero delay
		test_now_ms++;
		deliver(peer);
		utp_check_timeouts(sender);
		utp_check_timeouts(receiver);
	}
	struct test_mtu const done = test_last_mtu("DONE");
	test_expect(done.seen && received == written && wrong == 0,
		"loopback %s: udp mtu %u, path %zu: search done, %zu of %zu bytes received, %zu wrong",
		peer->name, (unsigned)udp_mtu, path, received, written, wrong);
	utp_destroy(sender);
	utp_destroy(receiver);
	return done.floor;
}

static void check(const struct test_peer *peer, int floor, uint64 udp_mtu, size_t path)
{
	int const got = transfer(peer, udp_mtu, path);
	size_t const want = path < udp_mtu ? path : (size_t)udp_mtu;
	int const ipv6 = peer == &test_ipv6;
	int least = (int)want - 16;
	if (test_common_size(ipv6, floor + TEST_PROBE_PADDING_MIN, (int)udp_mtu, 0) != 0) {
		int const common = test_common_size(ipv6, floor + TEST_PROBE_PADDING_MIN, (int)want + 1, 0);
		least = common != 0 ? common : floor;
	}
	test_expect(got >= floor && (size_t)got <= want && got >= least,
		"loopback %s: udp mtu %u, path %zu: floor %d", peer->name, (unsigned)udp_mtu, path, got);
}

static void sweep(const struct test_peer *peer, int floor)
{
	memset(paddings, 0, sizeof paddings);
	// From 24 bytes over the floor, where a full packet has room for the
	// 12-byte smallest padding, to a probe padding of 550 bytes. A step of 7
	// keeps the run short, and cycles through the path widths below.
	for (uint64 udp_mtu = (uint64)floor + 24; udp_mtu <= (uint64)floor + 1100; udp_mtu += 7) {
		// a path 0, 40 or 80 bytes narrower than the host's MTU: probes are lost
		size_t const narrower = (size_t)udp_mtu - (udp_mtu % 3) * 40;
		check(peer, floor, udp_mtu, narrower > (size_t)floor ? narrower : (size_t)floor);
	}
	// the first probe, at the ceiling udp_mtu, has 268 or 525 bytes of padding
	check(peer, floor, (uint64)floor + 268, (size_t)floor + 268);
	check(peer, floor, (uint64)floor + 525, (size_t)floor + 525);
	// a 1472-byte IP path (6in4 over PPPoE) below an Ethernet host: the
	// search ends 12 bytes under it, and probes it then
	int const overhead = test_ip_overhead(peer);
	check(peer, floor, (uint64)(1500 - overhead), (size_t)(1472 - overhead));
	// the first probe, at the ceiling, lost for another reason than its size:
	// the search goes on below it, and still ends at the largest common size,
	// or within 16 bytes of the path
	drop_probe = 1;
	check(peer, floor, (uint64)floor + 400, (size_t)floor + 400);
	test_expect(!drop_probe, "loopback %s: the first probe was dropped", peer->name);
	test_expect(paddings[268] && paddings[525], "loopback %s: probes with 268 and 525 bytes of padding delivered",
		peer->name);
}

// The first probe, at a host ceiling of 2000 bytes IP that is also the
// path's, is lost once at random: the search tries the ceiling again, and
// does not end at Ethernet's size below it.
static void check_ceiling_first_try_lost(void)
{
	drop_probe = 1;
	int const got = transfer(&test_ipv4, 2000 - 28, 2000 - 28);
	test_expect(!drop_probe && got >= 1989 - 28, "loopback ceiling first try lost: floor %d (want %d or more)", got,
		1989 - 28);
}

// An IPv4 Ethernet host on a narrower path of `path` bytes IP, with the
// 1280-byte probe lost once at random: the search tries it again, and does
// not end at SLIP's size below it.
static void check_1280_dropped(int path, int least)
{
	drop_probe = 1;
	drop_len = 1280 - 28;
	int const got = transfer(&test_ipv4, 1500 - 28, (size_t)(path - 28));
	drop_len = 0;
	test_expect(!drop_probe && got >= least, "loopback 1280 dropped, path %d: floor %d (want %d or more)", path, got,
		least);
}

int main(void)
{
	init_pattern();
	sweep(&test_ipv4, 576);
	sweep(&test_ipv6, 1232);
	check_ceiling_first_try_lost();
	check_1280_dropped(1492, 1458);
	check_1280_dropped(1472, 1444);
	check_1280_dropped(1420, 1387);
	return test_result();
}
