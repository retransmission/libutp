/*
 * Helpers for libutp's unit tests.
 *
 * A test drives libutp through its public API with fake callbacks: a clock
 * the test sets, a UDP MTU the test sets, and a sendto that keeps the last
 * packet sent. MTU search state is read back from the UTP_LOG_MTU lines.
 * The test plays the remote peer: it builds BEP 29 packets and hands them
 * to libutp.
 */
#ifndef UTP_TEST_H
#define UTP_TEST_H

#include <libutp/utp.h>

#ifndef _WIN32
#include <netinet/in.h>
#endif

#include <stdio.h> // __MINGW_PRINTF_FORMAT

// BEP 29 packet types, and the size of the header every packet starts with.
enum {
	TEST_ST_DATA, TEST_ST_FIN, TEST_ST_STATE, TEST_ST_RESET, TEST_ST_SYN,
	TEST_HEADER = 20
};

// Header fields, big-endian on the wire: type and version (byte 0), first
// extension (1), connection id (2), timestamp (4), timestamp difference (8),
// receive window (12), seq_nr (16), ack_nr (18).
uint16_t test_be16(const uint8_t *p);
uint32_t test_be32(const uint8_t *p);
int test_type_of(const uint8_t *pkt);
uint16_t test_conn_id_of(const uint8_t *pkt);
uint32_t test_tv_usec_of(const uint8_t *pkt);
uint32_t test_reply_micro_of(const uint8_t *pkt);
uint32_t test_wnd_size_of(const uint8_t *pkt);
uint16_t test_ack_of(const uint8_t *pkt);

// Inputs the fake callbacks return.
extern uint64_t test_udp_mtu;
// How often UTP_GET_UDP_MTU was asked since test_context()
extern size_t test_udp_mtu_calls;
extern uint64_t test_now_ms;
// UTP_GET_MICROSECONDS adds this to test_now_ms * 1000; test_context() sets it to 0
extern uint64_t test_now_extra_us;
// Advance the fake clocks by `us` microseconds, keeping ms and us aligned.
void test_advance_us(uint64_t us);
// The arrival time test_receive() passes to utp_process_udp_received(); 0: unknown.
extern uint64_t test_received_us;

// The last packet libutp sent, and the last one it sent with
// UTP_UDP_DONTFRAG (an MTU probe).
extern uint8_t test_sent[2048];
extern size_t test_sent_len;
extern uint8_t test_dontfrag[2048];
extern size_t test_dontfrag_len;

// Every packet sent since test_context(): how many, their bytes, and how
// many were sent with UTP_UDP_DONTFRAG.
extern size_t test_sent_count, test_sent_bytes, test_dontfrag_count;
// Packets sent with UTP_UDP_FRAGMENT since test_context(), and the length of
// the last one.
extern size_t test_fragment_count, test_fragment_len;

// The UTP_SENDTO callback that keeps all of the above; a test that sets its
// own calls it.
uint64_t test_on_sendto(utp_callback_arguments *a);

// The start of every packet sent since test_context(): its header and the
// first 10 bytes of a selective ACK, if there is one. Only the last
// TEST_HISTORY are kept.
enum { TEST_HISTORY = 256 };
struct test_sent_packet {
	uint8_t head[32];
	size_t len;
	uint32_t flags; // UTP_SENDTO's flags
	const uint8_t *buf; // UTP_SENDTO's buf; valid later only with UTP_UDP_STABLE_BUFFER
};
// Packet `n` (0: the first) of the test_sent_count sent.
const struct test_sent_packet *test_sent_nth(size_t n);

// The last "max_window:<n>" logged at UTP_LOG_NORMAL (congestion control and
// timeouts log it), or -1.
extern long test_max_window;
// "Packet timeout" lines logged since test_context()
extern size_t test_timeouts;
// How many times "Tail loss probe repaired" was logged.
extern size_t test_tlp_repairs;

// What test_track() records; test_context() resets it.
extern utp_socket *test_accepted; // the last socket UTP_ON_ACCEPT got
extern int test_accept_count;
extern uint8_t test_read[64 * 1024]; // UTP_ON_READ's bytes, in order
extern size_t test_read_len;
extern int test_on_connect, test_on_writable, test_on_eof, test_on_destroying; // UTP_ON_STATE_CHANGE counts
// Called with each UTP_ON_STATE_CHANGE after it is counted, if set; the test
// that sets it clears it
extern void (*test_on_state)(utp_socket *s, int state);
extern int test_error; // UTP_ON_ERROR's error code, or -1

// Record accepts, reads, state changes and errors on `ctx`.
void test_track(utp_context *ctx);

// Make UTP_GET_RANDOM return `first`, then first + 1, and so on.
void test_set_random(utp_context *ctx, uint32_t first);

// Called at the end of every UTP_SENDTO, after the fields above are
// updated; test_context() clears it.
extern void (*test_sendto_hook)(utp_callback_arguments *a);

// Called at the end of every UTP_LOG; test_context() clears it.
extern void (*test_log_hook)(utp_callback_arguments *a);

// A peer address, by family.
struct test_peer {
	const char *name;
	struct sockaddr_storage ss;
	socklen_t len;
};
extern struct test_peer test_ipv4, test_ipv6, test_v4_mapped;

// `peer`'s address on another port.
struct test_peer test_other_port(const struct test_peer *peer);

// Each peer, with the floor its MTU search starts at.
struct test_family {
	const struct test_peer *peer;
	int floor;
};
enum { TEST_FAMILIES = 3 };
extern const struct test_family test_families[TEST_FAMILIES];
// The floor test_families gives `peer`.
int test_family_floor(const struct test_peer *peer);
// The packets of a first flight at that floor (RFC 5681, 3.1): 3 of more than 1095 bytes for
// test_ipv6, 4 otherwise.
size_t test_initial_packets(const struct test_peer *peer);

// The IP and UDP headers of a datagram to `peer`: 28 bytes, 48 for test_ipv6.
int test_ip_overhead(const struct test_peer *peer);

// MTU_PROBE_TRIES and MTU_PROBE_LATE_MAX in utp_socket.h, PROBE_PADDING_MIN
enum { TEST_MTU_PROBE_TRIES = 2, TEST_MTU_PROBE_LATE_MAX = 2, TEST_PROBE_PADDING_MIN = 12 };

// MTU search state from the last "MTU [<tag>]" log line.
struct test_mtu {
	int seen;
	int floor, ceiling, current;
};

// A context with the fake callbacks and UTP_LOG_MTU on; resets the inputs
// to a UDP MTU of `udp_mtu` and a clock of 1000 ms. A `udp_mtu` of 0 keeps
// libutp's default UTP_GET_UDP_MTU.
utp_context *test_context(uint64_t udp_mtu);

// A socket connecting to `peer`; test_sent holds its SYN.
utp_socket *test_connect(utp_context *ctx, const struct test_peer *peer);

// Hand `len` bytes to libutp as a datagram from `peer`.
void test_receive(utp_context *ctx, const struct test_peer *peer, const uint8_t *buf, size_t len);

// A packet the peer sends: test_pkt() fills in the peer's clock for the
// timestamp, a 1 ms timestamp difference, test_peer_window and no extensions;
// the test may change any field before test_receive_pkt().
struct test_pkt {
	int type;
	uint16_t conn_id;
	uint32_t tv_usec, reply_micro, window;
	uint16_t seq_nr, ack_nr;
	uint64_t sack; // selective ACK bits (bit i: seq_nr ack_nr + 2 + i)
	int sack_len; // bytes of selective ACK: 0 (none), 4 or 8; up to 255 with `mask`
	const uint8_t *mask; // the selective ACK's bytes in place of `sack`, or NULL
	int ext; // type of one more extension, 3 or more (unknown); 0 for none
	const uint8_t *data;
	size_t len;
};
enum { TEST_REPLY_MICRO = 1000 }; // the timestamp difference that test_pkt() reports
struct test_pkt test_pkt(int type, uint16_t conn_id, uint16_t seq_nr, uint16_t ack_nr);
void test_receive_pkt(utp_context *ctx, const struct test_peer *peer, const struct test_pkt *p);
// The TEST_HEADER bytes of `p`'s header, with `ext` as the first extension's type.
void test_put_header(uint8_t *pkt, const struct test_pkt *p, int ext);

// A packet's seq_nr.
uint16_t test_seq_of(const uint8_t *pkt);
// The seq_nr of a data packet passed to UTP_SENDTO, or -1 for any other packet.
int test_data_seq(const utp_callback_arguments *a);
// The receive window test_pkt() advertises; test_context() sets it to 1 MiB.
extern uint32_t test_peer_window;
// The selective-ACK bit for `seq`, in a STATE packet that acks up to `ack_nr`.
uint32_t test_sack_bit(uint16_t ack_nr, uint16_t seq);

// 64 KiB of 'x', for utp_write().
extern uint8_t test_data[64 * 1024];

// Walks an MTU probe's extension chain: extension bits, then padding
// extensions of zeros. Returns where the data starts, or 0 if the chain is
// not that.
size_t test_data_offset(const uint8_t *pkt, size_t len);

// A connection between libutp and the test, which plays the peer.
struct test_conn {
	utp_context *ctx;
	utp_socket *s;
	const struct test_peer *peer;
	uint8_t syn[20]; // the SYN, or the SYN-ACK for a connection libutp accepted
	uint16_t probe;
	uint16_t conn_id; // the connection id in the peer's packets
	uint16_t peer_seq; // the seq_nr of the peer's next DATA or FIN
	uint16_t peer_ack; // the ack_nr in the peer's packets
};


// A connection libutp opens to `peer`, on a context with test_track(): its
// SYN has seq_nr `syn_seq` and receive id syn_seq - 1.
struct test_conn test_syn_sent(const struct test_peer *peer, uint64_t udp_mtu, uint16_t syn_seq);
// The same, and `rtt_ms` later the peer's SYN-ACK (seq_nr 100) acks it.
struct test_conn test_connected(const struct test_peer *peer, uint64_t udp_mtu, uint64_t rtt_ms, uint16_t syn_seq);

// A connection `peer` opened to libutp, on a context with test_track() and
// a UDP MTU of 1452: a SYN with connection id `id` and seq_nr `seq`, which
// libutp answered with a SYN-ACK.
struct test_conn test_accept(const struct test_peer *peer, uint16_t id, uint16_t seq);

// A packet of `type` the peer sends on the connection, numbered `seq`.
struct test_pkt test_conn_pkt(const struct test_conn *c, int type, uint16_t seq);
// The peer sends DATA numbered `seq`, of `len` bytes of 'a' + seq % 26, up to
// sizeof test_data. This does not advance c->peer_seq, and libutp drops a
// test_conn_ack() as old once it has read the DATA of that number.
void test_send_seq(struct test_conn *c, uint16_t seq, size_t len);
// The peer sends a packet of `type` numbered `seq`, with the string `data` as
// its payload; NULL for none.
void test_send_str(struct test_conn *c, int type, uint16_t seq, const char *data);
// A STATE packet from the peer that acks up to `ack_nr`, selectively acks
// `sack` (4 or 8 bytes of bits, 0 for none), and reports a timestamp
// difference of `reply_micro`, 0 for no delay sample.
void test_conn_state(struct test_conn *c, uint16_t ack_nr, uint64_t sack, uint32_t reply_micro);
// Fill libutp's delay history with `reply_micro`, without acking a packet or
// changing test_peer_window. The history keeps the last three samples, and
// libutp takes the lowest.
void test_conn_set_delay(struct test_conn *c, uint32_t reply_micro);
// test_conn_state() with the timestamp difference of test_pkt().
void test_conn_sack(struct test_conn *c, uint16_t ack_nr, uint32_t sack);
void test_conn_ack(struct test_conn *c, uint16_t ack_nr);
// An ICMP port unreachable that quotes the header of `pkt`, a packet of `c`.
void test_conn_icmp(const struct test_conn *c, const uint8_t *pkt);

// Send libutp's deferred ACK; returns whether there was one.
int test_flush_ack(struct test_conn *c);
// The selective ACK's mask in the last packet sent, or NULL; its length in
// bytes, or 0, goes in `len`.
const uint8_t *test_sent_sack(size_t *len);
// The first 32 bits of that mask, or 0; its length goes in `len` if that is
// not NULL.
uint32_t test_sack_of_sent(size_t *len);
// How many bits of that mask are set; `len` as for test_sack_of_sent().
size_t test_sack_bit_count(size_t *len);

// Write test_data until the window is full; returns how many packets went
// out, and the seq_nr of the first in `first` (meaningless if none did).
size_t test_conn_fill(struct test_conn *c, uint16_t *first);
// `rounds` times: fill the window, then ack all of it 10 ms later.
void test_conn_grow(struct test_conn *c, int rounds);
// Fill the window, and `rtt_ms` later ack all of it with a timestamp
// difference of `delay_us`; returns max_window after the ACK.
long test_conn_round_trip(struct test_conn *c, uint64_t rtt_ms, uint32_t delay_us);
// BEP 29's change of the window for an ACK of `acked` bytes at a queueing delay of `delay_us`: 3000
// bytes per round trip, times the distance from the target. `round_trip` is what a round trip acks:
// the window, or the flight if that is larger.
double test_ledbat_gain(size_t acked, size_t round_trip, uint32_t delay_us, uint32_t target_us);
// Lose `lost`: ACK up to the packet before it and selectively ACK the three
// after it, which makes libutp resend it.
void test_conn_sack_lost(struct test_conn *c, uint16_t lost);
// Lose c->probe with test_conn_sack_lost(), and ACK everything sent before
// that 10 ms later.
void test_lose_probe_sack(struct test_conn *c);
// Lose c->probe: an ACK of the packet before it, then 3 duplicates.
void test_lose_probe_dupack(struct test_conn *c);

// Write `len` bytes of test_data and ACK everything sent, `acks` times 10 ms
// apart (a second ACK lets a tail Nagle held go out and be acked), until a
// new probe goes out. Leaves the probe unacked; sets c->probe and returns
// it.
uint16_t test_write_until_probe(struct test_conn *c, size_t len, int acks);
// test_write_until_probe() with all of test_data, past the search's first
// try at the ceiling `udp_mtu`: that probe is lost twice (MTU_PROBE_TRIES)
// by a selective ACK, everything else acked, and the next probe, the first
// of the binary search, is the one left out. Returns it.
uint16_t test_skip_ceiling_try(struct test_conn *c, uint64_t udp_mtu);
// test_connected() at `syn_seq`, then test_skip_ceiling_try().
struct test_conn test_probe_out(const struct test_peer *peer, uint64_t udp_mtu, uint16_t syn_seq);
// A connection whose search is done at the 1452-byte ceiling, all acked.
struct test_conn test_done_at_ceiling(const struct test_peer *peer);
// After a timeout (each ACK resends at least one packet): ACK everything
// sent, 10 ms apart, until an ACK sends nothing, so the packets built at the
// old floor are gone. A failed check after 50 ACKs. Returns
// test_fragment_count.
size_t test_ack_old_packets(struct test_conn *c);
// The largest common link MTU (MTU_COMMON_SIZES in utp_mtu.cpp) as UDP
// payload in [lo, hi), or 0 if there is none.
int test_common_size(int ipv6, int lo, int hi);
// The first probe after the ceiling try at test_context(1452)'s ceiling:
// 1252 (an IPv6-minimum link, 1280 bytes) for IPv4; for IPv6, whose floor
// 1232 is that size, 1412 (1460 bytes, the median common size).
int test_first_probe(int floor);

// The last "ICMP ..." line logged since test_context(), or "".
const char *test_last_icmp(void);

// The last "MTU [<tag>]" line logged since test_context(), e.g. "RESET".
struct test_mtu test_last_mtu(const char *tag);
// The search state in one "MTU [<tag>] ..." line.
struct test_mtu test_parse_mtu(const char *line);

// Report one check; -1 means "any value".
void test_expect_mtu(const char *what, const struct test_peer *peer, const char *tag,
	int floor, int ceiling, int current);
// Check that the periodic MTU search was postponed by 30 minutes from now:
// no search starts after 12 minutes, and one starts by 31 minutes.
void test_expect_search_delayed(struct test_conn *c, const char *what);
// On MinGW, format(printf) can mean MSVCRT's formats, which have no %zu: use the
// ones that its stdio.h says printf() takes.
#if defined(__MINGW_PRINTF_FORMAT)
__attribute__((format(__MINGW_PRINTF_FORMAT, 2, 3)))
#elif defined(__GNUC__)
__attribute__((format(printf, 2, 3)))
#endif
void test_expect(int ok, const char *format, ...);

// Exit status for main(): 1 if any check failed.
int test_result(void);

// Run `checks` for each peer of test_families; returns test_result().
int test_each_family(void (*checks)(const struct test_peer *peer));

#endif
