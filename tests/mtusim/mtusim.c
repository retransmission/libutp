/*
 * Path MTU scenarios for the libutp MTU stack. Two libutp contexts on one
 * fake clock, 5 ms each way; A connects to B and writes bytes of 0x5a (zero
 * bytes would decode as BitTorrent keep-alives). The link from A to B has an
 * IP MTU; a datagram over it is dropped if A sent it with UTP_UDP_DONTFRAG
 * (and, with -i, answered by ICMP "fragmentation needed" 5 ms later), and
 * otherwise delivered as if fragmented, or dropped with -F.
 *
 * Every packet sent goes to a pcap (LINKTYPE_RAW, IPv4 or IPv6/UDP, port
 * 6881), and a line per packet to stdout: time since the SYN, UDP payload
 * size, IP size, DF, data bytes, selective ACK. A's UTP_LOG_MTU lines come
 * in between, marked with a dot.
 *
 *   mtusim [options] <out.pcap>
 *     -6          IPv6 (fd00::1, fd00::2; with -l ::1)
 *     -l          loopback addresses (127.0.0.1 / ::1): for the default UTP_GET_UDP_MTU
 *     -u N        UTP_GET_UDP_MTU returns N (default: libutp's own)
 *     -U MS:N     ... and N from MS ms after the SYN
 *     -p N        path IP MTU (default 65535)
 *     -P MS:N     ... and N from MS ms after the SYN
 *     -i          send ICMP for a dropped DF datagram
 *     -F          drop a non-DF datagram over the path MTU too
 *     -D          A sets DF on every datagram (Linux IP_PMTUDISC_DO), except
 *                 one sent with UTP_UDP_FRAGMENT
 *     -d N        drop A's Nth DATA packet once (1-based)
 *     -b BYTES    bytes A writes at connect (default 100000)
 *     -w MS:BYTES bytes A writes MS ms after the SYN
 *     -t MS       run time after the SYN (default 5000)
 *     -r MS       one-way delay (default 5)
 *     -q          print only the MTU log, ICMP, errors and the end
 *     -L R[:B]    drop each A -> B DATA packet with probability R; a drop
 *                 drops the next B-1 DATA packets sent within 1 ms too
 *                 (burst, default 1)
 *     -s SEED     seed for -L (default 1)
 *     -W MS       repeat the -w write every MS ms
 *     -A R        drop each B -> A packet (ACK) with probability R
 *     -I R        drop each ICMP report with probability R
 *     -J MS       add 0 to MS ms of delay to each packet: the link reorders
 * -A, -I and -J each draw from their own stream, seeded by -s, so adding one
 * does not change which packets -L drops.
 * The last line, "stats:", sums up the MTU search for scripts.
 *
 * Built with the tests, as <build>/tests/mtusim/mtusim; runs.sh repeats it
 * over seeds, and mtusim-regress.sh compares two builds over regress.yaml.
 * Read the capture: tshark -r - -d udp.port==6881,bt-utp < out.pcap
 */
#include <libutp/utp.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>

enum { MAXQ = 8192, MAXPKT = 9216, START_MS = 1000 };
static uint64 DELAY_MS = 5; // one way, -r

static uint64 now_ms;
static FILE *pcap;
static utp_context *ctx_a, *ctx_b;
static struct sockaddr_storage addr_a, addr_b;
static socklen_t addr_len;
static int ipv6;
// utp_connect() draws the receive id, then seq_nr: A starts at seq 100, close enough
// to fast_resend_seq_nr = 1 that SACK resends work without PR #15
static uint32 random_a = 99, random_b = 20000;
static int data_a, drop_at, icmp, frag_drop, all_df, quiet;
static size_t floor_pkts, data_pkts; // A's DATA packets, and those no bigger than 576 + 20
static long udp_mtu = -1, udp_mtu2 = -1, path_mtu = 65535, path_mtu2 = -1;
static uint64 udp_mtu_at, path_mtu_at, write2_at, end_ms = 5000;
static size_t total = 100000, total2, written;
static byte payload[1 << 22];
static utp_socket *sock_a;
static double loss_rate;
static int loss_burst = 1, burst_left;
static uint64 burst_ms; // a burst drops only packets sent within 1 ms of its first
static long seed = 1;
static uint64 write_every; // -W: repeat the -w write every this many ms
static double ack_loss, icmp_loss; // -A, -I
static uint64 jitter_ms; // -J
static unsigned short ack_rng[3], icmp_rng[3], jitter_rng[3];
static size_t writes2; // -w writes so far
// DF DATA packets that reached B, MTU [ACK] lines, the first [DONE]
static size_t probes_delivered, probe_acks;
static long done_floor = -1, last_floor = -1;
static uint64 done_ms;

struct pkt { uint64 due; int to_b; int icmp_mtu; size_t len; byte buf[MAXPKT]; };
static struct pkt queue[MAXQ];
static int nq;

static double t(void) { return (double)(now_ms - START_MS) / 1000.0; }
static int ip_overhead(void) { return ipv6 ? 48 : 28; }
static long cur_path_mtu(void) { return path_mtu2 >= 0 && now_ms - START_MS >= path_mtu_at ? path_mtu2 : path_mtu; }

static const byte *in_addr(const struct sockaddr_storage *s)
{
	return ipv6 ? (const byte *)&((const struct sockaddr_in6 *)s)->sin6_addr
		    : (const byte *)&((const struct sockaddr_in *)s)->sin_addr;
}

static void pcap_put(const void *buf, size_t len)
{
	if (fwrite(buf, len, 1, pcap) != 1) { perror("pcap"); exit(1); }
}

static void pcap_write(int from_a, const byte *buf, size_t len)
{
	byte ip[48] = { 0 };
	size_t const iph = ipv6 ? 40 : 20, tot = iph + 8 + len;
	byte *udp = ip + iph;
	if (ipv6) {
		ip[0] = 0x60;
		ip[4] = (byte)((8 + len) >> 8); ip[5] = (byte)(8 + len);
		ip[6] = 17; ip[7] = 64;
		memcpy(ip + 8, in_addr(from_a ? &addr_a : &addr_b), 16);
		memcpy(ip + 24, in_addr(from_a ? &addr_b : &addr_a), 16);
	} else {
		ip[0] = 0x45;
		ip[2] = (byte)(tot >> 8); ip[3] = (byte)tot;
		ip[8] = 64; ip[9] = 17;
		memcpy(ip + 12, in_addr(from_a ? &addr_a : &addr_b), 4);
		memcpy(ip + 16, in_addr(from_a ? &addr_b : &addr_a), 4);
		uint32 sum = 0;
		for (int i = 0; i < 20; i += 2) sum += (uint32)(ip[i] << 8 | ip[i + 1]);
		while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
		ip[10] = (byte)(~sum >> 8); ip[11] = (byte)~sum;
	}
	udp[0] = 0x1a; udp[1] = 0xe1; udp[2] = 0x1a; udp[3] = 0xe1; // 6881 -> 6881
	udp[4] = (byte)((8 + len) >> 8); udp[5] = (byte)(8 + len);
	uint32 rec[4] = { (uint32)(now_ms / 1000), (uint32)(now_ms % 1000 * 1000), (uint32)tot, (uint32)tot };
	pcap_put(rec, sizeof rec);
	pcap_put(ip, iph + 8);
	pcap_put(buf, len);
}

static const char *type_name(int t)
{
	static const char *names[] = { "DATA", "FIN", "STATE", "RESET", "SYN" };
	return t < 5 ? names[t] : "?";
}

static void enqueue(int to_b, const byte *buf, size_t len, int icmp_mtu, uint64 delay)
{
	if (nq == MAXQ || len > MAXPKT) { (void)fprintf(stderr, "queue full or packet too big\n"); exit(1); }
	struct pkt *p = &queue[nq++];
	p->due = now_ms + delay;
	p->to_b = to_b;
	p->icmp_mtu = icmp_mtu;
	p->len = len;
	memcpy(p->buf, buf, len);
}

static uint64 on_sendto(utp_callback_arguments *a)
{
	int const from_a = a->context == ctx_a;
	int const type = a->buf[0] >> 4;
	int const df = (a->flags & UTP_UDP_DONTFRAG) != 0 || (all_df && from_a && !(a->flags & UTP_UDP_FRAGMENT));
	long const ip_len = (long)a->len + ip_overhead();
	int const big = from_a && ip_len > cur_path_mtu();
	int drop = from_a && type == 0 && ++data_a == drop_at;
	if (!from_a && ack_loss > 0 && erand48(ack_rng) < ack_loss) drop = 1;
	if (from_a && type == 0 && !drop && loss_rate > 0) {
		if (burst_left > 0 && now_ms - burst_ms <= 1) { burst_left--; drop = 1; }
		else if (drand48() < loss_rate) { burst_left = loss_burst - 1; burst_ms = now_ms; drop = 1; }
	}
	const char *note = drop ? "  dropped" : "";
	if (!drop && big) {
		drop = df || frag_drop;
		note = df ? "  dropped: over the path MTU" : frag_drop ? "  dropped: over the path MTU, no DF" : "  fragmented";
	}
	unsigned const ack_nr = (unsigned)(a->buf[18] << 8 | a->buf[19]);
	size_t hdr = 20;
	char sack[256] = "", pad[64] = "";
	// Extension chain: byte 1 names the first, each starts {next, len}.
	for (int ext = a->buf[1]; ext != 0 && hdr + 2 <= a->len;) {
		int const next = a->buf[hdr], len = a->buf[hdr + 1];
		if (ext == 1) {
			// Bit i set: ack_nr + 2 + i received.
			int run = -1;
			for (int i = 0; i <= len * 8; i++) {
				int const set = i < len * 8 && (a->buf[hdr + 2 + i / 8] >> (i % 8) & 1);
				if (set && run < 0) run = i;
				if (!set && run >= 0) {
					size_t const n = strlen(sack);
					unsigned const lo = (ack_nr + 2 + run) & 0xffff, hi = (ack_nr + 1 + i) & 0xffff;
					if (lo == hi)
						(void)snprintf(sack + n, sizeof sack - n, "%s%u", n ? "," : "  sack ", lo);
					else
						(void)snprintf(sack + n, sizeof sack - n, "%s%u-%u", n ? "," : "  sack ", lo, hi);
					run = -1;
				}
			}
		}
		hdr += 2 + (size_t)len;
		ext = next;
	}
	if (hdr > 20 && type == 0) (void)snprintf(pad, sizeof pad, "  ext %zu", hdr - 20);
	pcap_write(from_a, a->buf, a->len);
	if (from_a && type == 0) { data_pkts++; if (a->len <= 596) floor_pkts++; }
	if (!quiet) printf("%8.3f  %-6s  %-5s  seq %5u  ack %5u  udp %4zu  ip %4ld%s  data %4zu%s%s%s\n", t(),
		from_a ? "A -> B" : "B -> A", type_name(type), (unsigned)(a->buf[16] << 8 | a->buf[17]),
		ack_nr, a->len, ip_len, df ? " DF" : "   ", a->len - hdr, pad, sack, note);
	if (!drop && from_a && type == 0 && df) probes_delivered++;
	uint64 const delay = DELAY_MS + (jitter_ms ? (uint64)(erand48(jitter_rng) * (double)(jitter_ms + 1)) : 0);
	if (!drop)
		enqueue(from_a, a->buf, a->len, 0, delay);
	else if (big && df && icmp && !(icmp_loss > 0 && erand48(icmp_rng) < icmp_loss))
		enqueue(0, a->buf, a->len, (int)cur_path_mtu(), delay);
	return 0;
}

static uint64 on_log(utp_callback_arguments *a)
{
	if (a->context != ctx_a) return 0;
	const char *m = strstr((const char *)a->buf, "MTU");
	if (m && strncmp(m, "MTU [ACK]", 9) == 0) probe_acks++;
	if (m && strncmp(m, "MTU [DONE]", 10) == 0) {
		const char *f = strstr(m, "floor:");
		last_floor = f ? strtol(f + 6, NULL, 10) : -1;
		if (done_floor < 0) { done_floor = last_floor; done_ms = now_ms - START_MS; }
	}
	printf("%8.3f            ·  A: %s\n", t(), m ? m : (const char *)a->buf);
	return 0;
}

static uint64 on_udp_mtu(utp_callback_arguments *a)
{
	(void)a;
	return (uint64)(udp_mtu2 >= 0 && now_ms - START_MS >= udp_mtu_at ? udp_mtu2 : udp_mtu);
}

static uint64 on_ms(utp_callback_arguments *a) { (void)a; return now_ms; }
static uint64 on_us(utp_callback_arguments *a) { (void)a; return now_ms * 1000; }
static uint64 on_random(utp_callback_arguments *a) { return a->context == ctx_a ? random_a++ : random_b++; }
static uint64 on_accept(utp_callback_arguments *a) { (void)a; return 0; }
static void write_more(utp_socket *s)
{
	size_t const want = total + total2 * writes2;
	while (written < want) {
		ssize_t const n = utp_write(s, payload, want - written);
		if (n <= 0) break;
		written += (size_t)n;
	}
}
static uint64 on_connect(utp_callback_arguments *a) { write_more(a->socket); return 0; }
static uint64 on_state(utp_callback_arguments *a)
{
	if (a->state == UTP_STATE_WRITABLE) write_more(a->socket);
	return 0;
}
static uint64 on_error(utp_callback_arguments *a)
{
	printf("%8.3f  UTP_ON_ERROR %s  %s\n", t(), a->context == ctx_a ? "A" : "B",
		a->error_code == UTP_ETIMEDOUT ? "UTP_ETIMEDOUT" : a->error_code == UTP_ECONNRESET ? "UTP_ECONNRESET" : "other");
	return 0;
}
static size_t received;
static uint64 last_read_ms = START_MS;
static uint64 on_read(utp_callback_arguments *a)
{
	if (a->context == ctx_b) {
		received += a->len;
		last_read_ms = now_ms;
		if (received == total || received == total + total2)
			printf("%8.3f  B has all %zu bytes\n", t(), received);
	}
	utp_read_drained(a->socket);
	return 0;
}

static utp_context *context(void)
{
	utp_context *ctx = utp_init(2);
	utp_set_callback(ctx, UTP_SENDTO, on_sendto);
	utp_set_callback(ctx, UTP_GET_MILLISECONDS, on_ms);
	utp_set_callback(ctx, UTP_GET_MICROSECONDS, on_us);
	utp_set_callback(ctx, UTP_GET_RANDOM, on_random);
	utp_set_callback(ctx, UTP_ON_ERROR, on_error);
	utp_set_callback(ctx, UTP_ON_READ, on_read);
	utp_set_callback(ctx, UTP_LOG, on_log);
	if (udp_mtu >= 0) utp_set_callback(ctx, UTP_GET_UDP_MTU, on_udp_mtu);
	return ctx;
}

static void set_addr(struct sockaddr_storage *s, const char *ip)
{
	memset(s, 0, sizeof *s);
	if (ipv6) {
		struct sockaddr_in6 *a = (struct sockaddr_in6 *)s;
		a->sin6_family = AF_INET6;
		a->sin6_port = htons(6881);
		inet_pton(AF_INET6, ip, &a->sin6_addr);
		addr_len = sizeof *a;
	} else {
		struct sockaddr_in *a = (struct sockaddr_in *)s;
		a->sin_family = AF_INET;
		a->sin_port = htons(6881);
		inet_pton(AF_INET, ip, &a->sin_addr);
		addr_len = sizeof *a;
	}
}

int main(int argc, char **argv)
{
	int loopback = 0, opt;
	while ((opt = getopt(argc, argv, "6lu:U:p:P:iFDd:b:w:t:r:qL:s:W:A:I:J:")) != -1) {
		switch (opt) {
		case '6': ipv6 = 1; break;
		case 'l': loopback = 1; break;
		case 'u': udp_mtu = atol(optarg); break;
		case 'U': udp_mtu_at = strtoull(optarg, &optarg, 0); udp_mtu2 = atol(optarg + 1); break;
		case 'p': path_mtu = atol(optarg); break;
		case 'P': path_mtu_at = strtoull(optarg, &optarg, 0); path_mtu2 = atol(optarg + 1); break;
		case 'i': icmp = 1; break;
		case 'F': frag_drop = 1; break;
		case 'D': all_df = 1; break;
		case 'd': drop_at = atoi(optarg); break;
		case 'b': total = strtoul(optarg, NULL, 0); break;
		case 'w': write2_at = strtoull(optarg, &optarg, 0); total2 = strtoul(optarg + 1, NULL, 0); break;
		case 't': end_ms = strtoull(optarg, NULL, 0); break;
		case 'r': DELAY_MS = strtoull(optarg, NULL, 0); break;
		case 'q': quiet = 1; break;
		case 'L': { char *e; loss_rate = strtod(optarg, &e); if (*e == ':') loss_burst = atoi(e + 1); break; }
		case 's': seed = atol(optarg); break;
		case 'W': write_every = strtoull(optarg, NULL, 0); break;
		case 'A': ack_loss = strtod(optarg, NULL); break;
		case 'I': icmp_loss = strtod(optarg, NULL); break;
		case 'J': jitter_ms = strtoull(optarg, NULL, 0); break;
		default: return 2;
		}
	}
	if (optind + 1 != argc || total > sizeof payload || total2 > sizeof payload) return 2;
	if (total2 == 0) write2_at = (uint64)-1;
	memset(payload, 0x5a, sizeof payload);
	srand48(seed);
	for (int i = 0; i < 3; i++) {
		// One stream per option; the constants only keep the three apart.
		ack_rng[i] = (unsigned short)(seed * 3 + i + 0x1000);
		icmp_rng[i] = (unsigned short)(seed * 3 + i + 0x2000);
		jitter_rng[i] = (unsigned short)(seed * 3 + i + 0x3000);
	}
	pcap = fopen(argv[optind], "wb");
	if (pcap == NULL) return 1;
	uint32 const hdr[6] = { 0xa1b2c3d4, 0x00040002, 0, 0, 65535, 101 };
	pcap_put(hdr, sizeof hdr);

	set_addr(&addr_a, ipv6 ? (loopback ? "::1" : "fd00::1") : (loopback ? "127.0.0.1" : "10.0.0.1"));
	set_addr(&addr_b, ipv6 ? (loopback ? "::1" : "fd00::2") : (loopback ? "127.0.0.2" : "10.0.0.2"));

	now_ms = START_MS;
	ctx_a = context();
	ctx_b = context();
	utp_context_set_option(ctx_a, UTP_LOG_MTU, 1);
	utp_set_callback(ctx_a, UTP_ON_CONNECT, on_connect);
	utp_set_callback(ctx_a, UTP_ON_STATE_CHANGE, on_state);
	utp_set_callback(ctx_b, UTP_ON_ACCEPT, on_accept);

	sock_a = utp_create_socket(ctx_a);
	utp_connect(sock_a, (const struct sockaddr *)&addr_b, addr_len);

	for (; now_ms - START_MS < end_ms; now_ms++) {
		if (now_ms - START_MS == write2_at
			|| (write_every && now_ms - START_MS > write2_at && (now_ms - START_MS - write2_at) % write_every == 0)) {
			writes2++;
			write_more(sock_a);
		}
		for (int i = 0; i < nq;) {
			if (queue[i].due > now_ms) { i++; continue; }
			// Keep send order: without -J the link does not reorder.
			struct pkt p = queue[i];
			memmove(&queue[i], &queue[i + 1], (size_t)(--nq - i) * sizeof queue[0]);
			if (p.icmp_mtu) {
				printf("%8.3f  ICMP    frag needed, next-hop MTU %d\n", t(), p.icmp_mtu);
				utp_process_icmp_fragmentation(ctx_a, p.buf, p.len, (const struct sockaddr *)&addr_b, addr_len,
					(uint16)p.icmp_mtu);
				continue;
			}
			utp_context *to = p.to_b ? ctx_b : ctx_a;
			const struct sockaddr_storage *from = p.to_b ? &addr_a : &addr_b;
			utp_process_udp(to, p.buf, p.len, (const struct sockaddr *)from, addr_len);
			utp_issue_deferred_acks(to);
		}
		utp_check_timeouts(ctx_a);
		utp_check_timeouts(ctx_b);
	}
	printf("%8.3f  end: A wrote %zu bytes, %zu DATA packets, %zu of them 596 bytes or less\n", t(), written, data_pkts, floor_pkts);
	utp_socket_stats const *st = utp_get_stats(sock_a);
	printf("stats: probes:%u lost_counted:%u delivered:%zu acked:%zu untracked:%zu done_floor:%ld done_ms:%llu last_floor:%ld received:%zu idle_ms:%llu\n",
		st ? st->mtu_probes : 0, st ? st->mtu_probes_lost : 0, probes_delivered, probe_acks,
		probes_delivered > probe_acks ? probes_delivered - probe_acks : 0, done_floor,
		(unsigned long long)done_ms, last_floor, received, (unsigned long long)(now_ms - last_read_ms));
	if (fclose(pcap) != 0) { perror("pcap"); return 1; }
	utp_destroy(ctx_a);
	utp_destroy(ctx_b);
	return 0;
}
