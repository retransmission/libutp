// vim:set ts=4 sw=4 ai:

/*
 * Copyright (c) 2010-2013 BitTorrent, Inc.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <arpa/inet.h>
#include <poll.h>
#include <netdb.h>
#include <signal.h>

#ifdef __linux__
	#include <linux/errqueue.h>
	#include <netinet/ip_icmp.h>
#endif

#include <libutp/utp.h>

// options
int o_debug;
char *o_local_address,  *o_local_port,
	 *o_remote_address, *o_remote_port;
int o_listen;
int o_buf_size = 4096;
int o_numeric;
int o_family = AF_INET;

utp_context *ctx;
utp_socket *s;

// "address:port" of an IPv4 or IPv6 address, for debug output
const char *addr_str(const struct sockaddr *sa)
{
	static char str[INET6_ADDRSTRLEN + 8];
	char host[INET6_ADDRSTRLEN];
	int const v6 = sa->sa_family == AF_INET6;
	const struct sockaddr_in *sin = (const struct sockaddr_in *) sa;
	const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *) sa;

	if (!inet_ntop(sa->sa_family, v6 ? (const void *) &sin6->sin6_addr : (const void *) &sin->sin_addr,
			host, sizeof(host)))
		strcpy(host, "?");
	(void)snprintf(str, sizeof(str), v6 ? "[%s]:%d" : "%s:%d", host, ntohs(v6 ? sin6->sin6_port : sin->sin_port));
	return str;
}

int s_closed;

// utp_close() `s` once: libutp may report an error on a closed socket
void close_socket(void)
{
	if (s && !s_closed)
		utp_close(s);
	s_closed = 1;
}

int fd;
int buf_len = 0;
unsigned char *buf, *p;
int eof_flag, quit_flag, exit_code;

__attribute__((format(printf, 1, 2)))
void die(char *fmt, ...)
{
	va_list ap;
	fflush(stdout);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	exit(1);
}

__attribute__((format(printf, 1, 2)))
void debug(char *fmt, ...)
{
	va_list ap;
	if (o_debug) {
		fflush(stdout);
		fprintf(stderr, "debug: ");
		va_start(ap, fmt);
		vfprintf(stderr, fmt, ap);
		va_end(ap);
		fflush(stderr);
	}
}

void pdie(char *err)
{
	debug("errno %d\n", errno);
	fflush(stdout);
	perror(err);
	exit(1);
}

void hexdump(const void *p, size_t len)
{
    const unsigned char* pc = p;
    int count = 1;

    while (len--) {
        if (count == 1)
            fprintf(stderr, "    %p: ", (void*)pc);

        fprintf(stderr, " %02x", *pc++ & 0xff);

        if (count++ == 16) {
            fprintf(stderr, "\n");
            count = 1;
        }
    }

    if (count != 1)
        fprintf(stderr, "\n");
}

void handler(int number)
{
	(void)number;

	debug("caught signal\n");
	close_socket();
	quit_flag = 1;
	exit_code++;
}

void write_data(void)
{
	if (! s)
		goto out;

	while (p < buf+buf_len) {
		size_t sent;

		sent = utp_write(s, p, buf+buf_len-p);
		if (sent == 0) {
			debug("socket no longer writable\n");
			return;
		}

		p += sent;

		if (p == buf+buf_len) {
				debug("wrote %zd bytes; buffer now empty\n", sent);
				p = buf;
				buf_len = 0;
			}
		else
			debug("wrote %zd bytes; %td bytes left in buffer\n", sent, buf+buf_len-p);
	}

out:
	if (buf_len == 0 && eof_flag) {
		if (s) {
			debug("Buffer empty, and previously found EOF.  Closing socket\n");
			close_socket();
		}
		else {
			quit_flag = 1;
		}
	}
}

uint64_t callback_on_read(utp_callback_arguments *a)
{
	const unsigned char *p;
	ssize_t len, left;

	left = a->len;
	p = a->buf;

	while (left) {
		len = write(STDOUT_FILENO, p, left);
		left -= len;
		p += len;
		debug("Wrote %zd bytes, %zd left\n", len, left);
	}
	utp_read_drained(a->socket);
	return 0;
}

uint64_t callback_on_firewall(utp_callback_arguments *a)
{
	(void)a;

	if (! o_listen) {
		debug("Firewalling unexpected inbound connection in non-listen mode\n");
		return 1;
	}

	if (s) {
		debug("Firewalling unexpected second inbound connection\n");
		return 1;
	}

	debug("Firewall allowing inbound connection\n");
	return 0;
}

uint64_t callback_on_accept(utp_callback_arguments *a)
{
	assert(!s);
	s = a->socket;
	debug("Accepted inbound socket %p\n", (void *) s);
	write_data();
	return 0;
}

uint64_t callback_on_error(utp_callback_arguments *a)
{
	fprintf(stderr, "Error: %s\n", utp_error_code_names[a->error_code]);
	close_socket();
	s = NULL;
	quit_flag = 1;
	exit_code++;
	return 0;
}

uint64_t callback_on_state_change(utp_callback_arguments *a)
{
	debug("state %d: %s\n", a->state, utp_state_names[a->state]);
	utp_socket_stats *stats;

	switch (a->state) {
		case UTP_STATE_CONNECT:
		case UTP_STATE_WRITABLE:
			write_data();
			break;

		case UTP_STATE_EOF:
			debug("Received EOF from socket; closing\n");
			close_socket();
			break;

		case UTP_STATE_DESTROYING:
			debug("UTP socket is being destroyed; exiting\n");

			stats = utp_get_stats(a->socket);
			if (stats) {
				debug("Socket Statistics:\n");
				debug("    Bytes sent:          %llu\n", (unsigned long long)stats->nbytes_xmit);
				debug("    Bytes received:      %llu\n", (unsigned long long)stats->nbytes_recv);
				debug("    Packets received:    %u\n", stats->nrecv);
				debug("    Packets sent:        %u\n", stats->nxmit);
				debug("    Duplicate receives:  %u\n", stats->nduprecv);
				debug("    Retransmits:         %u\n", stats->rexmit);
				debug("    Fast Retransmits:    %u\n", stats->fastrexmit);
				debug("    MTU floor:           %u\n", stats->mtu_guess);
				debug("    MTU ceiling:         %u\n", stats->mtu_ceiling);
				debug("    MTU probes:          %u, %u lost\n", stats->mtu_probes, stats->mtu_probes_lost);
				debug("    ICMP too-big:        %u\n", stats->icmp_too_big);
				debug("    Limited, ms:         %u by cwnd, %u by peer window, %u by app\n",
					stats->cwnd_limited_ms, stats->rwnd_limited_ms, stats->app_limited_ms);
				debug("    Window cuts:         %u for loss, %llu bytes; %llu bytes for delay\n", stats->loss_cuts,
					(unsigned long long)stats->loss_cut_bytes, (unsigned long long)stats->delay_cut_bytes);
			}
			else {
				debug("No socket statistics available\n");
			}

			s = NULL;
			quit_flag = 1;
			break;
	}

	return 0;
}

// sendto() the packet. libutp passes a v4-mapped peer as AF_INET, which a
// dual-stack IPv6 socket takes on Linux, but not on macOS or FreeBSD: map
// it back
void send_packet(const utp_callback_arguments *a)
{
	struct sockaddr_in6 mapped;
	const struct sockaddr *to = a->address;
	socklen_t tolen = a->address_len;

	if (o_family == AF_INET6 && to->sa_family == AF_INET) {
		const struct sockaddr_in *sin = (const struct sockaddr_in *) to;
		memset(&mapped, 0, sizeof(mapped));
		mapped.sin6_family = AF_INET6;
		mapped.sin6_port = sin->sin_port;
		mapped.sin6_addr.s6_addr[10] = mapped.sin6_addr.s6_addr[11] = 0xff;
		memcpy(&mapped.sin6_addr.s6_addr[12], &sin->sin_addr, 4);
		to = (const struct sockaddr *) &mapped;
		tolen = sizeof(mapped);
	}
	// Linux: with IP_RECVERR, a pending ICMP error fails the next sendto(), which
	// sends nothing and clears the error: send again
	if (sendto(fd, a->buf, a->len, 0, to, tolen) < 0)
		sendto(fd, a->buf, a->len, 0, to, tolen);
}

#ifdef __linux__
// the socket's IP_MTU_DISCOVER and, with -6, IPV6_MTU_DISCOVER modes,
// which every packet uses but a probe and a UTP_UDP_FRAGMENT packet
int pmtudisc, pmtudisc6;

void set_pmtudisc(int v6, int mode)
{
	if (setsockopt(fd, v6 ? SOL_IPV6 : SOL_IP, v6 ? IPV6_MTU_DISCOVER : IP_MTU_DISCOVER,
			&mode, sizeof(mode)) != 0)
		pdie("setsockopt");
}

// An MTU probe goes out whole with DF set, even above a path MTU the kernel
// learned (IP_PMTUDISC_PROBE): fragments would confirm a size the path does
// not carry. A packet built before the MTU dropped goes out with DF clear
// (IP_PMTUDISC_DONT), for routers to fragment. libutp passes a v4-mapped
// peer as AF_INET: it is sent to over IPv4, which IP_MTU_DISCOVER controls
void send_pmtudisc(const utp_callback_arguments *a, int probe)
{
	int const v6 = a->address->sa_family == AF_INET6;

	if (v6)
		set_pmtudisc(v6, probe ? IPV6_PMTUDISC_PROBE : IPV6_PMTUDISC_DONT);
	else
		set_pmtudisc(v6, probe ? IP_PMTUDISC_PROBE : IP_PMTUDISC_DONT);
	send_packet(a);
	set_pmtudisc(v6, v6 ? pmtudisc6 : pmtudisc);
}
#define DF_NOTE "  (DF)"
#else
#define DF_NOTE "  (DF bit requested, but not yet implemented)"
#endif

uint64_t callback_sendto(utp_callback_arguments *a)
{
	int const probe = (a->flags & UTP_UDP_DONTFRAG) != 0;

	debug("sendto: %zd byte packet to %s%s\n", a->len, addr_str(a->address),
				probe ? DF_NOTE : (a->flags & UTP_UDP_FRAGMENT) ? "  (may fragment)" : "");

	if (o_debug >= 3)
		hexdump(a->buf, a->len);

	#ifdef __linux__
	if (probe || (a->flags & UTP_UDP_FRAGMENT)) {
		send_pmtudisc(a, probe);
		return 0;
	}
	#endif
	send_packet(a);
	return 0;
}

uint64_t callback_log(utp_callback_arguments *a)
{
	fprintf(stderr, "log: %s\n", a->buf);
	return 0;
}

void setup(void)
{
	struct addrinfo hints, *res;
	struct sockaddr_storage sin;
	int error;
	struct sigaction sigIntHandler;

	sigIntHandler.sa_handler = handler;
	sigemptyset(&sigIntHandler.sa_mask);
	sigIntHandler.sa_flags = 0;

	sigaction(SIGINT, &sigIntHandler, NULL);

	p = buf = malloc(o_buf_size);
	if (!buf)
		pdie("malloc");
	debug("Allocatd %d buffer\n", o_buf_size);

	fd = socket(o_family, SOCK_DGRAM, IPPROTO_UDP);
	if (fd < 0)
		pdie("socket");

	#ifdef __linux__
	// IP_RECVERR also on an IPv6 socket: ICMPv4 reports on v4-mapped peers
	int on = 1;
	if (setsockopt(fd, SOL_IP, IP_RECVERR, &on, sizeof(on)) != 0)
		pdie("setsockopt");
	if (o_family == AF_INET6) {
		if (setsockopt(fd, SOL_IPV6, IPV6_RECVERR, &on, sizeof(on)) != 0)
			pdie("setsockopt");
		socklen_t pmtudisc6_len = sizeof(pmtudisc6);
		if (getsockopt(fd, SOL_IPV6, IPV6_MTU_DISCOVER, &pmtudisc6, &pmtudisc6_len) != 0)
			pdie("getsockopt");
	}
	socklen_t pmtudisc_len = sizeof(pmtudisc);
	if (getsockopt(fd, SOL_IP, IP_MTU_DISCOVER, &pmtudisc, &pmtudisc_len) != 0)
		pdie("getsockopt");
	#endif

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = o_family;
	hints.ai_socktype = SOCK_DGRAM;
	hints.ai_protocol = IPPROTO_UDP;
	if (o_numeric)
		hints.ai_flags |= AI_NUMERICHOST;

	if ((error = getaddrinfo(o_local_address, o_local_port, &hints, &res)))
		die("getaddrinfo: %s\n", gai_strerror(error));

	if (bind(fd, res->ai_addr, res->ai_addrlen) != 0)
		pdie("bind");

	freeaddrinfo(res);

	socklen_t len = sizeof(sin);
	if (getsockname(fd, (struct sockaddr *) &sin, &len) != 0)
		pdie("getsockname");
	debug("Bound to local %s\n", addr_str((struct sockaddr *) &sin));

	ctx = utp_init(2);
	assert(ctx);
	debug("UTP context %p\n", (void *) ctx);

	utp_set_callback(ctx, UTP_LOG,				&callback_log);
	utp_set_callback(ctx, UTP_SENDTO,			&callback_sendto);
#ifdef __linux__
	// send_pmtudisc() sends probes as UTP_UDP_DONTFRAG asks
	utp_set_callback(ctx, UTP_GET_UDP_MTU,		&utp_route_udp_mtu);
#endif
	utp_set_callback(ctx, UTP_ON_ERROR,			&callback_on_error);
	utp_set_callback(ctx, UTP_ON_STATE_CHANGE,	&callback_on_state_change);
	utp_set_callback(ctx, UTP_ON_READ,			&callback_on_read);
	utp_set_callback(ctx, UTP_ON_FIREWALL,		&callback_on_firewall);
	utp_set_callback(ctx, UTP_ON_ACCEPT,		&callback_on_accept);

	if (o_debug >= 2) {
		utp_context_set_option(ctx, UTP_LOG_NORMAL, 1);
		utp_context_set_option(ctx, UTP_LOG_MTU,    1);
		utp_context_set_option(ctx, UTP_LOG_DEBUG,  1);
	}

	if (! o_listen) {
		s = utp_create_socket(ctx);
		assert(s);
		debug("UTP socket %p\n", (void *) s);

		if ((error = getaddrinfo(o_remote_address, o_remote_port, &hints, &res)))
			die("getaddrinfo: %s\n", gai_strerror(error));

		debug("Connecting to %s\n", addr_str(res->ai_addr));

		utp_connect(s, res->ai_addr, res->ai_addrlen);
		freeaddrinfo(res);
	}
}

#ifdef __linux__
void handle_icmp(void)
{
	while (1) {
		unsigned char vec_buf[4096], ancillary_buf[4096];
		struct iovec iov = { vec_buf, sizeof(vec_buf) };
		struct sockaddr_storage remote;
		struct msghdr msg;
		ssize_t len;
		struct cmsghdr *cmsg;
		struct sock_extended_err *e;
		struct sockaddr *icmp_addr;
		socklen_t icmp_addr_len;
		int v6;

		memset(&msg, 0, sizeof(msg));
		memset(&remote, 0, sizeof(remote));

		msg.msg_name = &remote;
		msg.msg_namelen = sizeof(remote);
		msg.msg_iov = &iov;
		msg.msg_iovlen = 1;
		msg.msg_flags = 0;
		msg.msg_control = ancillary_buf;
		msg.msg_controllen = sizeof(ancillary_buf);

		len = recvmsg(fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT);

		if (len < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			else
				pdie("recvmsg");
		}

		if (remote.ss_family != AF_INET && remote.ss_family != AF_INET6) {
			debug("errqueue: address family is %d, not AF_INET or AF_INET6?  Ignoring\n", remote.ss_family);
			continue;
		}

		for (cmsg = CMSG_FIRSTHDR(&msg);
			 cmsg;
			 cmsg = CMSG_NXTHDR(&msg, cmsg))
		{
			if (!(cmsg->cmsg_level == SOL_IP && cmsg->cmsg_type == IP_RECVERR)
					&& !(cmsg->cmsg_level == SOL_IPV6 && cmsg->cmsg_type == IPV6_RECVERR)) {
				debug("Unhandled errqueue level %d, type %d\n", cmsg->cmsg_level, cmsg->cmsg_type);
				continue;
			}

			debug("errqueue: level %d, type %d, len %zu\n", cmsg->cmsg_level, cmsg->cmsg_type,
					(size_t)cmsg->cmsg_len);
			debug("Remote host: %s\n", addr_str((struct sockaddr *) &remote));

			e = (struct sock_extended_err *) CMSG_DATA(cmsg);

			if (!e) {
				debug("errqueue: sock_extended_err is NULL?\n");
				continue;
			}

			if (e->ee_origin != SO_EE_ORIGIN_ICMP && e->ee_origin != SO_EE_ORIGIN_ICMP6) {
				debug("errqueue: Unexpected origin: %d\n", e->ee_origin);
				continue;
			}

			debug("    ee_errno:  %d\n", e->ee_errno);
			debug("    ee_origin: %d\n", e->ee_origin);
			debug("    ee_type:   %d\n", e->ee_type);
			debug("    ee_code:   %d\n", e->ee_code);
			debug("    ee_info:   %d\n", e->ee_info);	// discovered MTU for EMSGSIZE errors
			debug("    ee_data:   %d\n", e->ee_data);

			// "Node that caused the error"
			// "Node that generated the error"
			icmp_addr = (struct sockaddr *) SO_EE_OFFENDER(e);
			v6 = icmp_addr->sa_family == AF_INET6;
			icmp_addr_len = v6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);

			if (icmp_addr->sa_family == AF_UNSPEC) {
				// the kernel does not know the sender
				icmp_addr = NULL;
				icmp_addr_len = 0;
			} else if (icmp_addr->sa_family != AF_INET && !v6) {
				debug("ICMP's address family is %d, not AF_INET or AF_INET6?\n", icmp_addr->sa_family);
				continue;
			} else if ((v6 ? ((struct sockaddr_in6 *) icmp_addr)->sin6_port : ((struct sockaddr_in *) icmp_addr)->sin_port) != 0) {
				debug("ICMP's 'port' is not 0?\n");
				continue;
			}

			debug("msg_flags: %d", msg.msg_flags);
			if (o_debug) {
				if (msg.msg_flags & MSG_TRUNC)		fprintf(stderr, " MSG_TRUNC");
				if (msg.msg_flags & MSG_CTRUNC)		fprintf(stderr, " MSG_CTRUNC");
				if (msg.msg_flags & MSG_EOR)		fprintf(stderr, " MSG_EOR");
				if (msg.msg_flags & MSG_OOB)		fprintf(stderr, " MSG_OOB");
				if (msg.msg_flags & MSG_ERRQUEUE)	fprintf(stderr, " MSG_ERRQUEUE");
				fprintf(stderr, "\n");
			}

			if (o_debug >= 3)
				hexdump(vec_buf, len);

			debug("ICMP type %d, code %d, info %u\n", e->ee_type, e->ee_code, e->ee_info);
			debug("ICMP from %s\n", icmp_addr ? addr_str(icmp_addr) : "an unknown sender");
			utp_icmp_report const report = { vec_buf, (size_t)len, (struct sockaddr *)&remote, msg.msg_namelen,
				icmp_addr, icmp_addr_len,
				e->ee_origin == SO_EE_ORIGIN_ICMP6 ? UTP_ICMP_V6 : 0,
				e->ee_type, e->ee_code, e->ee_info };
			utp_process_icmp(ctx, &report);
		}
	}
}
#endif

void network_loop(void)
{
	unsigned char socket_data[4096];
	struct sockaddr_storage src_addr;
	socklen_t addrlen;
	ssize_t len;
	int ret;

	struct pollfd p[2];

	p[0].fd = STDIN_FILENO;
	p[0].events = (o_buf_size-buf_len && !eof_flag) ? POLLIN : 0;

	p[1].fd = fd;
	p[1].events = POLLIN;

	// Wake at least every 100 ms, libutp's timeout check interval, so its 250 ms minimum RTO
	// and tail loss probe are not held back by the poll
	ret = poll(p, 2, 100);
	if (ret < 0) {
		if (errno == EINTR)
			debug("poll() returned EINTR\n");
		else
			pdie("poll");
	}
	else if (ret == 0) {
		if (o_debug >= 3)
			debug("poll() timeout\n");
	}
	else {
		if ((p[0].revents & POLLIN) == POLLIN) {
			len = read(STDIN_FILENO, buf+buf_len, o_buf_size-buf_len);
			if (len < 0 && errno != EINTR)
				pdie("read stdin");
			if (len == 0) {
				debug("EOF from file\n");
				eof_flag = 1;
				close(STDIN_FILENO);
			}
			else {
				buf_len += len;
				debug("Read %zd bytes, buffer now %d bytes long\n", len, buf_len);
			}
			write_data();
		}

		#ifdef __linux__
		if ((p[1].revents & POLLERR) == POLLERR)
			handle_icmp();
		#endif

		if ((p[1].revents & POLLIN) == POLLIN) {
			while (1) {
				addrlen = sizeof(src_addr);
				len = recvfrom(fd, socket_data, sizeof(socket_data), MSG_DONTWAIT, (struct sockaddr *)&src_addr, &addrlen);
				if (len < 0) {
					if (errno != EAGAIN && errno != EWOULDBLOCK) {
						#ifdef __linux__
						// IP_RECVERR: an ICMP error that came after poll() fails one
						// recvfrom(). Its report is in the error queue
						handle_icmp();
						#else
						pdie("recv");
						#endif
					}
					utp_issue_deferred_acks(ctx);
					break;
				}

				debug("Received %zd byte UDP packet from %s\n", len, addr_str((struct sockaddr *)&src_addr));
				if (o_debug >= 3)
					hexdump(socket_data, len);

				if (! utp_process_udp(ctx, socket_data, len, (struct sockaddr *)&src_addr, addrlen))
					debug("UDP packet not handled by UTP.  Ignoring.\n");
			}
		}
	}

	utp_check_timeouts(ctx);
}

void usage(char *name)
{
	fprintf(stderr, "\nUsage:\n");
	fprintf(stderr, "    %s [options] <destination-IP> <destination-port>\n", name);
	fprintf(stderr, "    %s [options] -l -p <listening-port>\n", name);
	fprintf(stderr, "\n");
	fprintf(stderr, "Options:\n");
	fprintf(stderr, "    -h          Help\n");
	fprintf(stderr, "    -d          Debug mode; use multiple times to increase verbosity.\n");
	fprintf(stderr, "    -l          Listen mode\n");
	fprintf(stderr, "    -p <port>   Local port\n");
	fprintf(stderr, "    -s <IP>     Source IP\n");
	fprintf(stderr, "    -B <size>   Buffer size\n");
	fprintf(stderr, "    -n          Don't resolve hostnames\n");
	(void)fprintf(stderr, "    -6          Use IPv6\n");
	fprintf(stderr, "\n");
	exit(1);
}

int main(int argc, char *argv[])
{
	int i;

	while (1) {
		int c = getopt (argc, argv, "hdlp:B:s:n6");
		if (c == -1) break;
		switch(c) {
			case 'h': usage(argv[0]);				break;
			case 'd': o_debug++;					break;
			case 'l': o_listen++;					break;
			case 'p': o_local_port = optarg;		break;
			case 'B': o_buf_size = atoi(optarg);	break;
			case 's': o_local_address = optarg;		break;
			case 'n': o_numeric++;					break;
			case '6': o_family = AF_INET6;			break;
			//case 'w': break;	// timeout for connects and final net reads
			default:
				die("Unhandled argument: %c\n", c);
		}
	}

	for (i = optind; i < argc; i++) {
		switch(i - optind) {
			case 0:	o_remote_address = argv[i]; 	break;
			case 1:	o_remote_port = argv[i];		break;
		}
	}

	if (!o_local_address)
		o_local_address = (o_family == AF_INET6) ? "::" : "0.0.0.0";

	if (o_listen && (o_remote_port || o_remote_address))
		usage(argv[0]);

	if (! o_listen && (!o_remote_port || !o_remote_address))
		usage(argv[0]);

	setup();
	while (!quit_flag)
		network_loop();

	if (buf_len) {
		fprintf(stderr, "Warning: send buffer not empty\n");
		exit_code++;
	}

	utp_context_stats *stats = utp_get_context_stats(ctx);

	if (stats) {
		debug("           Bucket size:    <23    <373    <723    <1400    >1400\n");
		debug("Number of packets sent:  %5d   %5d   %5d    %5d    %5d\n",
			stats->_nraw_send[0], stats->_nraw_send[1], stats->_nraw_send[2], stats->_nraw_send[3], stats->_nraw_send[4]);
		debug("Number of packets recv:  %5d   %5d   %5d    %5d    %5d\n",
			stats->_nraw_recv[0], stats->_nraw_recv[1], stats->_nraw_recv[2], stats->_nraw_recv[3], stats->_nraw_recv[4]);
	}
	else {
		debug("utp_get_context_stats() failed?\n");
	}

	debug("Destroying context\n");
	utp_destroy(ctx);
	return exit_code;
}
