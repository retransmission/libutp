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

#include "utp_socket.h"

// Called by the utp_process_icmp*() functions below
static UTPSocket* parse_icmp_payload(utp_context *ctx, const uint8_t *buffer, size_t len, const struct sockaddr *to, socklen_t tolen)
{
	if (!ctx) return NULL;

	if (!buffer) return NULL;

	if (!to) return NULL;

	const PackedSockAddr addr((const sockaddr_storage*)to, tolen);

	// ICMP packets are only required to quote the first 8 bytes of the layer4
	// payload.  The UDP header is 8 bytes, and the UTP header is another 20
	// bytes.  So, in order to find the entire UTP header, we need the ICMP
	// packet to quote 28 bytes.
	if (len < sizeof(PacketFormatV1)) {
		UTP_DEBUG_LOG(ctx->log, NULL, "Ignoring ICMP from %s: runt length %u",
			addrfmt(addr, addrbuf), (unsigned)len);
		return NULL;
	}

	const PacketFormatV1 *pf = (PacketFormatV1*)buffer;
	const uint8_t version = UTP_Version(pf);
	const uint16_t id = pf->connid;

	// ICMP quotes a packet we sent, and libutp never sends an extension type above UTP_EXT_BITS.
	if (version != 1 || pf->ext > UTP_EXT_BITS) {
		UTP_DEBUG_LOG(ctx->log, NULL, "Ignoring ICMP from %s: not UTP version 1", addrfmt(addr, addrbuf));
		return NULL;
	}

	if (auto* const conn = LookupAdjacent(ctx, addr, id); conn != nullptr)
		return conn;

	UTP_DEBUG_LOG(ctx->log, NULL, "Ignoring ICMP from %s: No matching connection found for id %u", addrfmt(addr, addrbuf), id);
	return NULL;
}

// Should be called when an ICMP Type 3, Code 4 packet (fragmentation needed) is received, to adjust the MTU
//
// Returns 1 if the UDP payload (delivered in the ICMP packet) was recognized as a UTP packet, or 0 if it was not
//
// @ctx: utp_context
// @buf: Contents of the original UDP payload, which the ICMP packet quoted.  *Not* the ICMP packet itself.
// @len: buffer length
// @to: destination address of the original UDP pakcet
// @tolen: address length
// @next_hop_mtu: the next hop's MTU as the ICMP or ICMPv6 message reports it: an IP datagram size,
//                 headers included (sock_extended_err.ee_info on Linux), not a UDP payload size
static int icmp_too_big(UTPSocket *conn, const uint8_t *buffer, uint32_t next_hop_mtu);

int utp_process_icmp_fragmentation(utp_context *ctx, const uint8_t* buffer, size_t len, const struct sockaddr *to, socklen_t tolen, uint16_t next_hop_mtu)
{
	UTPSocket* conn = parse_icmp_payload(ctx, buffer, len, to, tolen);
	if (!conn) return 0;
	return icmp_too_big(conn, buffer, next_hop_mtu);
}

// utp_process_icmp_fragmentation() on the connection `buffer` quotes; an
// ICMPv6 next-hop MTU has 32 bits
static int icmp_too_big(UTPSocket *conn, const uint8_t *buffer, uint32_t next_hop_mtu)
{
	utp_update_clock(conn->ctx);
	++conn->_stats.icmp_too_big;
	// No packet of ours has started the search yet (utp_initialize_socket()),
	// so none was too big. Acting on a report below the family's floor would
	// lower the floor, and put off the first search for 30 minutes
	if (conn->mtu.discover_time == 0) return 1;

	// Every IPv6 link carries at least 1280 bytes: a report of less must be
	// discarded (RFC 8201, section 4)
	if (conn->addr.get_family() == AF_INET6 && next_hop_mtu < IPV6_MIN_MTU) return 1;

	// An IPv4 router that predates RFC 1191 leaves next_hop_mtu 0: no valid size.
	// A jumbo one at or above the ceiling changes nothing (mtu_too_big()).
	// next_hop_mtu is an IP datagram size; mtu.ceiling is a UDP payload size
	uint32_t const reported = next_hop_mtu >= IPV4_MIN_DATAGRAM
		? next_hop_mtu - conn->ip_overhead() : MTU_REPORTED_NONE;
	// parse_icmp_payload() checked that `buffer` holds a whole header
	conn->mtu_too_big(((const PacketFormatV1*)buffer)->seq_nr, reported);
	return 1;
}

// The report quotes a packet the peer has not acked, so it is about the
// connection as it is now (RFC 5927 4.1): a sent SYN, DATA or FIN still
// unacked in the send window, or an ACK whose seq_nr has no later packet
// acked and whose ack_nr is recent.
// A receiving connection sends only ACKs, all with the same seq_nr.
static bool icmp_in_flight(const UTPSocket *conn, const PacketFormatV1 *pf)
{
	uint16_t const seq = pf->seq_nr;
	switch (pf->type()) {
		case ST_SYN:
		case ST_DATA:
		case ST_FIN: {
			if (uint16_t(conn->seq_nr - 1 - seq) >= conn->cur_window_packets)
				return false;
			const OutgoingPacket *const pkt = conn->outbuf.get(seq);
			if (pkt == NULL || pkt->transmissions == 0)
				return false;
			const PacketFormatV1 *const sent = (const PacketFormatV1*)pkt->data;
			return sent->type() == pf->type() && sent->connid == pf->connid;
		}
		case ST_STATE: {
			if (conn->state == CS_SYN_SENT || pf->connid != conn->conn_id_send
				|| uint16_t(conn->ack_nr - pf->ack_nr) > 1)
				return false;
			uint16_t const behind = uint16_t(conn->seq_nr - seq);
			if (behind > conn->cur_window_packets)
				return false;
			// Every packet in [seq, conn->seq_nr) was written after this ST_STATE:
			// a NULL slot means it was selectively ACKed, so this ST_STATE is stale.
			if (conn->peer_sent_sack) {
				for (uint16_t i = 0; i < behind; ++i) {
					const OutgoingPacket *const pkt = conn->outbuf.get(uint16_t(seq + i));
					if (pkt == NULL)
						return false;
					if (pkt->transmissions == 0)
						break;
				}
			}
			return true;
		}
		default:
			return false;
	}
}

// A hard ICMP error on `conn` about an in-flight packet ends the connection.
static void icmp_reset(UTPSocket *conn)
{
	conn->abort_connection((conn->state == CS_SYN_SENT) ? UTP_ECONNREFUSED : UTP_ECONNRESET);
}

// Should be called when an ICMP message is received that should tear down the connection.
//
// Returns 1 if the UDP payload (delivered in the ICMP packet) was recognized as a UTP packet, or 0 if it was not
//
// @ctx: utp_context
// @buf: Contents of the original UDP payload, which the ICMP packet quoted.  *Not* the ICMP packet itself.
// @len: buffer length
// @to: destination address of the original UDP pakcet
// @tolen: address length
int utp_process_icmp_error(utp_context *ctx, const uint8_t *buffer, size_t len, const struct sockaddr *to, socklen_t tolen)
{
	UTPSocket* conn = parse_icmp_payload(ctx, buffer, len, to, tolen);
	if (!conn) return 0;

	if (icmp_in_flight(conn, (const PacketFormatV1*)buffer))
		icmp_reset(conn);
	return 1;
}

// ICMPv4 (RFC 792) and ICMPv6 (RFC 4443) numbers utp_process_icmp() acts on
static const uint8_t UTP_ICMP4_DEST_UNREACH = 3;
static const uint8_t UTP_ICMP4_NET_UNREACH = 0;	// code of UTP_ICMP4_DEST_UNREACH
static const uint8_t UTP_ICMP4_NET_UNKNOWN = 6;	// code of UTP_ICMP4_DEST_UNREACH
static const uint8_t UTP_ICMP4_NET_PROHIBITED = 9;	// code of UTP_ICMP4_DEST_UNREACH
static const uint8_t UTP_ICMP4_NET_TOS = 11;	// code of UTP_ICMP4_DEST_UNREACH
static const uint8_t UTP_ICMP4_PROT_UNREACH = 2;	// code of UTP_ICMP4_DEST_UNREACH
static const uint8_t UTP_ICMP4_PORT_UNREACH = 3;	// code of UTP_ICMP4_DEST_UNREACH
static const uint8_t UTP_ICMP4_FRAG_NEEDED = 4;	// code of UTP_ICMP4_DEST_UNREACH
static const uint8_t UTP_ICMP6_DEST_UNREACH = 1;
static const uint8_t UTP_ICMP6_NO_ROUTE = 0;	// code of UTP_ICMP6_DEST_UNREACH
static const uint8_t UTP_ICMP6_PORT_UNREACH = 4;	// code of UTP_ICMP6_DEST_UNREACH
static const uint8_t UTP_ICMP6_TOO_BIG = 2;
static const uint8_t UTP_ICMP6_PARAM_PROB = 4;
static const uint8_t UTP_ICMP6_UNKNOWN_NEXT = 1;	// code of UTP_ICMP6_PARAM_PROB: IPv6's protocol unreachable

enum IcmpKind { ICMP_SOFT, ICMP_HARD, ICMP_TOO_BIG };

// Only a report that nothing listens on the peer's port (or for UDP at all)
// ends a connection, as for TCP (RFC 1122 4.2.3.9). Other reports, such as
// host unreachable during a route change, are left to the timeouts.
static IcmpKind icmp_kind(bool v6, uint8_t type, uint8_t code)
{
	if (!v6) {
		if (type != UTP_ICMP4_DEST_UNREACH) return ICMP_SOFT;
		if (code == UTP_ICMP4_FRAG_NEEDED) return ICMP_TOO_BIG;
		if (code == UTP_ICMP4_PORT_UNREACH || code == UTP_ICMP4_PROT_UNREACH) return ICMP_HARD;
		return ICMP_SOFT;
	}
	if (type == UTP_ICMP6_TOO_BIG) return ICMP_TOO_BIG;
	if (type == UTP_ICMP6_DEST_UNREACH && code == UTP_ICMP6_PORT_UNREACH) return ICMP_HARD;
	if (type == UTP_ICMP6_PARAM_PROB && code == UTP_ICMP6_UNKNOWN_NEXT) return ICMP_HARD;
	return ICMP_SOFT;
}

// The UTP_ON_ERROR code for a report that leaves the connection open, for a
// timeout to give: the peer's port closed (`refused`, a hard report from the
// peer), no route to the peer's net, or any other reason the peer cannot be
// reached.
static int icmp_error_code(bool v6, uint8_t type, uint8_t code, bool refused)
{
	if (refused) return UTP_ECONNREFUSED;
	if (v6) return (type == UTP_ICMP6_DEST_UNREACH && code == UTP_ICMP6_NO_ROUTE) ? UTP_ENETUNREACH : UTP_EHOSTUNREACH;
	if (type != UTP_ICMP4_DEST_UNREACH) return UTP_EHOSTUNREACH;
	switch (code) {
		case UTP_ICMP4_NET_UNREACH:
		case UTP_ICMP4_NET_UNKNOWN:
		case UTP_ICMP4_NET_PROHIBITED:
		case UTP_ICMP4_NET_TOS:
			return UTP_ENETUNREACH;
		default:
			return UTP_EHOSTUNREACH;
	}
}

// Port or protocol unreachable comes from the peer's host, or from the NAT
// in front of it, which has the peer's address. From another node, it is
// not about the peer. With no AF_INET or AF_INET6 address, the sender is
// not known.
static bool icmp_from_peer(const UTPSocket *conn, const utp_icmp_report *r)
{
	const struct sockaddr *o = r->offender;
	if (!o || r->offenderlen < (socklen_t)sizeof(sockaddr_in))
		return true;
	if (o->sa_family == AF_INET6) {
		if (r->offenderlen < (socklen_t)sizeof(sockaddr_in6))
			return true;
	} else if (o->sa_family != AF_INET)
		return true;
	const PackedSockAddr offender((const sockaddr_storage*)r->offender, r->offenderlen);
	return memcmp(&offender._in, &conn->addr._in, sizeof offender._in) == 0;
}

// Should be called for every ICMP or ICMPv6 error report on the UDP socket.
// libutp decides what it means: "too big" goes to the MTU search; port or
// protocol unreachable for a packet still in flight ends the connection,
// unless it comes from another node than the peer, or UTP_ICMP_SOFT is
// set while connecting; other reports change nothing, also while
// connecting, so that a brief route change cannot fail a connect.
//
// Returns 1 if the UDP payload (delivered in the ICMP packet) was recognized as a UTP packet, or 0 if it was not
int utp_process_icmp(utp_context *ctx, const utp_icmp_report *r)
{
	UTPSocket* conn = parse_icmp_payload(ctx, r->buffer, r->len, r->to, r->tolen);
	if (!conn) return 0;

	// A late report on a packet the peer has acked is soft (RFC 5927 4.1).
	// So is a late "too big", which would otherwise lower the MTU ceiling
	// on a stale or forged report (RFC 8899 4.6.1).
	const PacketFormatV1 *pf = (const PacketFormatV1*)r->buffer;
	const IcmpKind kind = icmp_kind((r->flags & UTP_ICMP_V6) != 0, r->type, r->code);
	const bool in_flight = icmp_in_flight(conn, pf);
	const bool from_peer = icmp_from_peer(conn, r);
	// UTP_ICMP_SOFT is for a hole-punch connect: once open, the peer is there
	const bool soft = !from_peer || (conn->icmp_soft && conn->state == CS_SYN_SENT);
	// The peer may be gone, its host rate-limiting reports on later ACKs
	const bool ask = !in_flight && kind == ICMP_HARD && !soft && pf->type() == ST_STATE
		&& pf->connid == conn->conn_id_send
		&& conn->state >= CS_CONNECTED && conn->state < CS_GOT_FIN;
	const char *what = ask ? "on an older ACK, asks again"
		: !in_flight ? "not in flight, ignored"
		: kind == ICMP_TOO_BIG ? "too big"
		: kind == ICMP_SOFT ? "soft, ignored"
		: !from_peer ? "hard, not from the peer, ignored"
		: soft ? "hard, ignored (UTP_ICMP_SOFT)"
		: "hard, ends the connection";
	conn->log(UTP_LOG_NORMAL, "ICMP %s%u/%u about seq_nr:%u: %s", (r->flags & UTP_ICMP_V6) ? "v6 " : "", r->type,
		r->code, (unsigned)(uint16_t)pf->seq_nr, what);

	if (ask) {
		utp_update_clock(ctx);
		conn->send_keep_alive();
	}
	if (!in_flight) return 1;
	if (kind == ICMP_TOO_BIG)
		return icmp_too_big(conn, r->buffer, r->next_hop_mtu);
	if (kind == ICMP_HARD && !soft)
		icmp_reset(conn);
	else
		conn->icmp_error = icmp_error_code((r->flags & UTP_ICMP_V6) != 0, r->type, r->code,
			kind == ICMP_HARD && from_peer);
	return 1;
}
