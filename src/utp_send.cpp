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

#include <assert.h>
#include <inttypes.h>
#include <string.h>

#include <algorithm>

#include "utp_socket.h"

static void utp_register_sent_packet(utp_context *ctx, size_t length)
{
	ctx->context_stats._nraw_send[size_bucket(length)]++;
}

static void send_to_sockaddr(utp_context *ctx, const uint8_t *p, size_t len, const PeerSockAddr &to, socklen_t tolen, uint32_t flags)
{
	utp_register_sent_packet(ctx, len);
	utp_call_sendto(ctx, NULL, p, len, &to.sa, tolen, flags);
}

void send_to_addr(utp_context *ctx, const uint8_t *p, size_t len, const PackedSockAddr &addr, uint32_t flags = 0)
{
	PeerSockAddr to;
	const socklen_t tolen = addr.to_sockaddr(&to);
	send_to_sockaddr(ctx, p, len, to, tolen, flags);
}

void UTPSocket::schedule_ack()
{
	if (!ack_scheduled()) {
		UTP_DEBUG_LOG(log, "schedule_ack");
		ida = ctx->ack_sockets.size();
		ctx->ack_sockets.push_back(this);
	} else {
		UTP_DEBUG_LOG(log, "schedule_ack: already in list");
	}
}

// @ref: a packet written with utp_write_ref(); b is then its header, and length counts its payload too
void UTPSocket::send_data(uint8_t* b, size_t length, bandwidth_type_t type, uint32_t flags, const OutgoingPacket *ref,
	size_t padding)
{
	// time stamp this packet with local time, the stamp goes into
	// the header of every packet at the 8th byte for 8 bytes :
	// two integers, check packet.h for more
	uint64_t time = utp_socket_microseconds(ctx, this);

	PacketFormatV1* b1 = (PacketFormatV1*)b;
	b1->tv_usec = (uint32_t)time;
	b1->reply_micro = reply_micro;

	last_sent_packet = ctx->current_ms;

	_stats.nbytes_xmit += length;
	++_stats.nxmit;

	if (ctx->callbacks[UTP_ON_OVERHEAD_STATISTICS]) {
		size_t n;
		if (type == payload_bandwidth) {
			// if this packet carries payload, just
			// count the header as overhead
			type = header_overhead;
			n = get_overhead() + padding;
		} else {
			n = length + get_udp_overhead();
		}
		utp_call_on_overhead_statistics(ctx, this, true, n, type);
	}
	UTP_DEBUG_LOG(log, "send %s len:%u id:%u timestamp:%" PRIu64 " reply_micro:%u flags:%s seq_nr:%u ack_nr:%u",
		addrfmt(addr, addrbuf), (unsigned)length, conn_id_send, time, reply_micro, flagnames[b1->type()],
		(uint16_t)b1->seq_nr, (uint16_t)b1->ack_nr);
	if (ref) {
		utp_register_sent_packet(ctx, length);
		utp_call_sendto_ref(ctx, this, b, length - ref->payload, ref->offset, ref->payload,
			&peer_sockaddr.sa, peer_sockaddr_len, flags);
	} else {
		send_to_sockaddr(ctx, b, length, peer_sockaddr, peer_sockaddr_len, flags);
	}
}

void UTPSocket::send_state(const uint16_t ack)
{
	PacketFormatAckV1 pfa;

	size_t len;
	last_rcv_win = get_rcv_window();
	pfa.pf.set_version_and_type(1, ST_STATE);
	pfa.pf.ext = 0;
	pfa.pf.connid = conn_id_send;
	pfa.pf.ack_nr = ack;
	pfa.pf.seq_nr = seq_nr;
	pfa.pf.windowsize = (uint32_t)last_rcv_win;
	len = sizeof(PacketFormatV1);

	if (sends_selective_ack()) {
		// if reorder count > 0, send a selective ACK.
		pfa.pf.ext = 1;
		pfa.ext_next = 0;

		// reorder count should only be non-zero
		// if the packet ack_nr + 1 has not yet
		// been received
		assert(inbuf.get(ack + 1) == NULL);
		// Generate bit mask of segments received: every packet held that the mask has a bit for
		// (SACK_MAX_BYTES), so the peer need not resend any of them, and sees each hole in one
		// round trip. A packet held is less than inbuf.size() - 1 past the next one expected
		// (utp_process_incoming() grows inbuf to hold it). A keepalive acks one packet less
		// (send_keep_alive()), which puts that packet a bit further along: scan every slot of
		// inbuf the mask has a bit for. The slots of the packets up to the next one expected are
		// empty. No more than reorder_count packets are held: stop once that many are marked.
		const size_t window = std::min(inbuf.size(), SACK_MAX_BYTES * 8);
		memset(pfa.acks, 0, ((window + 31) / 32) * 4);
		size_t last = 0;
		for (size_t i = 0, held = 0; i < window && held < reorder_count; i++) {
			if (inbuf.get(ack + i + 2) != NULL) {
				pfa.acks[i >> 3] |= (uint8_t)(1 << (i & 7));
				last = i;
				++held;

				UTP_DEBUG_LOG(log, "EACK packet [%u]", (uint16_t)(ack + i + 2));
			}
		}
		const size_t sack_len = (last / 32 + 1) * 4;
		pfa.ext_len = (uint8_t)sack_len;
		len += sack_len + 2;

		UTP_DEBUG_LOG(log, "Sending EACK %u [%u] len:%u", ack, conn_id_send, (unsigned)sack_len);
	} else {
		UTP_DEBUG_LOG(log, "Sending ACK %u [%u]", ack, conn_id_send);
	}

	removeSocketFromAckList(this);
	send_data((uint8_t*)&pfa, len, ack_overhead);
}

void UTPSocket::send_ack()
{
	send_state(ack_nr);
}

// Should be called each time the UDP socket is drained
void utp_issue_deferred_acks(utp_context *ctx)
{
	assert(ctx);
	if (!ctx || ctx->ack_sockets.empty()) return;

	utp_update_clock(ctx);
	for (size_t i = 0; i < ctx->ack_sockets.size(); i++) {
		UTPSocket *conn = ctx->ack_sockets[i];
		conn->send_ack();
		i--;
	}
}

void UTPSocket::send_keep_alive()
{
	// A due ACK does the job of the keepalive too, and the peer needs its ack_nr.
	if (ack_scheduled()) {
		send_ack();
		return;
	}

	const uint16_t ack = ack_nr - 1;

	UTP_DEBUG_LOG(log, "Sending KeepAlive ACK %u [%u]", ack, conn_id_send);

	send_state(ack);
}

// Ask the peer for its window, with nothing in flight: a copy of the last packet it acked, with
// one byte in place of the payload (BEP 29: ST_DATA always has one). The peer drops the byte as a
// duplicate, and its ACK carries the window. A new byte would be past a window of 0: a peer that
// drops it never acks it, and the timeouts would end a connection whose peer is alive. And a
// queued packet already has the next number.
// An ACK goes first: a libutp peer reads no ack_nr or window from a duplicate, and an ICMP error
// about one counts as late (icmp_in_flight()).
void UTPSocket::send_window_probe()
{
	assert(cur_window == 0);

	const uint16_t next_seq_nr = seq_nr;
	send_ack();
	// A callback of the ACK's may have queued a packet, for example a FIN, entered close wait,
	// or ended the connection: no probe follows.
	if (seq_nr != next_seq_nr || in_close_wait() || state >= CS_RESET) return;

	uint8_t packet[sizeof(PacketFormatV1) + 1] = {};
	PacketFormatV1 *const p1 = (PacketFormatV1*)packet;
	p1->set_version_and_type(1, ST_DATA);
	p1->connid = conn_id_send;
	p1->windowsize = (uint32_t)last_rcv_win;
	p1->seq_nr = (uint16_t)(oldest_seq() - 1);
	p1->ack_nr = ack_nr;

	UTP_DEBUG_LOG(log, "Sending window probe %u [%u]", (unsigned)window_probes, conn_id_send);

	send_data(packet, sizeof(packet), ack_overhead);
}

void UTPSocket::send_rst(utp_context *ctx,
	const PackedSockAddr &addr, uint32_t conn_id_send, uint16_t ack_nr, uint16_t seq_nr)
{
	PacketFormatV1 pf1;
	zeromem(&pf1);

	size_t len;
	pf1.set_version_and_type(1, ST_RESET);
	pf1.ext = 0;
	pf1.connid = conn_id_send;
	pf1.ack_nr = ack_nr;
	pf1.seq_nr = seq_nr;
	pf1.windowsize = 0;
	len = sizeof(PacketFormatV1);

	send_to_addr(ctx, (const uint8_t*)&pf1, len, addr);
}

// Fills `pad` bytes, at least PROBE_PADDING_MIN, with header extensions, and
// returns the end. Each extension is a 2-byte header (the next extension's
// type, the length) and up to 255 zero bytes.
//
// Many deployed copies of libutp drop a packet whose first extension type is
// 3 or more. So the chain starts with an extension-bits header of zeros,
// which libutp stores and never reads, and at least one padding extension
// follows it: PROBE_PADDING_MIN is both headers, with the padding one empty.
static uint8_t *write_padding(uint8_t *p, size_t pad)
{
	assert(pad >= PROBE_PADDING_MIN);
	p[0] = UTP_EXT_PADDING;
	p[1] = 8;
	memset(p + 2, 0, 8);
	p += 2 + 8;
	pad -= 2 + 8;
	while (pad > 0) {
		size_t len = std::min<size_t>(pad - 2, 255);
		// one byte left over could not hold another extension's header
		if (pad - 2 - len == 1) len--;
		pad -= 2 + len;
		p[0] = pad > 0 ? UTP_EXT_PADDING : 0;
		p[1] = (uint8_t)len;
		memset(p + 2, 0, len);
		p += 2 + len;
	}
	return p;
}

void UTPSocket::send_packet(OutgoingPacket *pkt, const bool fast_resend)
{
	// An ended connection keeps its packets, and ACKs, timers and a send loop still reach them.
	if (state >= CS_RESET) return;

	const bool is_resend = pkt->transmissions > 0;
	const uint64_t prev_send_nr = pkt->send_nr;

	if (!is_resend || pkt->need_resend) {
		cur_window += pkt->payload;
	} else {
		// a fast resend of the probe goes out without the padding
		cur_window -= pkt->padding;
	}
	pkt->padding = 0;
	inflight_peak = std::max(inflight_peak, cur_window);

	pkt->need_resend = false;

	PacketFormatV1* p1 = (PacketFormatV1*)pkt->data;
	p1->ack_nr = ack_nr;
	// Stamp here on every send so last_rcv_win holds only what went out, and a resend advertises
	// the current window rather than its previous send's (peers such as libtorrent take the window
	// from every packet).
	last_rcv_win = get_rcv_window();
	p1->windowsize = (uint32_t)last_rcv_win;
	pkt->time_sent = utp_socket_microseconds(ctx, this);
	pkt->send_nr = ++next_send_nr;
	pkt->sent_window = uint32_t(max_window);
	pkt->sacked_after = 0;
	pkt->fast_resent = fast_resend;
	pkt->last_send_reported_missing = pkt->missing_reported;
	pkt->missing_reported = false;

	if (mtu_reset_due()) {
		// it's time to reset our MTU assupmtions
		// and trigger a new search
		mtu_reset();
	}

	uint16_t const pkt_seq_nr = p1->seq_nr;
	if (in_close_wait())
		extend_close_wait(retransmit_timeout);
	// A resend of the oldest packet restarts the timeout, as in TCP (RFC 6298, 5.3): whatever
	// resent it, its ACK has a round trip to come back. It also supersedes any pending tail
	// loss probe for that packet.
	if (is_resend && pkt_seq_nr == oldest_seq()) {
		if (!in_close_wait())
			rto_timeout = ctx->current_ms + retransmit_timeout;
		// Keep probe_lost_send_nr when send_tail_loss_probe() just armed it for this send.
		if (probe_lost_send_nr != prev_send_nr)
			probe_lost_send_nr = 0;
		duplicate_ack = 0;
	}
	if (is_resend && pkt == mtu.probe) {
		// The probe is being resent, so it was lost. Its resend is
		// unpadded, and an ACK of it must not confirm the probe's size.
		bool acked, unacked;
		packets_after(pkt_seq_nr, acked, unacked);
		mtu_settle_probe(pkt, acked, unacked, "PROBE-RESEND");
	}
	size_t const probe_size = mtu_probe_size_for(pkt);
	if (probe_size != 0) {
		// mtu_probe_size_wanted() probes no size above the ceiling
		assert(probe_size <= mtu.ceiling);
		mtu.probe = pkt;
		pkt->probe_size = (uint32_t)probe_size;
		++_stats.mtu_probes;
		log(UTP_LOG_MTU, "MTU [PROBE] floor:%d ceiling:%d current:%d"
			, mtu.floor, mtu.ceiling, pkt->probe_size);
	}

	if (is_resend)
		++_stats.rexmit;
	pkt->transmissions++;
	if (is_resend && pkt->is_congestion_resend())
		pkt->resent_after_halving = halving_queue_full(pkt->time_sent);
	bandwidth_type_t const type = (state == CS_SYN_SENT) ? connect_overhead
		: !is_resend ? payload_bandwidth
		: retransmit_overhead;
	if (probe_size == 0) {
		// The packet carries ack_nr, so an ACK scheduled before it need not follow. Not while
		// packets are held past a hole: only an ST_STATE carries the selective ACK that tells the
		// peer which, so the ACK stays scheduled for that alone (utp_issue_deferred_acks()).
		if (!sends_selective_ack())
			removeSocketFromAckList(this);
		// built before the floor came down
		send_data((uint8_t*)pkt->data, pkt->length, type,
			UTP_UDP_STABLE_BUFFER | (pkt->length > mtu.floor ? UTP_UDP_FRAGMENT : 0),
			pkt->by_ref ? pkt : NULL);
		return;
	}

	// The padding goes into a copy, so a resend of a lost probe goes out at
	// the packet's own size and fits where the floor does.
	size_t const header_size = get_header_size();
	uint8_t *probe = (uint8_t*)malloc(probe_size);
	memcpy(probe, pkt->data, header_size);
	// a data packet carries no extension (write_outgoing_packet()), and only
	// data packets are probes (mtu_probe_size_for())
	assert(((PacketFormatV1*)probe)->ext == 0);
	((PacketFormatV1*)probe)->ext = UTP_EXT_BITS;
	pkt->padding = probe_size - pkt->length;
	cur_window += pkt->padding;
	inflight_peak = std::max(inflight_peak, cur_window);
	uint8_t *p = write_padding(probe + header_size, pkt->padding);
	// a packet written by reference holds no payload: it goes by reference after the padding
	if (!pkt->by_ref) memcpy(p, pkt->data + header_size, pkt->length - header_size);
	// The path may drop the probe for its size, so a scheduled ACK still goes out on its own.
	send_data(probe, probe_size, type, UTP_UDP_DONTFRAG, pkt->by_ref ? pkt : NULL, pkt->padding);
	free(probe);
}

bool UTPSocket::is_full(size_t bytes, const bool resend)
{
	bytes = std::min(bytes, get_packet_size());
	size_t const max_send = this->max_send();

	// A probe is due: keep room for its padding. In a full window each ACK
	// frees about one packet, which the next one takes, so padding larger
	// than that would never fit (mtu_probe_size_for()), and the search would
	// stall. The window holds at least the probe and three packets after it
	// (mtu_probe_size_wanted()), so the room comes as it drains.
	bool lone;
	size_t const probe_size = mtu_probe_size_wanted(lone);
	size_t const needed = probe_size != 0 && !lone ? probe_size - get_header_size() : bytes;

	// A lone probe is due instead: it goes out only as the oldest packet,
	// with nothing else in flight. In a full window that stays small, each
	// ACK frees room for the next packet while others are still in flight,
	// so no new packet would ever be the oldest. Hold new packets until the
	// window drains, once per probe. A resend still goes out: it cannot be the
	// probe, and it must be acked before a new packet can be the oldest.
	bool const lone_probe_waits = !resend && lone && cur_window > 0;

	// A held packet waits for its window. After the MTU shrinks, a full packet may fit a window
	// that the held one does not.
	const bool held = window_holds_oldest();
	const bool full = held || lone_probe_waits || cur_window + needed > max_send;

	UTP_DEBUG_LOG(log, "is_full:%s. cur_window:%u pkt:%u max:%u cur_window_packets:%u max_window:%u"
		" reserve:%u lone_probe_waits:%d held:%d"
		, full ? "true" : "false"
		, (unsigned)cur_window, (unsigned)bytes, (unsigned)max_send, cur_window_packets
		, (unsigned)max_window, (unsigned)(needed - bytes), lone_probe_waits, held);

	if (full) {
		last_maxed_out_window = ctx->current_ms;
		// a lone probe waits for the MTU search, which is ours
		set_send_limit(held || (!lone_probe_waits && max_send == max_window_user)
			? SEND_LIMIT_RWND : SEND_LIMIT_CWND);
		return true;
	}
	set_send_limit(SEND_LIMIT_APP);
	return false;
}

bool UTPSocket::is_write_full(size_t const bytes)
{
	if (cur_window_packets < MAX_FLIGHT_PACKETS) {
		// Behind a peer window below a full packet, count the bytes that wait too: is_full() does
		// not, and the packet they are in would outgrow the window.
		size_t const packet_size = get_packet_size();
		size_t const queued = bytes < packet_size && max_window_user < packet_size
			? unsent_payload() : 0;
		return is_full(bytes + queued);
	}

	UTP_DEBUG_LOG(log, "is_write_full:true cur_window_packets:%d MAX:%d", cur_window_packets, MAX_FLIGHT_PACKETS);

	last_maxed_out_window = ctx->current_ms;
	set_send_limit(SEND_LIMIT_CWND);
	return true;
}

void UTPSocket::notify_writable()
{
	if (state == CS_CONNECTED_FULL && !is_write_full(new_packet_size())) {
		state = CS_CONNECTED;
		UTP_DEBUG_LOG(log, "Socket writable. max_window:%u cur_window:%u packet_size:%u",
			(unsigned)max_window, (unsigned)cur_window, (unsigned)get_packet_size());
		utp_call_on_state_change(this->ctx, this, UTP_STATE_WRITABLE);
	}
}

void UTPSocket::set_send_limit(SendLimit limit)
{
	uint32_t const ms = (uint32_t)(ctx->current_ms - send_limit_ms);
	switch (send_limit) {
	case SEND_LIMIT_NONE: break;
	case SEND_LIMIT_APP: _stats.app_limited_ms += ms; break;
	case SEND_LIMIT_CWND: _stats.cwnd_limited_ms += ms; break;
	case SEND_LIMIT_RWND: _stats.rwnd_limited_ms += ms; break;
	}
	send_limit = limit;
	send_limit_ms = ctx->current_ms;
}

bool UTPSocket::flush_packets()
{
	size_t packet_size = get_packet_size();

	// Start at flush_from, or at the oldest packet in flight if it is outside the window.
	// Packets before it need nothing, so a window of sent packets is not scanned again
	// for every new packet or ACK.
	const uint16_t oldest = oldest_seq();
	uint16_t first = oldest;
	if (((flush_from - oldest) & ACK_NR_MASK) <= cur_window_packets) {
		first = flush_from;
	}
	flush_from = first;

	// send packets that are waiting on the pacer to be sent
	// i has to be an unsigned 16 bit counter to wrap correctly
	// signed types are not guaranteed to wrap the way you expect
	for (uint16_t i = first; i != seq_nr && state < CS_RESET; ++i) {
		OutgoingPacket *pkt = outbuf.get(i);
		if (pkt == 0 || (pkt->transmissions > 0 && pkt->need_resend == false)) {
			if (flush_from == i) flush_from = i + 1;
			continue;
		}
		// Is the window full? Each data packet waits for the room of a full one, until a window
		// probe is due: then one that fits the window goes. A payloadless packet (ST_FIN) takes
		// no window bytes. A resend of the oldest packet goes out even past the window, as in TCP
		// (RFC 6582, 3.2): the peer's window may stay under one packet, and in CS_GOT_FIN no
		// timeout resends.
		if (pkt->payload > 0) {
			const bool resend = pkt->transmissions > 0;
			const size_t room = window_probe_due() ? pkt->payload : packet_size;
			if (is_full(room, resend) && !(resend && i == oldest)) return true;
		}

		// Nagle check, unless UTP_NODELAY is set:
		// don't send the last packet if we have one packet in-flight
		// and the current packet is still smaller than packet_size.
		// A resend cannot grow: it goes.
		if (nodelay ||
			i != ((seq_nr - 1) & ACK_NR_MASK) ||
			cur_window_packets == 1 ||
			pkt->payload >= packet_size ||
			pkt->transmissions > 0) {
			send_packet(pkt);
			if (flush_from == i) flush_from = i + 1;
		}
	}
	return false;
}

// Whether flush_packets() would send each full packet written from now on as soon as it is
// written, while the window has room: no packet waits to be sent. Not while an MTU probe is due:
// is_full() then keeps room for its padding, or holds new packets for a lone probe. Not when the
// next send_packet() resets the MTU search: packets after it take the new packet size.
bool UTPSocket::sends_each_new_packet()
{
	if (mtu_reset_due()) return false;
	// a probe only the oldest packet may carry counts too
	bool lone;
	if (mtu_probe_size_wanted(lone) != 0) return false;
	if (flush_from == seq_nr) return true;
	if (flush_from != uint16_t(seq_nr - 1)) return false;
	const OutgoingPacket *last = outbuf.get(seq_nr - 1);
	return last == NULL || (last->transmissions > 0 && !last->need_resend);
}

// The new packets of `packet_size` bytes that a write of `bytes` may queue for one
// flush_packets(), which then sends them as one flush after each would: 1 if each needs its own.
// The caller's is_write_full() just returned false: the window has room for a packet, and fewer
// than MAX_FLIGHT_PACKETS are queued.
size_t UTPSocket::packets_per_flush(size_t const bytes, size_t const packet_size)
{
	if (bytes < 2 * packet_size || !sends_each_new_packet()) return 1;
	const size_t room = (max_send() - cur_window) / packet_size;
	const size_t slots = MAX_FLIGHT_PACKETS - cur_window_packets;
	// NOLINTNEXTLINE(modernize-min-max-use-initializer-list): see max_send()
	return std::min(std::min(bytes / packet_size, room), slots);
}
