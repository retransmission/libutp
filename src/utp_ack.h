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

#ifndef __UTP_ACK_H__
#define __UTP_ACK_H__

#include <stdint.h>

#include <limits>

#include "utp_socket.h"

// What one ACK newly acks, cumulatively and selectively.
struct AckCount {
	int acks = 0;
	size_t acked_bytes = 0;
	int64_t min_rtt = std::numeric_limits<int64_t>::max();
	bool oldest_acked = false, newly_acked = false, sack_empty = false;
	uint64_t max_sacked_send_nr = 0;
};

AckCount count_acked(UTPSocket *conn, const PacketFormatV1 *pf1, const uint16_t pk_ack_nr,
	const uint8_t *selack_ptr, const uint64_t time);
void ack_sent_packets(UTPSocket *conn, const PacketFormatV1 *pf1, const uint16_t pk_ack_nr,
	const uint64_t time, const int acks, UTPSocket::DelayCredit &credit);
void count_duplicate_ack(UTPSocket *conn, const PacketFormatV1 *pf1, const uint16_t pk_ack_nr,
	const uint8_t pk_flags, const uint8_t *selack_ptr, const AckCount &count, const uint64_t time);
void resend_losses(UTPSocket *conn, const PacketFormatV1 *pf1, const uint16_t pk_ack_nr,
	const uint8_t pk_flags, const uint8_t *selack_ptr, const bool dup_ack, const uint64_t time,
	const uint64_t cut_send_nr, UTPSocket::DelayCredit &credit);
void resend_deferred_losses(UTPSocket *conn);

#endif //__UTP_ACK_H__
