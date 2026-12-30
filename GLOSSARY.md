# libutp

libutp is a uTP (BEP 29) transport over UDP: reliable, ordered byte streams
whose congestion control (LEDBAT) gives way to other traffic. These are the
terms of its protocol and its API. ARCHITECTURE.md says where each one lives.

## Connection

**Context**:
The state that all sockets of one UDP socket share: callbacks, clocks,
options and the table of sockets. The application owns the UDP socket and
gives each datagram to the context.
_Avoid_: instance, engine

**Socket**:
One uTP connection to one peer, inside a context.
_Avoid_: session, stream, conn (except in code)

**Connection ID**:
A 16-bit number that identifies a socket in each packet. The two directions
of one connection use two IDs that are one apart.

**Half-open connection**:
An accepted connection whose peer has not yet sent DATA, or a FIN with ack_nr
one below the SYN-ACK's seq_nr; an ST_STATE does not end it.

**RST info**:
A record of a reset that the context sent in reply to a packet for no known
socket, so that the same packet again gets no second reset.

## Packets

**Packet type**:
One of ST_DATA (payload), ST_STATE (an ACK with no payload), ST_FIN (end of
the stream), ST_RESET (abort) and ST_SYN (connect).

**Sequence number (seq_nr)**:
The 16-bit number of a packet in the order the sender sent it. It wraps.

**Acknowledgement number (ack_nr)**:
The sequence number of the last packet received with none missing before it.

**Extension**:
An optional header after the uTP header: a selective ACK, extension bits or
padding.

**Selective ACK (SACK)**:
A bit mask that tells which packets after ack_nr + 1 the receiver holds.
_Avoid_: EACK (old name in the code)

**Reorder buffer**:
The packets a receiver holds past a hole, until the hole fills.

**Deferred ACK**:
An ACK held until the application flushes it with `utp_issue_deferred_acks()`,
an outgoing packet carries it, or `utp_check_timeouts()` sends it, so one ACK
covers all datagrams of a read or window updates between timer runs.

**Keepalive**:
An empty packet that keeps a NAT mapping open on an idle connection.

## Windows and congestion control

**Bytes in flight (cur_window)**:
The payload bytes sent and not yet acknowledged, plus the padding of an MTU
probe. A packet marked lost (need_resend) does not count.
_Avoid_: outstanding bytes

**Congestion window (max_window)**:
The most bytes in flight that the sender allows itself.
_Avoid_: cwnd (except in comments about TCP)

**Receive window**:
The bytes a receiver can still take. Each packet advertises it. The sender's
copy of the peer's value is **peer window** (max_window_user).

**Zero window**:
A receive window of 0. The sender then waits for it to open, or for the time
of a window probe.

**Window probe**:
What a sender with data to send sends behind a peer window too small for a full
packet or for the packet it has queued, in case the ACK that opened the window
was lost or never sent. It is due one RTO after the latest of these: the window
became too small, a packet was acked, or the peer advertised 0. While a packet
is queued, a repeated 0 does not restart that time, but the answer to a probe
does. Each probe answered with a window still too small doubles that time, up to
15 s. It is one RTO again once the peer acks a packet or has room for a full one
and the queued one, or on `utp_close()`. Behind a small window with nothing
queued, the probe is a new packet cut to fit. Behind a zero window, or a window
smaller than the queued packet, it is an ACK and a copy of the last packet
acked, with one byte in place of the payload: the peer drops the copy and acks
it again. Without an answer, it goes out again with the backoff of the RTO. The
side that connects sends one new byte instead, after 15 s, while the peer may be
half open: neither side has sent data.

**LEDBAT**:
Congestion control that keeps the queueing delay that a connection adds
near the target delay, and so gives way to other traffic (RFC 6817).

**One-way delay**:
The time from a packet's send timestamp to its arrival, in the receiver's
clock. Only its changes have a meaning, because the two clocks differ.

**Base delay**:
The lowest one-way delay seen recently. It stands for the delay with an
empty queue.

**Queueing delay**:
The one-way delay minus the base delay.

**Target delay**:
The queueing delay that LEDBAT aims for. The default is 100 ms.

**Clock drift**:
The rate at which the peer's clock moves against the local clock. The base
delay is corrected for it.

**Slow start**:
The phase at the start and after a timeout, in which the congestion window
grows by the bytes acked. It ends at the slow-start threshold, when a loss
halves the window, or when the queueing delay passes three quarters of the
target delay.

**Slow-start threshold (ssthresh)**:
The congestion window at which slow start ends.

**Loss cut**:
A decrease of the congestion window as a response to a loss: a halving, or the
restart from one packet after a timeout. The loss of a resend that went out
within a round trip after the last halving began is part of the same overload,
and does not halve the window again.

## Loss and retransmission

**RTT**:
The smoothed round-trip time, from the send times of acknowledged packets.

**RTO**:
The retransmission timeout: the time without an ACK after which the sender
counts the oldest packet lost. It backs off at each timeout in a row.
_Avoid_: retransmit timer

**Timeout**:
The RTO expired. The sender shrinks the window and resends from the oldest
packet.

**Spurious timeout**:
A timeout that a delay caused, not a loss. The sender sees it from the ACK
timestamps and restores the window it had before the timeout.

**Fast resend**:
A resend of a packet that duplicate ACKs or selective ACKs report as lost,
before the RTO.
_Avoid_: fast retransmit (TCP's term)

**Tail loss probe**:
A resend of the oldest packet after two round trips without an ACK, so that
the peer sends an ACK that shows which of the last packets were lost.

## Path MTU

**Path MTU**:
The largest IP datagram that reaches the peer without fragmentation.

**MTU floor**:
The largest packet size known to reach the peer. New packets have this
size.

**MTU ceiling**:
The largest packet size that may still reach the peer. The search probes no
size above it.

**MTU search**:
The search between floor and ceiling with probes (RFC 8899, DPLPMTUD).

**MTU probe**:
A data packet filled to the size under test with a padding extension. Its
loss does not count as congestion.

**Black hole**:
A path that drops large packets and sends no ICMP error. The sender detects
it from timeouts in a row and lowers the floor.

## ICMP

**ICMP report**:
An ICMP error that the application read from its UDP socket and gave to the
context, with the packet that caused it.

**Hard ICMP error**:
An error that ends the connection, for example port unreachable from the
peer.

**Soft ICMP error**:
An error that the connection keeps as the reason if a timeout ends it
later.

**Packet too big**:
An ICMP report with the next-hop MTU of a smaller link. It lowers the MTU
ceiling.

## API

**Stream offset**:
The position of a byte in the stream that a socket sends, from 0.

**Write by reference**:
A mode in which the application keeps the bytes it writes and libutp keeps
only the packet headers. The application sends each data packet from the
header and its own bytes.
_Avoid_: zero-copy (it is one mode of it)

**Held time**:
A clock reading that the context uses in place of its clocks until the
application clears it, so that a batch of API calls reads the clock once.
