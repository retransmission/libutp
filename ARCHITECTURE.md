# Architecture of libutp

This file describes the architecture that libutp keeps: which part owns which
job, how the parts call each other, and where a change belongs. Code that does
not match it yet is debt. Move that code toward this design when you change
it. [CODING_STANDARD.md](CODING_STANDARD.md) has the rules for the code, and
[GLOSSARY.md](GLOSSARY.md) has the protocol terms.

## Purpose

libutp is uTP (BEP 29): reliable, ordered byte streams over UDP, with LEDBAT
congestion control. The application owns the UDP socket, the event loop and
the clock. It gives each datagram and each ICMP error to libutp, and libutp
sends each datagram through a callback. libutp does not read or send
datagrams itself. The library is C++17 with a C11 API. One thread at a time
calls into one context.

## Structure

```
libutp/
|-- include/libutp/   the public C API, the only headers an application includes
|-- src/              the library: one source file for each area
|-- tests/            unit tests through the public API, and simulations
|-- bench/            benchmarks of whole transfers
`-- ucat.c            example program
```

An **area** is one job of the protocol, for example ICMP or the MTU search.
Each area has one source file in `src/`, named for the area, and may have a
private header when only one or two callers need its declarations. Two shared
internal headers hold what many areas need: the wire format, and the socket
state. Support is the exception: each of its helpers has its own files.

## Layers

Calls go down only. A lower layer returns a result, and its caller decides
what to do next. Callbacks are the one way up.

```
application
`-- public API                      entry point of each event
    `-- areas                       the protocol
        |-- wire format, socket state   shared types and inline helpers
        `-- callbacks  ->  application  sendto, read, state change, clock, MTU
```

## Areas

| Area | Owns |
|---|---|
| Wire format | Packet headers, extensions, sequence-number arithmetic, the packet pool |
| Socket state | The socket struct, shared constants |
| Receive demux | Finding the socket of a datagram, accepting a SYN, resets to unknown connections, RST info |
| Incoming | One received packet of one socket: ACK fields, FIN, state changes |
| Reorder buffer | Packets held out of order, payload delivery, the debug check of both buffers |
| ACK | Acknowledged packets, selective ACKs, fast resend, spurious-timeout detection, RTT samples |
| Congestion control | LEDBAT: delay sampling, clock drift, growth and decrease of the congestion window, slow start, loss cuts |
| Send | Building and sending packets: data, ACK, keepalive, window probe, reset; the send window; the deferred-ACK list |
| Write | The application's writes, by copy and by reference, into packets |
| Timers | The RTO, the tail loss probe, deferred ACKs, keepalives, window probes, close delays, and the deletion of dead sockets |
| MTU search | The floor, the ceiling, probes, black-hole detection |
| ICMP | ICMP reports: packet too big, hard and soft errors |
| Lifecycle | Creating, connecting, closing and resetting a socket; socket options; statistics |
| Context | Context creation, context options, logging |
| Callbacks | The calls from libutp to the application, and their defaults |
| Clock | The default clock, and the one clock reading per API call |
| Platform | The route-MTU lookup and default random numbers of each OS |
| Support | Peer addresses and their text form, hashing, big-endian integers, the delay history, small templates |

An area does the job it owns, and asks the owner for every other job. For
example, Incoming gives each ACK to the ACK area and each delay sample to
Congestion control, the ACK area asks Congestion control for loss cuts, and
Send asks Congestion control whether a resend goes into a still-full queue.

### Calls between areas

| From | Calls |
|---|---|
| Receive demux | Incoming, Lifecycle, Send, Callbacks |
| Incoming | Reorder buffer, ACK, Congestion control, Send, Callbacks |
| Reorder buffer | Callbacks |
| ACK | Congestion control, MTU search, Send |
| Write | Send |
| Send | Congestion control, MTU search, Callbacks |
| Timers | Receive demux, Reorder buffer, ACK, Congestion control, Send, MTU search, Lifecycle, Callbacks |
| MTU search | Callbacks |
| ICMP | Receive demux, MTU search, Send, Lifecycle |
| Lifecycle | Receive demux, Reorder buffer, MTU search, Send, Callbacks |
| Socket state | Callbacks |
| Context | Lifecycle, Callbacks, Platform |
| Callbacks | Platform |
| Clock | Callbacks |
| Every area | Wire format, Socket state, Context, Clock, Support |

A call that is not in this table is a design change. Add it to the table in
the same change, with the reason.

## Data flows

Each flow starts at one function of the public API.

- **Receive:** `utp_process_udp()` -> Receive demux -> Incoming -> ACK and
  Congestion control -> payload to the application through a callback -> Send
  for the room the ACK made. After the last datagram of one read of the UDP
  socket, `utp_issue_deferred_acks()` sends one ACK for each socket that needs
  one.
- **Send:** `utp_write()`, `utp_writev()` or `utp_write_ref()` -> Write ->
  Send while the window has room -> the sendto callback.
- **Timers:** `utp_check_timeouts()` -> Timers -> Receive demux to expire the
  RST info. Then, for each socket -> Send, ACK, Congestion control or MTU
  search. Timers also deletes the sockets that have ended.
- **ICMP:** `utp_process_icmp()` -> ICMP -> Receive demux to find the socket ->
  MTU search for packet too big, Lifecycle for a hard error, or Send for a hard
  error on an older ACK.

## Places where behavior can change

- **Callbacks:** the application replaces a default, for example the clock,
  the UDP MTU or sendto.
- **Context options:** log levels and the defaults for new sockets.
- **Socket options:** for example the target delay, soft ICMP and write by
  reference.
- **Build options:** debug logging of each packet, and invariant checks.

## Where to make a change

| Change | Place |
|---|---|
| A new API function | The public API, and the area that owns the job |
| A new socket or context option | The public API and Lifecycle or Context |
| A new callback | The public API, Callbacks, and a default in Platform if one is needed |
| A new header extension | Wire format, and the area that sends it |
| A change of congestion control | Congestion control |
| A new job | A new area: its own file in `src/`, and a row in each table above |
| A test of new behavior | `tests/`, through the public API |
