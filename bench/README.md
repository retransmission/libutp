# utp-bench

Measures libutp alone: one sending and one receiving `utp_context` in one process, with no BitTorrent client around them. It reports throughput, CPU time per GiB and the link's drops, and can log a time series of rate and queueing delay. Linux only (futex, `UDP_GRO`, `UDP_SEGMENT`).

| file | what it does |
|---|---|
| `utp-bench.cc` | the benchmark |
| `build.sh` | builds `utp-bench` against one or more libutp refs, for A/B comparisons |
| `transport-link.py` | runs `utp-bench --udp` in a Docker container behind netem: delay, rate, loss, reordering |
| `series-summary.py` | one line per `--csv` time series: mean and steady rate, time to 90%, delay, drops |

## Build

```sh
bench/build.sh base=post-3.4-transmission mine=HEAD     # -> bench/out/{base,mine}/utp-bench
bench/build.sh both=post-3.4-transmission+my/branch     # a ref with other refs merged onto it
```

Each variant is built in a temporary worktree. libutp is linked statically with LTO by default, which is how clients usually embed it. `--shared` builds libutp as a shared library instead, so `perf` shows libutp as its own binary; it overstates per-call costs, so use it for profiles, not for A/B numbers. `utp-bench.cc` always comes from the working tree, so every variant runs the same benchmark. `EXTRA_FLAGS` go to every compile, e.g. `EXTRA_FLAGS="-fsanitize=address,undefined -UNDEBUG -D_DEBUG"` for a sanitizer build with libutp's asserts on.

## Two links

**In memory (default).** libutp's sendto callback queues the packet in a ring, and the loop hands it to the other context once the link's delay has passed. There are no syscalls, so a profile shows libutp's own cost. The link can add:

| option | effect |
|---|---|
| `--rtt-ms MS` | delay, split evenly between the two directions |
| `--loss-percent P` | drop P% of packets |
| `--reorder-percent P [--reorder-gap N]` | hold P% of packets back until the next N (default 3) packets in that direction have passed them |
| `--rate-mbit R [--queue-ms Q \| --queue-packets N]` | a drop-tail bottleneck on the data direction |
| `--rate-steps "T:R,..."` | change the bottleneck rate during the run |
| `--path-mtu N [--icmp]` | drop datagrams bigger than an N-byte IP MTU, optionally reporting each as ICMP |

Each packet meets them in that order: MTU, loss, bottleneck and delay, reordering. A choking
bottleneck, e.g. 60, 15 and 4 Mbit/s for 30 s each: `--rate-steps 0:60,30:15,60:4,90:60,120:15`.

**UDP sockets (`--udp`).** Two sockets on 127.0.0.1, on free ports unless `--port` says otherwise. `--mmsg`, `--gso` and `--gro` batch the sends and reads the way a client using `sendmmsg`, `UDP_SEGMENT` and `UDP_GRO` would. Delay, loss and reordering then come from netem:

```sh
bench/transport-link.py bench/out/mine/utp-bench --rtt-ms 25 --loss-percent 1 -- --udp --gso --gro --seconds 10
bench/transport-link.py bench/out/mine/utp-bench --rtt-ms 25 --reorder-percent 5 -- --udp --seconds 10
bench/transport-link.py bench/out/mine/utp-bench --rtt-ms 0 --perf -- --size-mib 2048    # CPU profile
```

The container mounts the host's root read-only and runs the benchmark as the calling user. Only the netem setup and `perf` run as root. `--reorder-percent` puts a tbf in front of netem, which splits GSO super-packets into datagrams before netem reorders them. The link options of the in-memory link are refused with `--udp`: over UDP they come from `transport-link.py`.

## Run

```sh
B=bench/out/mine/utp-bench
$B --size-mib 1024                                   # CPU-bound: throughput and CPU s/GiB
$B --seconds 15 --rtt-ms 25 --sample-ms 100 --csv rtt25.csv
$B --seconds 5 --rtt-ms 25 --reorder-percent 5 --reorder-gap 10 --verify
bench/series-summary.py .                            # summarise the CSVs in a directory
```

Each run prints one line, for example:

```
utp-bench link memory mib 188 wall_s 5.001 MiB/s 37.7 cpu_s 0.31 cpu_s/GiB 1.672 drops 0 ... reordered 7322 verify_errors 0
```

`utp-bench --help` lists every option, the link it applies to, and the options it needs. Beyond the links:

- `--verify` checks every received byte against a pattern derived from its stream offset.
- `--threads [--cpus A,B]` runs each context on its own pinned thread.
- `--zerocopy-batch` and `--hold-time` measure libutp send-path experiments. `--hold-time` needs a libutp with `utp_context_hold_time()`, found at run time.
- `--sender-lib SO` and `--receiver-lib SO` run that end on a shared libutp build (`bench/build.sh --shared`) instead of the one linked in, so one run can pair two libutp versions, e.g. a changed sender and a released receiver. Each copy is loaded with `RTLD_DEEPBIND`, which ASan does not support. Both ends use the callback and option numbers of the `utp.h` utp-bench was built with, so pair builds whose `utp.h` enums agree.
- `--ips S,R` and `--netns S,R` (with `--udp`) put the two sockets on other addresses or in other network namespaces.
- `--source-mib N` writes the stream from an N MiB buffer, walked in order, instead of one hot 64 KiB buffer, so libutp's copy reads memory as cold as a client's output buffer. `--write-kib K` sets the bytes per write call (default 64).
- `--write-ref` writes with `utp_write_ref()` from a ring the bench owns (`--source-mib`, default 32 MiB): libutp's data packets refer to the ring, and every link sends the header plus the ring's bytes. The bench reuses a byte once `utp_write_ref_acked()` has passed it and no queued `--zerocopy-batch` datagram points to it. With `--verify` it also overwrites released bytes, so a wrong release shows as verify errors; `--ref-release-early` releases bytes once written, to prove that. `--write-kib 0` hands libutp all free ring bytes per call. The sender's socket is set to `UTP_WRITE_REF` before its first write. It needs a `utp.h` that defines `UTP_HAS_WRITE_REF` at build time, and a `--sender-lib` with `utp_write_ref()`; without the macro, `--write-ref` exits 2 and the other options write by copying.
- `--udp-mtu N` sets what `UTP_GET_UDP_MTU` answers; `--log-mtu` prints libutp's MTU search.

The comment at the top of `utp-bench.cc` describes the design: the two links, threads and the zerocopy rule.

## Notes

- Run A/B comparisons alternately (base, mine, base, mine) on an otherwise idle machine. A single run of a few seconds is enough for large effects; small ones need several runs.
- On a 0 ms link the harness reads the clock once per loop pass, so nearly all clock reads in a profile are libutp's own.
- **Reordering.** libutp counts a packet as lost once 3 later packets have been acked (`DUPLICATE_ACKS_BEFORE_RESEND`), and halves its window at most once per 100 ms. There is no time threshold, so a reorder gap of 3 costs nothing and a gap of 4 or more costs a resend and a window cut. Example, 25 ms RTT, 5% of packets reordered: 37.9 MiB/s at gap 3, 8.9 MiB/s at gap 4.
