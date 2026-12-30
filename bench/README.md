# utp-bench

Measures libutp alone: one sending and one receiving `utp_context` in one process, with no BitTorrent client around them. It reports throughput, CPU time per GiB and the link's drops (over `--udp`, only the receiver's socket-buffer overflows: netem's drops don't show), and can log a time series of rate and queueing delay. Linux only (futex, `UDP_GRO`, `UDP_SEGMENT`).

| file | what it does |
|---|---|
| `utp-bench.cc` | the benchmark |
| `build.sh` | builds `utp-bench` against one or more libutp refs, for A/B comparisons |
| `transport-link.py` | runs `utp-bench --udp` in a Docker container behind netem: delay, rate, loss, reordering |
| `series-summary.py` | one line per `--csv` time series: mean and steady rate, time to 90%, delay, drops |

## Build

```sh
bench/build.sh base=main mine=HEAD     # -> bench/out/{base,mine}/utp-bench
bench/build.sh both=main+my/branch     # a ref with other refs merged onto it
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

The container mounts the host's root read-only and runs the benchmark as the calling user. Only the netem setup and `perf` run as root. `--loss-percent` and `--reorder-percent` put a tbf in front of netem, which splits GSO super-packets into datagrams before netem drops or reorders them. The link options of the in-memory link are refused with `--udp`: over UDP they come from `transport-link.py`.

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
utp-bench link memory mib 13 wall_s 5.001 MiB/s 2.6 cpu_s 0.02 cpu_s/GiB 1.784 drops 0 ... reordered 471 verify_errors 0
```

`utp-bench --help` lists every option, the link it applies to, and the options it needs. Beyond the links:

- `--verify` checks every received byte against a pattern derived from its stream offset.
- `--threads [--cpus A,B]` runs each context on its own pinned thread, by default on the first two CPUs the process may run on.
- `--zerocopy-batch` and `--hold-time` measure libutp send-path experiments. `--hold-time` needs a libutp with `utp_context_hold_time()`, found at run time.
- `--app-rate-mbit R` gives the sender only R Mbit/s of data, in whole `--write-kib` pieces. This sets the transfer rate only while the window can carry more than R. No wait ends when a piece is due: the sender writes it after the next packet or 5 ms wait, so the data goes out in bursts.
- `--sender-lib SO` and `--receiver-lib SO` run that end on a shared libutp build (`bench/build.sh --shared`) instead of the one linked in, so one run can pair two libutp versions, e.g. a changed sender and a released receiver. Each copy is loaded with `RTLD_DEEPBIND`, which ASan does not support. Both ends use the callback and option numbers of the `utp.h` utp-bench was built with, so pair builds whose `utp.h` enums agree.
- `--ips S,R` and `--netns S,R` (with `--udp`) put the two sockets on other addresses or in other network namespaces.
- `--source-mib N` writes the stream from an N MiB buffer, walked in order, instead of one hot 64 KiB buffer, so libutp's copy reads memory as cold as a client's output buffer. `--write-kib K` sets the bytes per write call (default 64).
- `--udp-mtu N` sets what `UTP_GET_UDP_MTU` answers; `--log-mtu` prints libutp's MTU search.

The comment at the top of `utp-bench.cc` describes the design: the two links, threads and the zerocopy rule.

## Notes

- Run A/B comparisons alternately (base, mine, base, mine) on an otherwise idle machine. A single run of a few seconds is enough for large effects; small ones need several runs.
- On a 0 ms link the harness reads the clock once per loop pass, so nearly all clock reads in a profile are libutp's own.
- **Reordering.** libutp counts a packet as lost once 3 later packets have been acked (`DUPLICATE_ACKS_BEFORE_RESEND`), and halves its window at most once per window of packets sent and at most once per 100 ms. When the original of such a resend arrives, the path reorders: the count rule goes off for the connection, and a packet is lost when one sent a reorder window (RTT/4) after it is acked. So on a path with a reorder gap of 4 or more, the first such resend costs a window cut, and later reordering costs nothing unless a packet arrives more than the reorder window late. A peer without selective ACK keeps the count rule.
