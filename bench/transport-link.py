#!/usr/bin/env python3
"""Run utp-bench --udp behind an emulated link: delay, rate, loss, reordering.

Loopback has no delay and no bottleneck. This script runs a host-built utp-bench in a Docker
container that has its own network namespace; netem on that namespace's loopback adds delay,
and optionally a rate limit, loss and reordering. The loopback MTU is an Ethernet-sized 1500
bytes by default. The container mounts the host's root read-only and chroots into it, so the
benchmark runs with the host's libraries and the invoking user's uid; only the link setup (and
perf, with --perf) runs as root, and only inside the container.

    transport-link.py BENCHMARK [--rtt-ms N] [--rate-mbit N [--queue-ms N]] [--loss-percent N]
                      [--reorder-percent N] [--mtu N] [--perf] [-- BENCHMARK-ARGS...]

--reorder-percent N sends N% of packets without netem's delay, so they overtake the packets
queued ahead of them. netem reorders whole packets, and loopback hands it GSO super-packets of
up to 64 KiB, so a tbf in front first splits them into MTU-sized datagrams, as a network card
would. The tbf also carries --rate-mbit; without one it runs at REORDER_SPLIT_RATE_MBIT.

The bottleneck queue holds NETEM_LIMIT packets: seconds of data at modest rates, like a
bufferbloated home router, so congestion shows as delay. --queue-ms N sizes it to N ms at the
link rate instead, like a shallow router buffer, so an overfilled queue drops packets.

--perf records a CPU profile of the run and prints the most expensive binaries and
functions. The host's perf_event_paranoid usually keeps an unprivileged user from
profiling; the container gets CAP_PERFMON and the host's PID namespace for this run.

The in-memory link of utp-bench emulates the same without Docker (--rtt-ms, --rate-steps, ...);
use this script for the kernel's UDP path.
"""

from __future__ import annotations

import argparse
import math
import os
import shlex
import subprocess
import sys
from pathlib import Path

# netem's queue, in packets, unless --queue-ms sizes it: a deep buffer, in which congestion
# shows as delay, not loss.
NETEM_LIMIT = 1000

# The split-only tbf in front of a reordering netem, when no --rate-mbit limits the link.
# Far above what one µTP connection on loopback reaches.
REORDER_SPLIT_RATE_MBIT = 100_000

DEFAULT_IMAGE = "debian:trixie-slim"


def netem_args(rtt_ms: float, rate_mbit: float | None, loss_percent: float = 0.0,
               reorder_percent: float = 0.0) -> str:
    # Every packet crosses loopback's egress once each way, so half the RTT per crossing.
    args = f"delay {int(rtt_ms * 500)}us limit {NETEM_LIMIT}"
    if loss_percent:
        args += f" loss {loss_percent}%"
    if reorder_percent:
        args += f" reorder {reorder_percent}%"
    if rate_mbit:
        args += f" rate {rate_mbit}mbit"
    return args


def tbf_args(rate_mbit: float, queue_ms: float, mtu: int) -> str:
    """A bottleneck whose queue holds queue_ms of data at its rate.

    netem limits its queue in packets, and loopback hands it whole GSO super-packets of up to
    64 KiB, so only a byte limit holds. tbf limits bytes, and splits GSO packets larger than its
    burst into MTU-sized ones, as a real link does.
    """
    limit = max(2 * mtu, math.ceil(rate_mbit * 1e6 / 8 * queue_ms / 1000))
    return f"rate {rate_mbit}mbit burst {2 * mtu} limit {limit}"


def link_setup(rtt_ms: float, rate_mbit: float | None, loss_percent: float, queue_ms: float | None,
               mtu: int, reorder_percent: float = 0.0) -> list[str]:
    if reorder_percent:
        # tbf splits GSO packets into datagrams, then netem delays, drops and reorders them.
        rate = rate_mbit or REORDER_SPLIT_RATE_MBIT
        return [f"tc qdisc add dev lo root handle 1: tbf rate {rate}mbit burst {2 * mtu} limit {NETEM_LIMIT * mtu}",
                f"tc qdisc add dev lo parent 1:1 handle 10: netem "
                f"{netem_args(rtt_ms, None, loss_percent, reorder_percent)}"]
    if not queue_ms:
        return [f"tc qdisc add dev lo root netem {netem_args(rtt_ms, rate_mbit, loss_percent)}"]
    # netem delays (and drops), then tbf rate-limits into a byte-limited queue.
    return [f"tc qdisc add dev lo root handle 1: netem {netem_args(rtt_ms, None, loss_percent)}",
            f"tc qdisc add dev lo parent 1:1 handle 10: tbf {tbf_args(rate_mbit, queue_ms, mtu)}"]


def container_script(benchmark_cmd: list[str], rtt_ms: float, rate_mbit: float | None, mtu: int,
                     loss_percent: float = 0.0, perf: bool = False, queue_ms: float | None = None,
                     reorder_percent: float = 0.0) -> str:
    uid, gid = os.getuid(), os.getgid()
    lines = [
        "set -e",
        f"ip link set lo up mtu {mtu}",
        *link_setup(rtt_ms, rate_mbit, loss_percent, queue_ms, mtu, reorder_percent),
        "mkdir -m 1777 -p /tmp/link",
    ]
    run = (f"setpriv --reuid={uid} --regid={gid} --clear-groups env HOME=/tmp TMPDIR=/tmp "
           + shlex.join(benchmark_cmd))
    if not perf:
        lines.append(f"exec {run}")
        return "\n".join(lines)
    report = "perf report -i /tmp/link/perf.data --stdio -g none --percent-limit 1"
    lines += [
        # A failed run still gets its profile.
        "STATUS=0",
        f"perf record -q -g -o /tmp/link/perf.data -- {run} || STATUS=$?",
        "set +e",
        "echo '== CPU by binary'",
        f"{report} --no-children --sort dso 2>/dev/null | grep -v '^#' | grep -v '^$'",
        "echo '== CPU by function, self'",
        f"{report} --no-children --sort sym 2>/dev/null | grep -v '^#' | grep -v '^$' | head -25",
        "exit $STATUS",
    ]
    return "\n".join(lines)


def docker_command(script: str, image: str, perf: bool = False) -> list[str]:
    cmd = [
        "docker", "run", "--rm", "--network", "none",
        "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", "--cap-add", "SYS_CHROOT",
        "--cap-add", "SETUID", "--cap-add", "SETGID",
    ]
    if perf:
        # perf resolves samples through /proc, so it needs the PID namespace it reads, and
        # CAP_SYSLOG to read kernel symbol addresses where kptr_restrict hides them.
        cmd += ["--cap-add", "PERFMON", "--cap-add", "SYS_ADMIN", "--cap-add", "SYSLOG", "--pid", "host",
                "--security-opt", "seccomp=unconfined"]
    cmd += [
        "-v", "/:/host:ro", "--tmpfs", "/host/tmp:exec,mode=1777",
        "--entrypoint", "chroot", image, "/host", "sh", "-c", script,
    ]
    return cmd


def run_in_container(script: str, image: str, perf: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(docker_command(script, image, perf), capture_output=True, text=True, check=False)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("benchmark", type=Path, help="host-built utp-bench")
    parser.add_argument("--rtt-ms", type=float, default=10.0)
    parser.add_argument("--mtu", type=int, default=1500,
                        help="loopback MTU (loopback's own is 65536, far above any internet path)")
    parser.add_argument("--loss-percent", type=float, default=0.0, help="drop this share of packets each way")
    parser.add_argument("--reorder-percent", type=float, default=0.0,
                        help="send this share of packets undelayed, ahead of the queue (not with --queue-ms)")
    parser.add_argument("--perf", action="store_true", help="print a CPU profile of the run")
    parser.add_argument("--rate-mbit", type=float, help="bottleneck rate")
    parser.add_argument("--queue-ms", type=float,
                        help="size the bottleneck queue to this many ms at the link rate, so a full queue "
                             f"drops packets (default: {NETEM_LIMIT} packets); needs --rate-mbit")
    parser.add_argument("--image", default=DEFAULT_IMAGE, help="any image with sh and chroot")
    argv = sys.argv[1:]
    extra = argv[argv.index("--") + 1:] if "--" in argv else []
    args = parser.parse_args(argv[:argv.index("--")] if "--" in argv else argv)
    args.benchmark = args.benchmark.resolve()
    if args.benchmark.is_relative_to("/tmp"):
        parser.error("the benchmark can't be under /tmp: the container mounts its own /tmp over the host's")
    if args.queue_ms and not args.rate_mbit:
        parser.error("--queue-ms needs --rate-mbit: without a rate there is no queue")
    if args.reorder_percent and args.queue_ms:
        parser.error("--reorder-percent can't be combined with --queue-ms")

    script = container_script([str(args.benchmark), *extra], args.rtt_ms, args.rate_mbit, args.mtu,
                              args.loss_percent, args.perf, args.queue_ms, args.reorder_percent)
    proc = run_in_container(script, args.image, args.perf)
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
