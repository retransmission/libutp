#!/usr/bin/env python3
"""Compare the MTU search of two mtusim builds over a case matrix.

    mtusim-regress.py [-f] [-c CASES] [-j JOBS] [-o DIR] [-k NAME] BASE_MTUSIM MTUSIM

Runs every case of CASES (default: regress.yaml beside this script; its
header lists the fields) with two mtusim builds on the same seeds, and
fails when MTUSIM's MTU search is worse than BASE_MTUSIM's in any case:
  low1     more runs whose first finished search is more than 16 bytes
           below the path (`expect.first`)
  low      more runs whose last finished search is more than 16 bytes
           below the path (`expect.last`), not counting a run that was
           high with BASE_MTUSIM: the search found the black hole
  high     more runs whose last finished search is above the path, which
           the path cannot carry
  undone   more runs whose search never finishes
  error    more runs where A gets UTP_ON_ERROR (UTP_ETIMEDOUT: the
           connection died), not counting a run that stalled with
           BASE_MTUSIM (B read nothing in its last 30 s) and B had no
           more bytes than now: the stall now ends in a timeout
  MiB      less data B got in all runs than `limits.received` allows
  lost     more probes the search lost track of (delivered, never acked)
  failed   more runs that exit with an error or print no stats line
  probes   more probes per MiB B got than `limits.probes_per_mib` allows
           (see below)
  done_ms  a median time to the first finished search more than
           `limits.done_ms` higher
low1, low, undone and lost allow `limits.count_slack` of a case's runs.
A build that gets more data through meets more loss, so more timeouts and
searches. When both builds print the bytes B got (`received`), MiB is the
check, error shows the runs per GiB and is no check (on a lossy link some
connections die; what a death costs shows in MiB), and probes count per
MiB. Else error counts runs, and probes the median, which may be
`limits.probes` higher.

Exit 0: no regression; 1: a regression; 2: a usage or setup error.
A case BASE_MTUSIM cannot run (an option it does not have) is skipped.
"""

import argparse
import concurrent.futures
import itertools
import os
import re
import statistics
import subprocess
import sys
from pathlib import Path

import yaml

# 16 bytes: the MTU search ends once floor and ceiling are this close
# (MTU_SEARCH_DONE_GAP in utp_internal.cpp)
DONE_GAP = 16
# 30 s: about the time 4 timeouts in a row take to end a connection
# (check_timeouts() in utp_internal.cpp); B reading nothing for this long
# is a stall
STALL_MS = 30000

# Case fields and the mtusim options they become
FLAGS = {"icmp": "-i", "df_all": "-D", "drop_fragments": "-F"}
VALUES = {"host_mtu": "-u", "path_mtu": "-p", "icmp_loss": "-I", "drop_data": "-d",
          "delay": "-r", "jitter": "-J", "ack_loss": "-A"}
CHANGES = {"host_change": "-U", "path_change": "-P"}
KNOWN = {"name", "family", "traffic", "loss", "seeds", "expect", "ignore"} | set(FLAGS) | set(VALUES) | set(CHANGES)

COLS = ["low1", "low", "high", "undone", "error", "MiB", "lost", "failed", "probes", "done_ms"]
STATS = re.compile(r"^stats: (.*)$", re.M)


class SetupError(Exception):
    pass


def expand(case):
    """One case per combination of the case's `matrix` lists."""
    m = case.get("matrix")
    if not m:
        return [case]
    out = []
    for combo in itertools.product(*m.values()):
        c = {k: v for k, v in case.items() if k != "matrix"}
        tags = []
        for k, v in zip(m, combo):
            c[k] = v
            if k != "family":
                tags.append(k if v is True else f"no-{k}" if v is False else f"{k}={v}")
        c["name"] = "/".join([case["name"]] + tags)
        out.append(c)
    return out


def mtusim_args(c):
    unknown = set(c) - KNOWN
    if unknown:
        raise SetupError(f"case {c['name']}: unknown field(s) {', '.join(sorted(unknown))}")
    a = ["-q"]
    if c.get("family", "ipv4") == "ipv6":
        a.append("-6")
    a += [f for k, f in FLAGS.items() if c.get(k)]
    for k, f in VALUES.items():
        if k in c:
            a += [f, str(c[k])]
    for k, f in CHANGES.items():
        if k in c:
            a += [f, f"{c[k]['at']}:{c[k]['mtu']}"]
    t = c["traffic"]
    a += ["-b", str(t["start"]), "-t", str(t["run"])]
    if "write" in t:
        w = t["write"]
        a += ["-w", f"{w['at']}:{w['bytes']}"]
        if "every" in w:
            a += ["-W", str(w["every"])]
    return a


def payload(c, host, path):
    return min(host, path - (48 if c.get("family") == "ipv6" else 28))


def expect(c):
    """The UDP payload the path carries before and after the changes."""
    e = dict(c.get("expect", {}))
    host, path = c["host_mtu"], c.get("path_mtu", 65535)
    e.setdefault("first", payload(c, host, path))
    if "host_change" in c:
        host = c["host_change"]["mtu"]
    if "path_change" in c:
        path = c["path_change"]["mtu"]
    e.setdefault("last", payload(c, host, path))
    return e


def label(c):
    return ("v6 " if c.get("family") == "ipv6" else "v4 ") + c["name"]


def runs(conf, c, mode):
    """(loss, mtusim argument lists) per loss rate of the case; loss None
    runs once."""
    base = mtusim_args(c)
    n = c.get("seeds", conf["seeds"])[mode]
    yield None, [base]
    for l in c.get("loss", []):
        rate = f"{l['rate']}:{l['burst']}" if "burst" in l else str(l["rate"])
        yield rate, [base + ["-L", rate, "-s", str(s)] for s in range(1, n + 1)]


def run_one(sim, argv):
    """The stats line of one mtusim run as a dict, or None if it failed."""
    try:
        p = subprocess.run([sim] + argv + ["/dev/null"], capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        return None
    m = STATS.search(p.stdout)
    if p.returncode != 0 or m is None:
        return None
    r = {k: int(v) for k, v in re.findall(r"(\w+):(-?\d+)", m.group(1))}
    r["error"] = "UTP_ON_ERROR" in p.stdout
    return r


class Runner:
    """Runs mtusim with both builds and keeps each result by (build, case
    label, loss, seed index)."""

    def __init__(self, builds, jobs):
        self.builds = builds
        self.jobs = jobs
        self.results = {}

    def run(self, work):
        """Runs each (label, loss, i, argv) not run yet with both builds."""
        # The long runs first, so they do not finish last
        work = sorted(work, key=lambda w: -int(w[3][w[3].index("-t") + 1]))
        with concurrent.futures.ThreadPoolExecutor(self.jobs) as pool:
            futs = {pool.submit(run_one, sim, argv): (b, name, loss, i)
                    for name, loss, i, argv in work for b, sim in self.builds.items()
                    if (b, name, loss, i) not in self.results}
            for fut, key in futs.items():
                self.results[key] = fut.result()

    def row(self, name, loss, n):
        """Each build's results over the first n seeds."""
        return {b: [self.results[(b, name, loss, i)] for i in range(n)] for b in self.builds}

    def write(self, out_dir):
        """Each run's stats line in out_dir/<build>.txt."""
        os.makedirs(out_dir, exist_ok=True)
        order = sorted(self.results.items(), key=lambda kv: (kv[0][1], str(kv[0][2]), kv[0][3]))
        for b in self.builds:
            with open(os.path.join(out_dir, f"{b}.txt"), "w") as f:
                for (rb, name, loss, i), r in order:
                    if rb == b:
                        stats = " ".join(f"{k}:{int(v)}" for k, v in r.items()) if r else "failed"
                        f.write(f"{name}|{loss or 0}|{i + 1}|{stats}\n")


def summary(rs, e):
    ok = [r for r in rs if r is not None]
    done = [r for r in ok if r["done_floor"] >= 0]
    return {
        "failed": len(rs) - len(ok),
        "low1": sum(1 for r in done if r["done_floor"] < e["first"] - DONE_GAP),
        "low": sum(1 for r in done if r["last_floor"] < e["last"] - DONE_GAP),
        "high": sum(1 for r in done if r["last_floor"] > e["last"]),
        "undone": len(ok) - len(done),
        "error": sum(1 for r in ok if r["error"]),
        "lost": sum(r["untracked"] for r in ok),
        "probes": statistics.median(r["probes"] for r in ok) if ok else 0,
        "probe_sum": sum(r["probes"] for r in ok),
        "mib": sum(r["received"] for r in ok) / 2**20 if ok and all("received" in r for r in ok) else 0,
        "done_ms": statistics.median(r["done_ms"] for r in done) if done else 0,
    }


def paired(rb, rn, e):
    """Runs on one seed: (base was high, new is low), and (new is an error
    where base stalled no further)."""
    if rb is None or rn is None or rb["done_floor"] < 0 or rn["done_floor"] < 0:
        found = False
    else:
        found = rb["last_floor"] > e["last"] and rn["last_floor"] < e["last"] - DONE_GAP
    timed_out = (rn is not None and rn["error"] and rb is not None and not rb["error"]
                 and rb.get("idle_ms", 0) >= STALL_MS and rb["received"] <= rn["received"])
    return found, timed_out


def judge(rs, c, limits, n):
    """The row's cells and failed checks over its n seeds; (None, None) if
    the base cannot run it."""
    e, ignore = expect(c), set(c.get("ignore", []))
    if all(r is None for r in rs["base"]):
        return None, None
    s = {b: summary(rs[b], e) for b in rs}
    pairs = [paired(rb, rn, e) for rb, rn in zip(rs["base"], rs["new"])]
    s["new"]["low"] -= sum(found for found, _ in pairs)
    s["new"]["error"] -= sum(timed_out for _, timed_out in pairs)
    per_byte = s["base"]["mib"] and s["new"]["mib"]
    if per_byte:
        for b in s:
            s[b]["probes"] = round(s[b]["probe_sum"] / s[b]["mib"], 2)
            s[b]["error"] = round(s[b]["error"] / s[b]["mib"] * 1024, 1)
    for b in s:
        s[b]["MiB"] = round(s[b]["mib"], 1)
    slack = int(limits["count_slack"] * n)
    bad = [k for k in ("low1", "low", "undone", "lost") if s["new"][k] > s["base"][k] + slack]
    bad += [k for k in ("high", "failed") if s["new"][k] > s["base"][k]]
    if per_byte:
        if s["new"]["mib"] < s["base"]["mib"] * (1 - limits["received"]):
            bad.append("MiB")
        if s["new"]["probes"] > s["base"]["probes"] * (1 + limits["probes_per_mib"]):
            bad.append("probes")
    else:
        if s["new"]["error"] > s["base"]["error"]:
            bad.append("error")
        if s["new"]["probes"] > s["base"]["probes"] + limits["probes"]:
            bad.append("probes")
    if s["base"]["done_ms"] and s["new"]["done_ms"] > s["base"]["done_ms"] * (1 + limits["done_ms"]):
        bad.append("done_ms")
    bad = [k for k in bad if k not in ignore]

    def cell(k):
        return "-" if k in ignore else f"{s['base'][k]:g}>{s['new'][k]:g}"
    return " ".join(f"{cell(k):>11}" for k in COLS), bad


def parse_args(argv):
    p = argparse.ArgumentParser(prog="mtusim-regress.py", description=__doc__.split("\n")[0])
    p.add_argument("-f", action="store_true",
                   help="fast: `seeds.fast` seeds per loss rate, not `seeds.full`; a row that fails "
                        "runs again over `seeds.full`, and counts only if it fails again")
    p.add_argument("-c", metavar="CASES", default=Path(__file__).with_name("regress.yaml"),
                   help="the cases (default: regress.yaml beside this script)")
    p.add_argument("-j", metavar="JOBS", type=int, default=os.cpu_count() or 1,
                   help="runs at a time (default: the number of CPUs)")
    p.add_argument("-o", metavar="DIR", help="keep each run's stats line in DIR/<build>.txt")
    p.add_argument("-k", metavar="NAME", default="", help="only the cases whose name contains NAME")
    p.add_argument("base", metavar="BASE_MTUSIM")
    p.add_argument("new", metavar="MTUSIM")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    builds = {"base": args.base, "new": args.new}
    for sim in builds.values():
        if not os.access(sim, os.X_OK):
            raise SetupError(f"{sim}: not an executable")
    with open(args.c) as f:
        conf = yaml.safe_load(f)
    mode = "fast" if args.f else "full"
    limits = conf["limits"]
    cases = [c for case in conf["cases"] for c in expand(case) if args.k in c["name"]]
    if len({label(c) for c in cases}) != len(cases):
        raise SetupError("two cases have the same name and family")

    runner = Runner(builds, args.j)
    runner.run([(label(c), loss, i, argv) for c in cases for loss, lst in runs(conf, c, mode)
                for i, argv in enumerate(lst)])

    w = max(len(label(c)) for c in cases)
    print(f"{'case':{w}} {'loss':7} {'runs':>4}  " + " ".join(f"{k:>11}" for k in COLS))
    regressions, skipped = [], 0
    for c in cases:
        name = label(c)
        full = dict(runs(conf, c, "full"))
        for loss, lst in runs(conf, c, mode):
            n = len(lst)
            head = f"{name:{w}} {loss or '0':7} {n:4}  "
            cells, bad = judge(runner.row(name, loss, n), c, limits, n)
            if cells is None:
                print(head + "skipped: the base cannot run it")
                skipped += 1
                continue
            print(head + cells + ("  REGRESSION: " + " ".join(bad) if bad else ""))
            # A fast run has few seeds: a failed row counts only if it fails
            # again over the full seeds
            if bad and len(full[loss]) > n:
                n = len(full[loss])
                runner.run([(name, loss, i, argv) for i, argv in enumerate(full[loss])])
                cells, bad = judge(runner.row(name, loss, n), c, limits, n)
                print(f"{'':{w}} {'':7} {n:4}  " + cells
                      + ("  REGRESSION: " + " ".join(bad) if bad else "  not confirmed"))
            regressions += [f"{name} loss {loss or 0}: {k}" for k in bad]

    if args.o:
        runner.write(args.o)
    print(f"\n{len(regressions)} regression(s), {skipped} skipped" + "".join(f"\n  {r}" for r in regressions))
    return 1 if regressions else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SetupError as e:
        print(f"mtusim-regress.py: {e}", file=sys.stderr)
        sys.exit(2)
