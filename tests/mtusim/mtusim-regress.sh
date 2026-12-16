#!/bin/sh
# mtusim-regress.sh [-f] [-c CASES] [-j JOBS] [-o DIR] [-k NAME] BASE_MTUSIM MTUSIM
#
# Runs every case of CASES (default: regress.yaml beside this script; its
# header lists the fields) with two mtusim builds on the same seeds, and
# fails when MTUSIM's MTU search is worse than BASE_MTUSIM's in any case:
#   low1     more runs whose first finished search is more than 16 bytes
#            below the path (`expect.first`)
#   low      more runs whose last finished search is more than 16 bytes
#            below the path (`expect.last`), not counting a run that was
#            high with BASE_MTUSIM: the search found the black hole
#   high     more runs whose last finished search is above the path, which
#            the path cannot carry
#   undone   more runs whose search never finishes
#   error    more runs where A gets UTP_ON_ERROR (UTP_ETIMEDOUT: the
#            connection died), not counting a run that stalled with
#            BASE_MTUSIM (B read nothing in its last 30 s) and B had no
#            more bytes than now: the stall now ends in a timeout
#   MiB      less data B got in all runs than `limits.received` allows
#   lost     more probes the search lost track of (delivered, never acked)
#   failed   more runs that exit with an error or print no stats line
#   probes   more probes per MiB B got than `limits.probes_per_mib` allows
#            (see below)
#   done_ms  a median time to the first finished search more than
#            `limits.done_ms` higher
# low1, low, undone and lost allow `limits.count_slack` of a case's runs.
# A build that gets more data through meets more loss, so more timeouts and
# searches. When both builds print the bytes B got (`received`), MiB is the
# check, error shows the runs per GiB and is no check (on a lossy link some
# connections die; what a death costs shows in MiB), and probes count per
# MiB. Else error counts runs, and probes the median, which may be
# `limits.probes` higher.
#
#   -f       fast: `seeds.fast` seeds per loss rate, not `seeds.full`; a
#            row that fails runs again over `seeds.full`, and counts only
#            if it fails again
#   -j JOBS  runs at a time (default: the number of CPUs)
#   -o DIR   keep each run's stats line in DIR/<build>.txt
#   -k NAME  only the cases whose name contains NAME
#
# Exit 0: no regression; 1: a regression; 2: a usage or setup error.
# A case BASE_MTUSIM cannot run (an option it does not have) is skipped.
here=$(dirname "$0")
exec python3 -I - "$here/regress.yaml" "$@" <<'EOF'
import concurrent.futures, getopt, itertools, os, re, statistics, subprocess, sys
import yaml

# 16 bytes: the MTU search ends once floor and ceiling are this close
# (MTU_SEARCH_DONE_GAP in utp_internal.cpp)
DONE_GAP = 16
# 30 s: about the time 4 timeouts in a row take to end a connection
# (check_timeouts() in utp_internal.cpp); B reading nothing for this long
# is a stall
STALL_MS = 30000

def usage(msg):
    print(f"mtusim-regress.sh: {msg}", file=sys.stderr)
    sys.exit(2)

try:
    opts, args = getopt.getopt(sys.argv[2:], "fc:j:o:k:")
except getopt.GetoptError as e:
    usage(str(e))
opts = dict(opts)
if len(args) != 2:
    usage("want BASE_MTUSIM MTUSIM")
with open(opts.get("-c", sys.argv[1])) as f:
    conf = yaml.safe_load(f)
mode = "fast" if "-f" in opts else "full"
jobs = int(opts.get("-j", os.cpu_count() or 1))
limits = conf["limits"]
builds = {"base": args[0], "new": args[1]}
for b in builds.values():
    if not os.access(b, os.X_OK):
        usage(f"{b}: not an executable")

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

FLAGS = {"icmp": "-i", "df_all": "-D", "drop_fragments": "-F"}
VALUES = {"host_mtu": "-u", "path_mtu": "-p", "icmp_loss": "-I", "drop_data": "-d",
          "delay": "-r", "jitter": "-J", "ack_loss": "-A"}
CHANGES = {"host_change": "-U", "path_change": "-P"}
KNOWN = {"name", "family", "traffic", "loss", "seeds", "expect", "ignore"} | set(FLAGS) | set(VALUES) | set(CHANGES)

def mtusim_args(c):
    unknown = set(c) - KNOWN
    if unknown:
        usage(f"case {c['name']}: unknown field(s) {', '.join(sorted(unknown))}")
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
    e = dict(c.get("expect", {}))
    host, path = c["host_mtu"], c.get("path_mtu", 65535)
    e.setdefault("first", payload(c, host, path))
    if "host_change" in c:
        host = c["host_change"]["mtu"]
    if "path_change" in c:
        path = c["path_change"]["mtu"]
    e.setdefault("last", payload(c, host, path))
    return e

cases = [c for case in conf["cases"] for c in expand(case) if opts.get("-k", "") in c["name"]]

# (case, loss) -> list of mtusim argument lists; loss None runs once
def runs(c, m=mode):
    base = mtusim_args(c)
    n = c.get("seeds", conf["seeds"])[m]
    yield None, [base]
    for l in c.get("loss", []):
        rate = f"{l['rate']}:{l['burst']}" if "burst" in l else str(l["rate"])
        yield rate, [base + ["-L", rate, "-s", str(s)] for s in range(1, n + 1)]

STATS = re.compile(r"^stats: (.*)$", re.M)

def run_one(sim, argv):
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

def label(c):
    return ("v6 " if c.get("family") == "ipv6" else "v4 ") + c["name"]

if len({label(c) for c in cases}) != len(cases):
    usage("two cases have the same name and family")
results = {}

def run_all(work):
    """Runs each (name, loss, i, argv) not run yet with both builds."""
    # The long runs first, so they do not finish last
    work = sorted(work, key=lambda w: -int(w[3][w[3].index("-t") + 1]))
    with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
        futs = {pool.submit(run_one, sim, argv): (b, name, loss, i)
                for name, loss, i, argv in work for b, sim in builds.items()
                if (b, name, loss, i) not in results}
        for fut, key in futs.items():
            results[key] = fut.result()

run_all([(label(c), loss, i, argv) for c in cases for loss, lst in runs(c) for i, argv in enumerate(lst)])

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

COLS = ["low1", "low", "high", "undone", "error", "MiB", "lost", "failed", "probes", "done_ms"]
w = max(len(label(c)) for c in cases)
print(f"{'case':{w}} {'loss':7} {'runs':>4}  " + " ".join(f"{k:>11}" for k in COLS))
def judge(c, loss, n):
    """The row's cells and failed checks over its first n seeds; None if
    the base cannot run it."""
    e, ignore = expect(c), set(c.get("ignore", []))
    rs = {b: [results[(b, label(c), loss, i)] for i in range(n)] for b in builds}
    if all(r is None for r in rs["base"]):
        return None, None
    s = {b: summary(rs[b], e) for b in builds}
    pairs = [paired(rb, rn, e) for rb, rn in zip(rs["base"], rs["new"])]
    s["new"]["low"] -= sum(found for found, _ in pairs)
    s["new"]["error"] -= sum(timed_out for _, timed_out in pairs)
    per_byte = s["base"]["mib"] and s["new"]["mib"]
    if per_byte:
        for b in builds:
            s[b]["probes"] = round(s[b]["probe_sum"] / s[b]["mib"], 2)
            s[b]["error"] = round(s[b]["error"] / s[b]["mib"] * 1024, 1)
    for b in builds:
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
    cell = lambda k: "-" if k in ignore else f"{s['base'][k]:g}>{s['new'][k]:g}"
    return " ".join(f"{cell(k):>11}" for k in COLS), bad

regressions, skipped = [], 0
for c in cases:
    for loss, lst in runs(c):
        n = len(lst)
        head = f"{label(c):{w}} {loss or '0':7} {n:4}  "
        cells, bad = judge(c, loss, n)
        if cells is None:
            print(head + "skipped: the base cannot run it")
            skipped += 1
            continue
        print(head + cells + ("  REGRESSION: " + " ".join(bad) if bad else ""))
        # A fast run has few seeds: a failed row counts only if it fails
        # again over the full seeds
        full = dict(runs(c, "full"))[loss]
        if bad and len(full) > n:
            run_all([(label(c), loss, i, argv) for i, argv in enumerate(full)])
            cells, bad = judge(c, loss, len(full))
            print(f"{'':{w}} {'':7} {len(full):4}  " + cells
                  + ("  REGRESSION: " + " ".join(bad) if bad else "  not confirmed"))
        regressions += [f"{label(c)} loss {loss or 0}: {k}" for k in bad]

if "-o" in opts:
    os.makedirs(opts["-o"], exist_ok=True)
    for b in builds:
        with open(os.path.join(opts["-o"], f"{b}.txt"), "w") as f:
            for (rb, name, loss, i), r in sorted(results.items(), key=lambda kv: (kv[0][1], str(kv[0][2]), kv[0][3])):
                if rb == b:
                    stats = " ".join(f"{k}:{int(v)}" for k, v in r.items()) if r else "failed"
                    f.write(f"{name}|{loss or 0}|{i + 1}|{stats}\n")

print(f"\n{len(regressions)} regression(s), {skipped} skipped" + "".join(f"\n  {r}" for r in regressions))
sys.exit(1 if regressions else 0)
EOF
