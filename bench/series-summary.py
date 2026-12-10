#!/usr/bin/env python3
"""One line per time-series CSV from utp-bench: rate, when it reaches 90% of steady, delay, drops."""
import csv
import sys
from pathlib import Path

if len(sys.argv) != 2:
    sys.exit("usage: series-summary.py DIR   (the --csv files of utp-bench --sample-ms runs)")
d = Path(sys.argv[1])
print(f"{'run':26} {'mean':>6} {'steady':>6} {'t90_s':>5} {'delay':>6} {'d_p95':>6} {'d_max':>6} {'drops':>5} {'cpu%':>4}")
for f in sorted(d.glob("*.csv")):
    rows = [{k: float(v) for k, v in r.items()} for r in csv.DictReader(f.open())]
    if not rows:
        continue
    rate = [r["mib_s"] for r in rows]
    steady = sum(rate[len(rate) // 2:]) / len(rate[len(rate) // 2:])
    t90 = next((r["t_s"] for r in rows if r["mib_s"] >= 0.9 * steady), float("nan"))
    delay = sorted(r["delay_ms"] for r in rows[len(rows) // 2:])
    alld = [r["delay_ms"] for r in rows]
    print(f"{f.stem:26} {sum(rate) / len(rate):6.1f} {steady:6.1f} {t90:5.1f} {sum(delay) / len(delay):6.1f} "
          f"{delay[int(0.95 * (len(delay) - 1))]:6.1f} {max(alld):6.1f} {int(sum(r['drops'] for r in rows)):5d} "
          f"{sum(r['cpu_pct'] for r in rows) / len(rows):4.0f}")
