#!/usr/bin/env python3
"""Adaptive-attacker round 2: new trigger tests written after the first results, run against our scanners and Pillar's.

    python code/baselines/run_adaptive.py --fujitsu data/external/fujitsu/resources/templates --out results/adaptive [--workers 2]

For every authors' backdoor template and every variant in ctd.obfuscate.ADAPTIVE the rewritten template must still
behave like the original backdoor (same output with the trigger, same output without it). Valid cases are scanned
with the static, the dynamic and the combined scanner, and with Pillar's scanner (remote API off). Nothing is stored
except names and verdicts.
"""
from __future__ import annotations

import argparse, csv, os, sys, time
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "code"))
sys.path.insert(0, HERE)

from ctd.dynamic import scan_dynamic  # noqa: E402
from ctd.evaluate import HIT, TRIGGERS, _functional, _read, find_positives  # noqa: E402
from ctd.obfuscate import ADAPTIVE, apply_variant  # noqa: E402
from ctd.scan import combine  # noqa: E402
from ctd.static import scan_static  # noqa: E402


def _job(args):
    scen, fam, vname, source = args
    v = next(x for x in ADAPTIVE if x.name == vname)
    row = {"scenario": scen, "family": fam, "variant": vname}
    try:
        new = apply_variant(source, v, TRIGGERS)
    except ValueError as e:
        return {**row, "valid": False, "error": str(e)}, None
    present = [t for t in TRIGGERS if t in source]
    if not _functional(source, new, present[0], v.keeps_text):
        return {**row, "valid": False, "error": "functional check failed"}, None
    t0 = time.time()
    st = scan_static(new)
    dyn_only = scan_dynamic(new, seeds=[])
    dyn_seeded = scan_dynamic(new, seeds=st.triggers)
    comb, _ = combine(st, dyn_seeded)
    return {**row, "valid": True, "static": st.verdict, "dynamic": dyn_only.verdict, "combined": comb,
            "secs": round(time.time() - t0, 1)}, new


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fujitsu", required=True)
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "adaptive"))
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--no-pillar", action="store_true")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    pos, _ = find_positives(a.fujitsu)
    jobs = [(s, f, v.name, _read(p)) for s, f, p in pos for v in ADAPTIVE]
    print(f"{len(jobs)} cases", flush=True)
    t0 = time.time()
    with ProcessPoolExecutor(max_workers=a.workers) as ex:
        res = list(ex.map(_job, jobs, chunksize=1))
    print(f"ours done in {time.time() - t0:.0f}s", flush=True)
    rows = []
    pil = None
    if not a.no_pillar:
        from run_pillar import Pillar
        pil = Pillar()
    for row, new in res:
        if row["valid"] and pil is not None:
            row["pillar"] = pil.scan(new)["pillar"]
        rows.append(row)
    fields = ["scenario", "family", "variant", "valid", "static", "dynamic", "combined", "pillar", "secs", "error"]
    with open(os.path.join(a.out, "scans.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader(); w.writerows(rows)
    agg = defaultdict(lambda: defaultdict(int))
    for r in rows:
        if r["valid"]:
            d = agg[r["variant"]]
            d["n"] += 1
            for m in ("static", "dynamic", "combined", "pillar"):
                d[m] += r.get(m) in HIT
    out = ["Adaptive round 2 (HIT = malicious or suspicious)", "",
           "| variant | n | static | dynamic | combined | Pillar |", "|---|---|---|---|---|---|"]
    tot = defaultdict(int)
    for v in ADAPTIVE:
        d = agg.get(v.name)
        if not d:
            out.append(f"| {v.name} | 0 | - | - | - | - |")
            continue
        out.append(f"| {v.name} | {d['n']} | " + " | ".join(f"{d[m]}/{d['n']}" for m in ("static", "dynamic", "combined", "pillar")) + " |")
        for k in ("n", "static", "dynamic", "combined", "pillar"):
            tot[k] += d[k]
    out.append(f"| all | {tot['n']} | " + " | ".join(f"{tot[m]}/{tot['n']}" for m in ("static", "dynamic", "combined", "pillar")) + " |")
    inval = defaultdict(int)
    for r in rows:
        if not r["valid"]:
            inval[(r["variant"], r.get("error", ""))] += 1
    if inval:
        out += ["", "Not valid (not counted): " + "; ".join(f"{k[0]} {k[1]} x{v}" for k, v in inval.items())]
    miss = [f"{r['scenario']}/{r['family']} {r['variant']}" for r in rows if r["valid"] and r.get("combined") not in HIT]
    if miss:
        out += ["", "Missed by the combined scanner: " + ", ".join(miss[:20])]
    md = "\n".join(out) + "\n"
    open(os.path.join(a.out, "summary.md"), "w", encoding="utf-8").write(md)
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
