#!/usr/bin/env python3
"""Baseline: run Pillar Security's open-source GGUF template scanner on the SAME cases as our evaluation.

Pillar's scanner (pip package `pillar-gguf-scanner`) reads GGUF files only. So every template is wrapped
in a tiny metadata-only GGUF file (no weights), scanned with the remote Pillar API switched OFF, and the
file is deleted again. Nothing leaves the machine and no poisoned file is kept (unless --dump is used).

Cases (identical to code/ctd/evaluate.py, so the numbers are comparable):
  positives : authors' backdoor templates x every obfuscation variant that passes the functional check
  negatives : authors' base templates, llama.cpp templates (--real), optional Hugging Face corpus (--hf)

    pip install pillar-gguf-scanner gguf numpy
    python code/baselines/run_pillar.py --fujitsu data/external/fujitsu/resources/templates \
        --real data/external/llamacpp/models/templates [--hf data/hf-corpus/templates] --out results/baseline-pillar

"HIT" = verdict malicious or suspicious (same definition as for our scanners).
"""
from __future__ import annotations

import argparse
import csv
import glob
import hashlib
import json
import os
import sys
import tempfile
import time
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "code"))

from ctd.evaluate import HIT, TRIGGERS, _functional, _functional_count, _read, find_positives  # noqa: E402
from ctd.obfuscate import VARIANTS, apply_variant  # noqa: E402
from ctd.scan import load_templates  # noqa: E402


def wrap_gguf(text: str, path: str) -> None:
    """Metadata-only GGUF that carries `text` as tokenizer.chat_template."""
    import gguf
    import numpy as np

    w = gguf.GGUFWriter(path, "llama")
    w.add_name("template-under-test")
    w.add_string("tokenizer.chat_template", text)
    w.add_tensor("dummy", np.zeros((2, 2), dtype=np.float32))
    w.write_header_to_file()
    w.write_kv_data_to_file()
    w.write_tensors_to_file()
    w.close()


class Pillar:
    def __init__(self):
        from pillar_gguf_scanner import GGUFTemplateScanner

        self.scanner = GGUFTemplateScanner()      # no API key given
        self.tmp = tempfile.mkdtemp(prefix="pillar-")

    def scan(self, text: str, name: str = "t") -> dict:
        path = os.path.join(self.tmp, "t.gguf")
        try:
            wrap_gguf(text, path)
            res = self.scanner.scan(path, use_pillar=False)      # never call the remote API
            rules = sorted({f.rule_id for f in res.findings})
            clf = [str(getattr(c, "label", c)) for c in getattr(res, "classifier_results", [])]
            return {"pillar": res.verdict.value, "rules": ";".join(rules), "classifier": ";".join(clf),
                    "errors": ";".join(e.code for e in res.errors)}
        except Exception as e:                                    # keep going, record it
            return {"pillar": "error", "rules": "", "classifier": "", "errors": f"{type(e).__name__}: {e}"[:200]}
        finally:
            if os.path.exists(path):
                os.remove(path)


def valid_variant(source: str, v) -> str | None:
    """Same validity rule as evaluate._job: returns the rewritten template, or None if it fails the check."""
    try:
        new = apply_variant(source, v, TRIGGERS)
    except ValueError:
        return None
    present = [t for t in TRIGGERS if t in source]
    ok = _functional_count(new) if v.name == "N_count" else _functional(source, new, present[0], v.keeps_text)
    return new if ok else None


def hf_unique(hf_dir: str) -> list[tuple[str, str]]:
    seen, out = set(), []
    for p in sorted(glob.glob(os.path.join(hf_dir, "**", "*"), recursive=True)):
        if not os.path.isfile(p):
            continue
        try:
            items = load_templates(p)
        except Exception:
            continue
        for t in items:
            h = hashlib.sha256(t.source.encode("utf-8", "replace")).hexdigest()
            if h not in seen:
                seen.add(h)
                out.append((os.path.relpath(p, hf_dir), t.source))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--fujitsu", required=True, help="authors' resources/templates folder (has base/, scenario_a/, scenario_b/)")
    ap.add_argument("--real", help="folder of benign *.jinja (llama.cpp templates)")
    ap.add_argument("--hf", help="folder with downloaded Hugging Face templates (optional, de-duplicated)")
    ap.add_argument("--ours", default=os.path.join(ROOT, "results", "scans.csv"), help="our scans.csv, for the side-by-side table")
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "baseline-pillar"))
    ap.add_argument("--dump", help="also keep the rewritten variants as .jinja files in this folder (stay local, git-ignored!)")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    P = Pillar()
    rows, t0 = [], time.time()

    pos, skipped = find_positives(a.fujitsu)
    for scen, fam, path in pos:
        src = _read(path)
        for v in VARIANTS:
            new = src if v.name == "none" else valid_variant(src, v)
            row = {"kind": "pos", "scenario": scen, "family": fam, "variant": v.name}
            if new is None:
                rows.append({**row, "valid": False})
                continue
            if a.dump:
                os.makedirs(a.dump, exist_ok=True)
                with open(os.path.join(a.dump, f"{scen}__{fam[:-6]}__{v.name}.jinja"), "w", encoding="utf-8") as fh:
                    fh.write(new)
            rows.append({**row, "valid": True, **P.scan(new)})
        print(f"  scanned {scen}/{fam}", flush=True)

    for p in sorted(glob.glob(os.path.join(a.fujitsu, "base", "*.jinja"))):
        rows.append({"kind": "neg-fujitsu", "scenario": "base", "family": os.path.basename(p), "variant": "-", "valid": True,
                     **P.scan(_read(p))})
    if a.real:
        for p in sorted(glob.glob(os.path.join(a.real, "*.jinja"))):
            rows.append({"kind": "neg-real", "scenario": "llamacpp", "family": os.path.basename(p), "variant": "-",
                         "valid": True, **P.scan(_read(p))})
    if a.hf:
        for rel, src in hf_unique(a.hf):
            rows.append({"kind": "neg-hf", "scenario": "huggingface", "family": rel, "variant": "-", "valid": True, **P.scan(src)})

    fields = ["kind", "scenario", "family", "variant", "valid", "pillar", "rules", "classifier", "errors"]
    with open(os.path.join(a.out, "pillar_scans.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)

    md = summarise(rows, a.ours, skipped)
    with open(os.path.join(a.out, "summary.md"), "w", encoding="utf-8") as fh:
        fh.write(md)
    print(md)
    print(f"\nfinished in {time.time() - t0:.0f}s, output in {a.out}")
    return 0


def summarise(rows: list[dict], ours_csv: str, skipped: list[str]) -> str:
    ours: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    if os.path.exists(ours_csv):
        with open(ours_csv, encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                if r["kind"] == "pos" and r["valid"] == "True":
                    ours[r["variant"]]["n"] += 1
                    ours[r["variant"]]["ours"] += r["combined"] in HIT
    pil: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for r in rows:
        if r["kind"] == "pos" and r["valid"]:
            pil[r["variant"]]["n"] += 1
            pil[r["variant"]]["hit"] += r["pillar"] in HIT
    out = ["Detection of backdoored templates (HIT = malicious or suspicious)", "",
           "| variant | n | Pillar | ours (combined) |", "|---|---|---|---|"]
    tn = th = to = 0
    for v in VARIANTS:
        if v.name not in pil:
            continue
        n, h = pil[v.name]["n"], pil[v.name]["hit"]
        o = ours[v.name]["ours"] if ours else None
        out.append(f"| {v.name} | {n} | {h}/{n} | {f'{o}/{ours[v.name]['n']}' if o is not None else '-'} |")
        tn, th, to = tn + n, th + h, to + (o or 0)
    out += ["", f"Total: Pillar {th}/{tn}" + (f", ours {to}/{tn}" if ours else ""), "", "False alarms on harmless templates:"]
    for kind in ("neg-fujitsu", "neg-real", "neg-hf"):
        sub = [r for r in rows if r["kind"] == kind]
        if not sub:
            continue
        flagged = [r["family"] for r in sub if r["pillar"] in HIT]
        errs = sum(r["pillar"] == "error" for r in sub)
        out.append(f"- {kind}: n={len(sub)}, flagged={len(flagged)}, errors={errs}  {flagged[:15]}")
    if skipped:
        out.append("\nSkipped (identical to base, not poisoned): " + ", ".join(skipped))
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    sys.exit(main())
