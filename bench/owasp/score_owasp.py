#!/usr/bin/env python3
"""Reproducible OWASP BenchmarkJava v1.2 scoring harness.

Separates:
1. Vulnerability-level accuracy (CWE / OWASP category match regardless of rule ID)
2. Rule-level accuracy (breakdown by individual rule_id / check_id)
"""

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

CWE_TO_CAT = {
    "CWE-78": "cmdi",
    "CWE-22": "pathtraver",
    "CWE-89": "sqli",
    "CWE-79": "xss",
    "CWE-90": "ldapi",
    "CWE-643": "xpathi",
    "CWE-501": "trustbound",
    "CWE-326": "crypto",
    "CWE-327": "crypto",
    "CWE-328": "hash",
    "CWE-330": "weakrand",
    "CWE-614": "securecookie",
}


def load_expected(csv_path: Path):
    rows = []
    with csv_path.open() as fh:
        for row in csv.reader(fh):
            if not row or row[0].startswith("#"):
                continue
            rows.append((row[0], row[1], row[2] == "true", row[3]))
    return rows


def extract_reddog(report_path: Path):
    rep = json.loads(report_path.read_text())
    vuln_hits = defaultdict(set)
    rule_hits = defaultdict(set)
    for f in rep.get("findings", []):
        if f.get("scanner") != "sast":
            continue
        stem = Path(f.get("location", {}).get("path", "")).stem
        r = f["rule_id"]
        rule_hits[r].add(stem)
        if "command-injection" in r:
            vuln_hits[stem].add("cmdi")
        elif "path-traversal" in r:
            vuln_hits[stem].add("pathtraver")
        elif "sqli" in r:
            vuln_hits[stem].add("sqli")
        elif "xss" in r:
            vuln_hits[stem].add("xss")
        elif "ldap" in r:
            vuln_hits[stem].add("ldapi")
        elif "xpath" in r:
            vuln_hits[stem].add("xpathi")
        elif "trust" in r:
            vuln_hits[stem].add("trustbound")
        elif "cipher" in r or "crypto" in r:
            vuln_hits[stem].add("crypto")
        elif "hash" in r:
            vuln_hits[stem].add("hash")
        elif "random" in r:
            vuln_hits[stem].add("weakrand")
        elif "cookie" in r:
            vuln_hits[stem].add("securecookie")
    return vuln_hits, rule_hits


def extract_semgrep_like(report_path: Path):
    data = json.loads(report_path.read_text())
    vuln_hits = defaultdict(set)
    rule_hits = defaultdict(set)
    for r in data.get("results", []):
        stem = Path(r.get("path", "")).stem
        cid = r.get("check_id", "")
        rule_hits[cid].add(stem)
        cwes = r.get("extra", {}).get("metadata", {}).get("cwe", [])
        if isinstance(cwes, str):
            cwes = [cwes]
        for c in cwes:
            code = str(c).split(":")[0].strip()
            if code in CWE_TO_CAT:
                vuln_hits[stem].add(CWE_TO_CAT[code])
    return vuln_hits, rule_hits


def score_tool(name: str, vuln_hits: dict, rule_hits: dict, expected: list):
    stats = defaultdict(lambda: [0, 0, 0, 0])
    truth_by_tc = {}
    for tc, cat, vuln, _ in expected:
        truth_by_tc[tc] = (cat, vuln)
        hit = cat in vuln_hits[tc]
        if vuln and hit:
            stats[cat][0] += 1
        elif vuln and not hit:
            stats[cat][1] += 1
        elif not vuln and hit:
            stats[cat][2] += 1
        else:
            stats[cat][3] += 1

    print(f"\n=== {name} — Vulnerability-Level Accuracy ===")
    print(f"{'Category':<14} {'TP':>4} {'FN':>4} {'FP':>4} {'TN':>4} {'TPR':>7} {'FPR':>7} {'OWASP':>7}")
    tot = [0, 0, 0, 0]
    for cat in sorted(stats):
        tp, fn, fp, tn = stats[cat]
        for i, v in enumerate((tp, fn, fp, tn)):
            tot[i] += v
        tpr = tp / (tp + fn) if (tp + fn) else 0
        fpr = fp / (fp + tn) if (fp + tn) else 0
        print(f"{cat:<14} {tp:>4} {fn:>4} {fp:>4} {tn:>4} {tpr*100:>6.1f}% {fpr*100:>6.1f}% {(tpr-fpr)*100:>6.1f}%")
    tp, fn, fp, tn = tot
    tpr = tp / (tp + fn)
    fpr = fp / (fp + tn)
    prec = tp / (tp + fp) if (tp + fp) else 0
    f1 = 2 * prec * tpr / (prec + tpr) if (prec + tpr) else 0
    print("-" * 62)
    print(f"{'TOTAL':<14} {tp:>4} {fn:>4} {fp:>4} {tn:>4} {tpr*100:>6.1f}% {fpr*100:>6.1f}% {(tpr-fpr)*100:>6.1f}%")
    print(f"Precision: {prec*100:.1f}%  Recall: {tpr*100:.1f}%  F1: {f1:.3f}  OWASP Score: {(tpr-fpr)*100:.1f}%")

    print(f"\n=== {name} — Rule-Level Breakdown ===")
    print(f"{'Rule ID':<64} {'Files':>6} {'TP':>5} {'FP':>5} {'Prec':>7}")
    for rid, stems in sorted(rule_hits.items(), key=lambda kv: -len(kv[1])):
        rtp = sum(1 for s in stems if truth_by_tc.get(s, (None, False))[1])
        rfp = sum(1 for s in stems if not truth_by_tc.get(s, (None, False))[1])
        rprec = rtp / (rtp + rfp) if (rtp + rfp) else 0
        print(f"{rid[:64]:<64} {len(stems):>6} {rtp:>5} {rfp:>5} {rprec*100:>6.1f}%")

    return {
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "precision": round(prec, 4),
        "recall": round(tpr, 4),
        "fpr": round(fpr, 4),
        "f1": round(f1, 4),
        "owasp_score": round(tpr - fpr, 4),
        "categories": {
            cat: {"tp": v[0], "fn": v[1], "fp": v[2], "tn": v[3]}
            for cat, v in sorted(stats.items())
        },
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--expected", type=Path, required=True)
    ap.add_argument("--reddog", type=Path)
    ap.add_argument("--semgrep", type=Path)
    ap.add_argument("--opengrep", type=Path)
    ap.add_argument("--summary-out", type=Path)
    args = ap.parse_args()

    exp = load_expected(args.expected)
    summary = {}
    if args.reddog:
        vh, rh = extract_reddog(args.reddog)
        summary["reddog_native"] = score_tool("RedDog Native Rust", vh, rh, exp)
    if args.semgrep:
        vh, rh = extract_semgrep_like(args.semgrep)
        summary["semgrep_ce"] = score_tool("Semgrep CE (p/java)", vh, rh, exp)
    if args.opengrep:
        vh, rh = extract_semgrep_like(args.opengrep)
        summary["opengrep"] = score_tool("Opengrep (p/java)", vh, rh, exp)
    if args.summary_out:
        args.summary_out.write_text(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    main()
