#!/usr/bin/env python3
"""Reproducible OWASP BenchmarkJava v1.2 scoring harness.

Features:
1. Dataset integrity validation (SHA-256 & expected test case count).
2. Scanner error & scan-completeness validation.
3. Vulnerability-level accuracy with BOTH:
   - Micro-average (pooled TP/FN/FP/TN across all test cases)
   - Official OWASP Macro-average (unweighted mean of per-CWE TPR, FPR, and Youden's J)
4. Rule-level breakdown with explicit CWE-matching validation
   (CWE-matched TP vs. CWE-mismatch on vulnerable files vs. FP on safe files).
"""

import argparse
import csv
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path

EXPECTED_V12_SHA256 = "1809f6a690c6cf7dd6685df6ebe2eef8fe3ca93d19a7ca0ce45987ca4f5d78e1"
EXPECTED_V12_CASES = 2740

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


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_expected(csv_path: Path, expected_sha256: str | None, expected_cases: int | None):
    actual_sha = sha256_file(csv_path)
    if expected_sha256 and actual_sha != expected_sha256:
        raise SystemExit(
            f"Dataset integrity error: {csv_path} SHA-256 {actual_sha} != expected {expected_sha256}"
        )
    rows = []
    with csv_path.open() as fh:
        for row in csv.reader(fh):
            if not row or row[0].startswith("#"):
                continue
            rows.append((row[0], row[1], row[2] == "true", row[3]))
    if expected_cases is not None and len(rows) != expected_cases:
        raise SystemExit(
            f"Dataset integrity error: {len(rows)} test cases != expected {expected_cases}"
        )
    return rows, actual_sha


def reddog_rule_cats(rule_id: str) -> set[str]:
    cats = set()
    if "command-injection" in rule_id:
        cats.add("cmdi")
    if "path-traversal" in rule_id:
        cats.add("pathtraver")
    if "sqli" in rule_id:
        cats.add("sqli")
    if "xss" in rule_id:
        cats.add("xss")
    if "ldap" in rule_id:
        cats.add("ldapi")
    if "xpath" in rule_id:
        cats.add("xpathi")
    if "trust" in rule_id:
        cats.add("trustbound")
    if "cipher" in rule_id or "crypto" in rule_id:
        cats.add("crypto")
    if "hash" in rule_id:
        cats.add("hash")
    if "random" in rule_id:
        cats.add("weakrand")
    if "cookie" in rule_id:
        cats.add("securecookie")
    return cats


def extract_reddog(report_path: Path, allow_errors: bool):
    rep = json.loads(report_path.read_text())
    failures = rep.get("gate", {}).get("scanner_failures", [])
    if failures and not allow_errors:
        raise SystemExit(f"RedDog scan reported scanner_failures: {failures}")
    if "findings" not in rep:
        raise SystemExit(f"Incomplete RedDog report {report_path}: missing 'findings'")

    vuln_hits = defaultdict(set)
    rule_hits: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for f in rep.get("findings", []):
        if f.get("scanner") != "sast":
            continue
        stem = Path(f.get("location", {}).get("path", "")).stem
        r = f["rule_id"]
        cats = reddog_rule_cats(r)
        rule_hits[r][stem].update(cats)
        vuln_hits[stem].update(cats)
    return vuln_hits, rule_hits, {"scanner_failures": failures}


def extract_semgrep_like(report_path: Path, min_scanned: int, allow_errors: bool):
    data = json.loads(report_path.read_text())
    errors = data.get("errors", [])
    if errors and not allow_errors:
        raise SystemExit(f"Scanner report {report_path} had {len(errors)} error(s): {errors[:3]}")

    scanned_paths = data.get("paths", {}).get("scanned", [])
    if min_scanned > 0 and len(scanned_paths) < min_scanned:
        raise SystemExit(
            f"Incomplete scan in {report_path}: scanned {len(scanned_paths)} files < minimum {min_scanned}"
        )

    vuln_hits = defaultdict(set)
    rule_hits: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for r in data.get("results", []):
        stem = Path(r.get("path", "")).stem
        cid = r.get("check_id", "")
        cwes = r.get("extra", {}).get("metadata", {}).get("cwe", [])
        if isinstance(cwes, str):
            cwes = [cwes]
        cats = set()
        for c in cwes:
            code = str(c).split(":")[0].strip()
            if code in CWE_TO_CAT:
                cats.add(CWE_TO_CAT[code])
        rule_hits[cid][stem].update(cats)
        vuln_hits[stem].update(cats)
    return vuln_hits, rule_hits, {"errors": len(errors), "scanned_files": len(scanned_paths)}


def score_tool(name: str, vuln_hits: dict, rule_hits: dict, expected: list, validation_meta: dict):
    stats = defaultdict(lambda: [0, 0, 0, 0])
    truth_by_tc = {}
    for tc, cat, vuln, cwe in expected:
        truth_by_tc[tc] = (cat, vuln, cwe)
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
    cat_tprs = []
    cat_fprs = []
    cat_owasps = []
    cat_summary = {}

    for cat in sorted(stats):
        tp, fn, fp, tn = stats[cat]
        for i, v in enumerate((tp, fn, fp, tn)):
            tot[i] += v
        tpr = tp / (tp + fn) if (tp + fn) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        owasp = tpr - fpr
        cat_tprs.append(tpr)
        cat_fprs.append(fpr)
        cat_owasps.append(owasp)
        cat_summary[cat] = {
            "tp": tp,
            "fn": fn,
            "fp": fp,
            "tn": tn,
            "tpr": round(tpr, 4),
            "fpr": round(fpr, 4),
            "owasp_score": round(owasp, 4),
        }
        print(f"{cat:<14} {tp:>4} {fn:>4} {fp:>4} {tn:>4} {tpr*100:>6.1f}% {fpr*100:>6.1f}% {owasp*100:>6.1f}%")

    tp, fn, fp, tn = tot
    tpr_micro = tp / (tp + fn) if (tp + fn) else 0.0
    fpr_micro = fp / (fp + tn) if (fp + tn) else 0.0
    owasp_micro = tpr_micro - fpr_micro
    prec_micro = tp / (tp + fp) if (tp + fp) else 0.0
    f1_micro = 2 * prec_micro * tpr_micro / (prec_micro + tpr_micro) if (prec_micro + tpr_micro) else 0.0

    n_cats = len(cat_owasps) or 1
    tpr_macro = sum(cat_tprs) / n_cats
    fpr_macro = sum(cat_fprs) / n_cats
    owasp_macro = sum(cat_owasps) / n_cats

    print("-" * 62)
    print(f"{'MICRO-AVG':<14} {tp:>4} {fn:>4} {fp:>4} {tn:>4} {tpr_micro*100:>6.1f}% {fpr_micro*100:>6.1f}% {owasp_micro*100:>6.1f}%")
    print(f"{'MACRO-AVG':<14} {'-':>4} {'-':>4} {'-':>4} {'-':>4} {tpr_macro*100:>6.1f}% {fpr_macro*100:>6.1f}% {owasp_macro*100:>6.1f}%")
    print(
        f"Micro Precision: {prec_micro*100:.1f}%  Recall: {tpr_micro*100:.1f}%  F1: {f1_micro:.3f}  "
        f"OWASP Micro: {owasp_micro*100:.1f}%  OWASP Macro (Official): {owasp_macro*100:.1f}%"
    )

    print(f"\n=== {name} — Rule-Level Breakdown (with CWE Matching) ===")
    print(f"{'Rule ID':<56} {'Files':>6} {'CWE_TP':>6} {'Mismatch':>8} {'FP':>5} {'CWE_Prec':>8}")
    rule_summary = []
    for rid, stem_cats in sorted(rule_hits.items(), key=lambda kv: -len(kv[1])):
        cwe_tp = 0
        cwe_mismatch = 0
        rfp = 0
        for s, fired_cats in stem_cats.items():
            exp_cat, is_vuln, _ = truth_by_tc.get(s, (None, False, None))
            if not is_vuln:
                rfp += 1
            elif exp_cat in fired_cats:
                cwe_tp += 1
            else:
                cwe_mismatch += 1
        denom = cwe_tp + cwe_mismatch + rfp
        cwe_prec = cwe_tp / denom if denom else 0.0
        rule_summary.append({
            "rule_id": rid,
            "files": len(stem_cats),
            "cwe_tp": cwe_tp,
            "cwe_mismatch": cwe_mismatch,
            "fp": rfp,
            "cwe_precision": round(cwe_prec, 4),
        })
        print(f"{rid[:56]:<56} {len(stem_cats):>6} {cwe_tp:>6} {cwe_mismatch:>8} {rfp:>5} {cwe_prec*100:>7.1f}%")

    return {
        "validation": validation_meta,
        "micro": {
            "tp": tp,
            "fn": fn,
            "fp": fp,
            "tn": tn,
            "precision": round(prec_micro, 4),
            "recall": round(tpr_micro, 4),
            "fpr": round(fpr_micro, 4),
            "f1": round(f1_micro, 4),
            "owasp_score": round(owasp_micro, 4),
        },
        "macro_official": {
            "categories_count": len(cat_owasps),
            "tpr": round(tpr_macro, 4),
            "fpr": round(fpr_macro, 4),
            "owasp_score": round(owasp_macro, 4),
        },
        "categories": cat_summary,
        "rules": rule_summary,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--expected", type=Path, required=True)
    ap.add_argument("--expected-sha256", default=EXPECTED_V12_SHA256)
    ap.add_argument("--expected-cases", type=int, default=EXPECTED_V12_CASES)
    ap.add_argument("--min-scanned", type=int, default=EXPECTED_V12_CASES)
    ap.add_argument("--allow-scanner-errors", action="store_true")
    ap.add_argument("--reddog", type=Path)
    ap.add_argument("--semgrep", type=Path)
    ap.add_argument("--opengrep", type=Path)
    ap.add_argument("--summary-out", type=Path)
    args = ap.parse_args()

    exp, actual_sha = load_expected(args.expected, args.expected_sha256, args.expected_cases)
    summary = {
        "dataset": {
            "expected_file": args.expected.name,
            "expected_sha256": actual_sha,
            "test_cases": len(exp),
        }
    }
    if args.reddog:
        vh, rh, meta = extract_reddog(args.reddog, args.allow_scanner_errors)
        summary["reddog_native"] = score_tool("RedDog Native Rust", vh, rh, exp, meta)
    if args.semgrep:
        vh, rh, meta = extract_semgrep_like(args.semgrep, args.min_scanned, args.allow_scanner_errors)
        summary["semgrep_ce"] = score_tool("Semgrep CE (p/java)", vh, rh, exp, meta)
    if args.opengrep:
        vh, rh, meta = extract_semgrep_like(args.opengrep, args.min_scanned, args.allow_scanner_errors)
        summary["opengrep"] = score_tool("Opengrep (p/java)", vh, rh, exp, meta)
    if args.summary_out:
        args.summary_out.write_text(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    main()
