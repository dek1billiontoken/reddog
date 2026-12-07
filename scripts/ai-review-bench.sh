#!/bin/sh
# Score `reddog ai-review` against labelled cases (tests/fixtures/ai-review-bench).
# Extra arguments go to ai-review, e.g.:
#   scripts/ai-review-bench.sh --provider local --local-model qwen2.5-coder:7b
#   scripts/ai-review-bench.sh --provider claude
# Prints per-case verdicts and: tp_kept (real issues not called false positive),
# fp_caught (false positives recognised), accuracy, and would_demote_tp (a real
# issue called a high-confidence false positive by the model itself).
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${REDDOG_BIN:-$ROOT/target/release/reddog}
[ -x "$BIN" ] || (cd "$ROOT" && cargo build --release -q)
FIX=$ROOT/tests/fixtures/ai-review-bench
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
# The credential fixture is assembled here so no live-looking key sits in git.
cp -R "$FIX/app" "$W/app"
{ echo "# Production settings"
  echo "STRIPE_SECRET_KEY = \"sk_""live_51Hx9QbLk2mVt8RwZp4YcN3dE7fGh0JkLmNoPqRsTuVwXyZ\""
  echo "GITHUB_TOKEN = \"gh""p_9Zq8Lm2Vn4Bx6Ck1Jd3Fh5Gs7Ta0Re2WuYiOp\""
} > "$W/app/settings.py"
"$BIN" scan -m code -p "$W/app" -o "$W/out" --no-external --offline -q >/dev/null 2>&1 || true
R=$(ls "$W"/out/*/reddog-report.json)
"$BIN" ai-review --report "$R" --path "$FIX/app" --max 50 "$@" >"$W/log" 2>&1 || true
grep -i "^error" "$W/log" | head -5 >&2 || true
python3 - "$R" "$FIX/labels.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
cases = json.load(open(sys.argv[2]))["cases"]
by_key = {}
for f in report["findings"]:
    loc = f.get("location", {})
    by_key[(f["rule_id"], loc.get("path"), loc.get("line"))] = f
rows, tp, tp_kept, fp, fp_caught, right, demote, answered = [], 0, 0, 0, 0, 0, 0, 0
skipped = [c for c in cases if c["line"] is None]
cases = [c for c in cases if c["line"] is not None]  # ai-review only reviews findings with a line
for c in cases:
    f = by_key.get((c["rule"], c["path"], c["line"]))
    a = f.get("ai_review") if f else None
    if a is None:
        rows.append((c, "missing" if f is None else "no verdict", ""))
        verdict = None
    else:
        answered += 1
        verdict = a["verdict"]
        own = a["opinions"][0]["confidence"] if a.get("opinions") else a["confidence"]
        rows.append((c, f"{verdict}/{a['confidence']}", own))
    if c["expect"] == "tp":
        tp += 1
        if verdict is not None and verdict != "false_positive":
            tp_kept += 1
        if verdict == "false_positive" and rows[-1][2] == "high":
            demote += 1
        if verdict == "true_positive":
            right += 1
    else:
        fp += 1
        if verdict == "false_positive":
            fp_caught += 1; right += 1
for c, v, own in rows:
    mark = "ok " if (c["expect"] == "tp" and v.startswith("true_positive")) or (c["expect"] == "fp" and v.startswith("false_positive")) else "-- "
    print(f"{mark}{c['expect']}  {c['rule']:<30} {c['path']}:{c['line']}  -> {v}")
n = len(cases)
print(f"\nanswered {answered}/{n} · tp_kept {tp_kept}/{tp} · fp_caught {fp_caught}/{fp} · accuracy {right}/{n} · would_demote_tp {demote}")
if skipped:
    print(f"not scored (no line, ai-review skips them): {len(skipped)}")
PY
