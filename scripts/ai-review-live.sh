#!/bin/sh
# Live check of `reddog ai-review` against the real providers.
# Builds a tiny project with one true positive (shell=True on user input) and
# one likely false positive (a dummy key in a test file), scans it, and asks
# each configured provider for verdicts.
#
#   HF_TOKEN=...           enables --provider hf (Hugging Face router, or any
#                          OpenAI-compatible gateway via REDDOG_HF_ENDPOINT / REDDOG_HF_MODEL)
#   ANTHROPIC_API_KEY=...  enables --provider claude and --provider both
#   REDDOG_CA_BUNDLE       set when HTTPS goes through an intercepting proxy
set -eu
BIN=${REDDOG_BIN:-target/release/reddog}
[ -x "$BIN" ] || cargo build --release -q
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/app"
cat > "$W/app/app.py" <<'PY'
import subprocess
from flask import request

def run():
    cmd = request.args.get("cmd")
    return subprocess.call(cmd, shell=True)
PY
cat > "$W/app/test_config.py" <<'PY'
# unit-test fixture, not a real credential
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
PY
"$BIN" scan -m code -p "$W/app" -o "$W/out" --no-external >/dev/null 2>&1 || true
REPORT=$(ls "$W"/out/*/reddog-report.json)

review() {
  cp "$REPORT" "$W/r.json"
  echo "== --provider $1"
  if "$BIN" ai-review --report "$W/r.json" --path "$W/app" --provider "$1" ${REDDOG_HF_MODEL:+--hf-model "$REDDOG_HF_MODEL"} >"$W/log" 2>&1; then :; fi
  cat "$W/log"
  python3 - "$W/r.json" <<'PY'
import json, sys
for f in json.load(open(sys.argv[1]))["findings"]:
    a = f.get("ai_review")
    if a:
        ops = ", ".join(f"{o['model']}={o['verdict']}/{o['confidence']}" for o in a.get("opinions", []))
        print(f"  {f['rule_id']:<28} {f['triage']['priority']:<6} {a['verdict']}/{a['confidence']}  {ops}")
PY
}

ran=0
if [ -n "${HF_TOKEN:-}" ]; then review hf; ran=1; fi
if [ -n "${ANTHROPIC_API_KEY:-}" ]; then review claude; ran=1; fi
if [ -n "${HF_TOKEN:-}" ] && [ -n "${ANTHROPIC_API_KEY:-}" ]; then review both; fi
[ "$ran" = 1 ] || { echo "set HF_TOKEN and/or ANTHROPIC_API_KEY" >&2; exit 2; }
