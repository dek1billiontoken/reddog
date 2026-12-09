#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

BENCH_DIR="${1:-/tmp/owasp-benchmark}"
OUT_DIR="${2:-/tmp/bench-evidence}"
mkdir -p "$OUT_DIR"

if [[ ! -f "$BENCH_DIR/expectedresults-1.2.csv" ]]; then
  git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava.git "$BENCH_DIR"
fi

TARGET="$BENCH_DIR/src/main/java/org/owasp/benchmark/testcode"

echo "[1/3] Running RedDog Native Rust SAST (--only sast --offline)..."
cargo build --release --locked --quiet
./target/release/reddog scan \
  --mode code \
  --path "$TARGET" \
  --only sast \
  --offline \
  --format json \
  -o "$OUT_DIR/reddog-raw"
REDDOG_JSON="$(find "$OUT_DIR/reddog-raw" -name 'reddog-report.json' | head -n1)"

SEMGREP_ARG=()
if command -v semgrep >/dev/null 2>&1; then
  echo "[2/3] Running Semgrep CE (--config p/java)..."
  SEMGREP_SEND_METRICS=off semgrep scan --config p/java --json --no-git-ignore \
    -o "$OUT_DIR/semgrep-java.json" "$TARGET"
  SEMGREP_ARG=(--semgrep "$OUT_DIR/semgrep-java.json")
fi

OPENGREP_ARG=()
OPENGREP_BIN="${OPENGREP_BIN:-$(command -v opengrep || true)}"
if [[ -n "$OPENGREP_BIN" ]]; then
  echo "[3/3] Running Opengrep (--config p/java)..."
  "$OPENGREP_BIN" scan --config p/java --json --no-git-ignore \
    -o "$OUT_DIR/opengrep-java.json" "$TARGET"
  OPENGREP_ARG=(--opengrep "$OUT_DIR/opengrep-java.json")
fi

python3 "$(dirname "$0")/score_owasp.py" \
  --expected "$BENCH_DIR/expectedresults-1.2.csv" \
  --reddog "$REDDOG_JSON" \
  "${SEMGREP_ARG[@]}" \
  "${OPENGREP_ARG[@]}" \
  --summary-out "$OUT_DIR/summary.json"
