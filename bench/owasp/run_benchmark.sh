#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

BENCH_DIR="${1:-/tmp/owasp-benchmark}"
OUT_DIR="${2:-/tmp/bench-evidence}"
mkdir -p "$OUT_DIR"

PINNED_DATASET_COMMIT="cf1a3e951c25e07dee587d5d6f5474f22f81928c"
EXPECTED_CSV_SHA256="1809f6a690c6cf7dd6685df6ebe2eef8fe3ca93d19a7ca0ce45987ca4f5d78e1"

if [[ ! -f "$BENCH_DIR/expectedresults-1.2.csv" ]]; then
  git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava.git "$BENCH_DIR"
fi

DATASET_COMMIT="$(git -C "$BENCH_DIR" rev-parse HEAD 2>/dev/null || echo unknown)"
ACTUAL_CSV_SHA256="$(sha256sum "$BENCH_DIR/expectedresults-1.2.csv" | awk '{print $1}')"
if [[ "$ACTUAL_CSV_SHA256" != "$EXPECTED_CSV_SHA256" ]]; then
  echo "ERROR: expectedresults-1.2.csv SHA-256 mismatch: $ACTUAL_CSV_SHA256 != $EXPECTED_CSV_SHA256" >&2
  exit 1
fi

TARGET="$BENCH_DIR/src/main/java/org/owasp/benchmark/testcode"

echo "[1/3] Running RedDog Native Rust SAST (--only sast --offline)..."
cargo build --release --locked --quiet
REDDOG_BIN="./target/release/reddog"
REDDOG_VERSION="$("$REDDOG_BIN" --version | awk '{print $2}')"
REDDOG_BIN_SHA256="$(sha256sum "$REDDOG_BIN" | awk '{print $1}')"
"$REDDOG_BIN" scan \
  --mode code \
  --path "$TARGET" \
  --only sast \
  --offline \
  --format json \
  -o "$OUT_DIR/reddog-raw"
REDDOG_JSON="$(find "$OUT_DIR/reddog-raw" -name 'reddog-report.json' | head -n1)"

SEMGREP_ARG=()
SEMGREP_VERSION="not_installed"
SEMGREP_RULESET_SHA256="none"
if command -v semgrep >/dev/null 2>&1; then
  echo "[2/3] Running Semgrep CE (--config p/java)..."
  SEMGREP_VERSION="$(semgrep --version | head -n1)"
  SEMGREP_SEND_METRICS=off semgrep scan --config p/java --dump-config > "$OUT_DIR/semgrep-p-java-rules.json" 2>/dev/null || true
  if [[ -s "$OUT_DIR/semgrep-p-java-rules.json" ]]; then
    SEMGREP_RULESET_SHA256="$(sha256sum "$OUT_DIR/semgrep-p-java-rules.json" | awk '{print $1}')"
  fi
  SEMGREP_SEND_METRICS=off semgrep scan --config p/java --json --no-git-ignore \
    -o "$OUT_DIR/semgrep-java.json" "$TARGET"
  SEMGREP_ARG=(--semgrep "$OUT_DIR/semgrep-java.json")
fi

OPENGREP_ARG=()
OPENGREP_VERSION="not_installed"
OPENGREP_RULESET_SHA256="none"
OPENGREP_BIN="${OPENGREP_BIN:-$(command -v opengrep || true)}"
if [[ -n "$OPENGREP_BIN" ]]; then
  echo "[3/3] Running Opengrep (--config p/java)..."
  OPENGREP_VERSION="$("$OPENGREP_BIN" --version 2>/dev/null | tail -n1)"
  "$OPENGREP_BIN" scan --config p/java --dump-config > "$OUT_DIR/opengrep-p-java-rules.json" 2>/dev/null || true
  if [[ -s "$OUT_DIR/opengrep-p-java-rules.json" ]]; then
    OPENGREP_RULESET_SHA256="$(sha256sum "$OUT_DIR/opengrep-p-java-rules.json" | awk '{print $1}')"
  fi
  "$OPENGREP_BIN" scan --config p/java --json --no-git-ignore \
    -o "$OUT_DIR/opengrep-java.json" "$TARGET"
  OPENGREP_ARG=(--opengrep "$OUT_DIR/opengrep-java.json")
fi

python3 - << EOF
import json
manifest = {
    "dataset": {
        "name": "OWASP BenchmarkJava",
        "version": "1.2",
        "repository": "https://github.com/OWASP-Benchmark/BenchmarkJava",
        "pinned_commit": "${PINNED_DATASET_COMMIT}",
        "actual_commit": "${DATASET_COMMIT}",
        "test_cases": 2740,
        "expected_results_file": "expectedresults-1.2.csv",
        "expected_results_sha256": "${ACTUAL_CSV_SHA256}",
    },
    "scanners": {
        "reddog_native": {
            "version": "${REDDOG_VERSION}",
            "binary_sha256": "${REDDOG_BIN_SHA256}",
            "mode": "code",
            "only": ["sast"],
            "offline": True,
            "external_engines": False,
        },
        "semgrep_ce": {
            "version": "${SEMGREP_VERSION}",
            "ruleset": "p/java",
            "ruleset_sha256": "${SEMGREP_RULESET_SHA256}",
        },
        "opengrep": {
            "version": "${OPENGREP_VERSION}",
            "ruleset": "p/java",
            "ruleset_sha256": "${OPENGREP_RULESET_SHA256}",
        },
    },
}
with open("bench/owasp/manifest.json", "w") as fh:
    json.dump(manifest, fh, indent=2)
    fh.write("\n")
EOF

python3 "$(dirname "$0")/score_owasp.py" \
  --expected "$BENCH_DIR/expectedresults-1.2.csv" \
  --expected-sha256 "$EXPECTED_CSV_SHA256" \
  --expected-cases 2740 \
  --min-scanned 2740 \
  --reddog "$REDDOG_JSON" \
  "${SEMGREP_ARG[@]}" \
  "${OPENGREP_ARG[@]}" \
  --summary-out "$OUT_DIR/summary.json"

cp "$OUT_DIR/summary.json" "bench/owasp/summary.json"
