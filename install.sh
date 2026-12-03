#!/bin/sh
# Quick installer / uninstaller for reddog (Linux / macOS).
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
DIR=""
PREBUILT=""
OFFLINE=0
UNINSTALL=0
PURGE=0

usage() {
  cat <<'EOF'
Usage: ./install.sh [OPTIONS]

Options:
  --dir <path>       Install directory (default: ~/.cargo/bin if cargo exists, else ~/.local/bin)
  --prebuilt <path>  Copy a prebuilt reddog binary instead of building with cargo
  --offline          Pass --offline to cargo build
  --uninstall        Remove installed reddog binary
  --purge            With --uninstall, also remove local intel/cache directory
  -h, --help         Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --dir)
      [ $# -ge 2 ] || { echo "error: --dir requires a path" >&2; exit 1; }
      DIR="$2"
      shift 2
      ;;
    --prebuilt)
      [ $# -ge 2 ] || { echo "error: --prebuilt requires a path" >&2; exit 1; }
      PREBUILT="$2"
      shift 2
      ;;
    --offline)
      OFFLINE=1
      shift
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    --purge)
      PURGE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [ -z "$DIR" ]; then
  if command -v cargo >/dev/null 2>&1; then
    DIR="${CARGO_HOME:-$HOME/.cargo}/bin"
  else
    DIR="$HOME/.local/bin"
  fi
fi

TARGET_BIN="$DIR/reddog"

if [ "$UNINSTALL" -eq 1 ]; then
  if command -v cargo >/dev/null 2>&1; then
    if cargo install --list 2>/dev/null | grep -q '^reddog '; then
      cargo uninstall reddog
    fi
  fi
  if [ -f "$TARGET_BIN" ]; then
    rm -f "$TARGET_BIN"
    echo "Removed $TARGET_BIN"
  fi
  if [ "$PURGE" -eq 1 ]; then
    CACHE_DIR="${REDDOG_INTEL_DIR:-${REDDOG_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/reddog}}"
    if [ -d "$CACHE_DIR" ]; then
      rm -rf "$CACHE_DIR"
      echo "Purged cache $CACHE_DIR"
    fi
  fi
  echo "reddog uninstalled."
  exit 0
fi

mkdir -p "$DIR"

if [ -n "$PREBUILT" ]; then
  [ -f "$PREBUILT" ] || { echo "error: prebuilt binary not found: $PREBUILT" >&2; exit 1; }
  cp "$PREBUILT" "$TARGET_BIN"
  chmod 0755 "$TARGET_BIN"
  echo "Installed prebuilt binary to $TARGET_BIN"
else
  command -v cargo >/dev/null 2>&1 || {
    echo "error: cargo not found. Install Rust or pass --prebuilt <path-to-reddog>." >&2
    exit 1
  }
  if [ "$OFFLINE" -eq 1 ]; then
    (cd "$SCRIPT_DIR" && cargo build --release --locked --offline)
  else
    (cd "$SCRIPT_DIR" && cargo build --release --locked)
  fi
  BUILT_BIN="$SCRIPT_DIR/target/release/reddog"
  [ -f "$BUILT_BIN" ] || { echo "error: expected binary at $BUILT_BIN" >&2; exit 1; }
  cp "$BUILT_BIN" "$TARGET_BIN"
  chmod 0755 "$TARGET_BIN"
  echo "Installed $TARGET_BIN"
fi

case ":$PATH:" in
  *":$DIR:"*) ;;
  *)
    echo "warning: $DIR is not in PATH. Add: export PATH=\"$DIR:\$PATH\"" >&2
    ;;
esac

"$TARGET_BIN" --version
