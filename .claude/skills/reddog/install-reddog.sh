#!/bin/sh
# Make `reddog` available on PATH for an agent that has only this skill.
#   1. already installed      -> print its version and stop
#   2. GitHub release binary  -> download for this OS/arch, verify SHA-256, install
#      (REDDOG_RELEASE_BASE overrides the download base, e.g. an internal mirror)
#   3. cargo available        -> cargo install --git (builds from source, a few minutes)
# Never installs a Rust toolchain or anything system-wide by itself.
set -eu
REPO=dek1billiontoken/reddog
BIN_DIR=${REDDOG_BIN_DIR:-"$HOME/.local/bin"}

if command -v reddog >/dev/null 2>&1; then
  echo "reddog already installed: $(reddog --version)"
  exit 0
fi

os=$(uname -s); arch=$(uname -m)
case "$os-$arch" in
  Linux-x86_64)  target=x86_64-unknown-linux-musl ;;
  Linux-aarch64|Linux-arm64) target=aarch64-unknown-linux-musl ;;
  Darwin-arm64)  target=aarch64-apple-darwin ;;
  Darwin-x86_64) target=x86_64-apple-darwin ;;
  *) target="" ;;
esac

try_release() {
  [ -n "$target" ] || return 1
  command -v curl >/dev/null 2>&1 || return 1
  base=${REDDOG_RELEASE_BASE:-"https://github.com/$REPO/releases/latest/download"}
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  curl -fsSL -o "$tmp/reddog.tar.gz" "$base/reddog-$target.tar.gz" 2>/dev/null || return 1
  curl -fsSL -o "$tmp/reddog.tar.gz.sha256" "$base/reddog-$target.tar.gz.sha256" || return 1
  want=$(cut -d' ' -f1 < "$tmp/reddog.tar.gz.sha256")
  if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$tmp/reddog.tar.gz" | cut -d' ' -f1)
  else got=$(shasum -a 256 "$tmp/reddog.tar.gz" | cut -d' ' -f1); fi
  if [ "$want" != "$got" ]; then
    echo "checksum mismatch for reddog-$target.tar.gz; not installing" >&2
    exit 1
  fi
  tar -xzf "$tmp/reddog.tar.gz" -C "$tmp"
  mkdir -p "$BIN_DIR"
  install -m 755 "$tmp/reddog" "$BIN_DIR/reddog"
  echo "installed release binary to $BIN_DIR/reddog"
}

if try_release; then :
elif cargo --version >/dev/null 2>&1; then
  echo "no release binary for ${target:-$os-$arch}; building from source with cargo (a few minutes)"
  cargo install --git "https://github.com/$REPO" --locked reddog
else
  cat >&2 <<EOF
reddog is not installed, no release binary matched ${target:-$os-$arch}, and cargo is missing.
Ask the user before installing Rust (https://rustup.rs), then run:
  cargo install --git https://github.com/$REPO --locked reddog
EOF
  exit 3
fi

case ":$PATH:" in *":$BIN_DIR:"*) ;; *) [ -x "$BIN_DIR/reddog" ] && echo "note: add $BIN_DIR to PATH (or call $BIN_DIR/reddog)";; esac
command -v reddog >/dev/null 2>&1 && reddog --version || "$BIN_DIR/reddog" --version 2>/dev/null || true
