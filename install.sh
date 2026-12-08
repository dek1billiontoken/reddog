#!/bin/sh
# reddog installer for Linux and macOS.
#
#   curl -fsSL https://raw.githubusercontent.com/dek1billiontoken/reddog/main/install.sh | sh
#   curl -fsSL .../install.sh | sh -s -- --version v0.1.1 --dir /usr/local/bin
#
# By default it downloads the prebuilt binary for this OS/CPU from the GitHub
# release, checks its SHA-256 and installs it. Nothing is built and nothing
# runs as root unless you ask for it.
set -eu

REPO="dek1billiontoken/reddog"
VERSION="${REDDOG_VERSION:-latest}"
DIR="${REDDOG_INSTALL_DIR:-}"
PREBUILT=""
FROM_SOURCE=0
OFFLINE=0
UNINSTALL=0
PURGE=0
QUIET=0

usage() {
  cat <<'USAGE'
Usage: install.sh [OPTIONS]

Install (default): download the release binary, verify its SHA-256, install it.

Options:
  --version <tag>    Release to install, e.g. v0.1.1 (default: latest; env REDDOG_VERSION)
  --dir <path>       Install directory (default: ~/.local/bin; env REDDOG_INSTALL_DIR)
  --prebuilt <path>  Install a reddog binary you already have (air-gapped machines)
  --from-source      Build with cargo instead of downloading (in a checkout: builds it,
                     otherwise: cargo install --git)
  --offline          With --from-source: build from the local cargo cache only
  --uninstall        Remove reddog from --dir
  --purge            With --uninstall: also remove reddog's intel/cache directory
  -q, --quiet        Only print errors
  -h, --help         Show this help
USAGE
}

say() { [ "$QUIET" -eq 1 ] || printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --version) [ $# -ge 2 ] || die "--version requires a tag"; VERSION="$2"; shift 2 ;;
    --dir) [ $# -ge 2 ] || die "--dir requires a path"; DIR="$2"; shift 2 ;;
    --prebuilt) [ $# -ge 2 ] || die "--prebuilt requires a path"; PREBUILT="$2"; shift 2 ;;
    --from-source) FROM_SOURCE=1; shift ;;
    --offline) OFFLINE=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --purge) PURGE=1; shift ;;
    -q|--quiet) QUIET=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
done

DIR_GIVEN=1
[ -n "$DIR" ] || { DIR="$HOME/.local/bin"; DIR_GIVEN=0; }
TARGET_BIN="$DIR/reddog"

# ---------------------------------------------------------------- uninstall
if [ "$UNINSTALL" -eq 1 ]; then
  removed=0
  bins="$TARGET_BIN"
  # Older installers put reddog in cargo's bin; clean that up too unless a
  # specific --dir was named.
  [ "$DIR_GIVEN" -eq 1 ] || bins="$bins ${CARGO_HOME:-$HOME/.cargo}/bin/reddog"
  for bin in $bins; do
    if [ -f "$bin" ]; then rm -f "$bin"; say "removed $bin"; removed=1; fi
  done
  [ "$removed" -eq 1 ] || say "reddog was not found in $DIR"
  if [ "$PURGE" -eq 1 ]; then
    CACHE_DIR="${REDDOG_INTEL_DIR:-${REDDOG_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/reddog}}"
    if [ -d "$CACHE_DIR" ]; then rm -rf "$CACHE_DIR"; say "purged $CACHE_DIR"; fi
  fi
  exit 0
fi

install_file() {
  mkdir -p "$DIR"
  # Copy then rename, so a running reddog is never half-overwritten.
  cp "$1" "$TARGET_BIN.tmp.$$"
  chmod 0755 "$TARGET_BIN.tmp.$$"
  mv -f "$TARGET_BIN.tmp.$$" "$TARGET_BIN"
}

target_triple() {
  os=$(uname -s)
  arch=$(uname -m)
  case "$arch" in
    x86_64|amd64) arch=x86_64 ;;
    aarch64|arm64) arch=aarch64 ;;
    *) return 1 ;;
  esac
  case "$os" in
    Linux) echo "$arch-unknown-linux-musl" ;;
    Darwin) echo "$arch-apple-darwin" ;;
    *) return 1 ;;
  esac
}

download() { # url dest
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$2" "$1"
  else
    die "curl or wget is required to download reddog"
  fi
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | cut -d' ' -f1
  else die "sha256sum or shasum is required to verify the download"
  fi
}

# ----------------------------------------------------------------- prebuilt
if [ -n "$PREBUILT" ]; then
  [ -f "$PREBUILT" ] || die "prebuilt binary not found: $PREBUILT"
  install_file "$PREBUILT"
  say "installed $PREBUILT to $TARGET_BIN"

# -------------------------------------------------------------- from source
elif [ "$FROM_SOURCE" -eq 1 ]; then
  cargo --version >/dev/null 2>&1 || die "cargo not found: install Rust (https://rustup.rs) or drop --from-source"
  here=$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd || true)
  if [ -n "$here" ] && [ -f "$here/Cargo.toml" ] && grep -q '^name = "reddog"' "$here/Cargo.toml"; then
    say "building reddog from $here"
    if [ "$OFFLINE" -eq 1 ]; then
      (cd "$here" && cargo build --release --locked --offline)
    else
      (cd "$here" && cargo build --release --locked)
    fi
    install_file "$here/target/release/reddog"
  else
    [ "$OFFLINE" -eq 0 ] || die "--offline needs a reddog checkout to build from"
    say "building reddog with cargo install (a few minutes)"
    tag_arg=""
    [ "$VERSION" = latest ] || tag_arg="--tag $VERSION"
    # shellcheck disable=SC2086
    cargo install --locked --root "$(dirname "$DIR")" --git "https://github.com/$REPO" $tag_arg reddog
    [ -x "$TARGET_BIN" ] || die "cargo installed into $(dirname "$DIR")/bin, not $DIR; pass --dir ending in /bin"
  fi
  say "installed $TARGET_BIN"

# ----------------------------------------------------------------- release
else
  triple=$(target_triple) || die "no prebuilt binary for $(uname -s) $(uname -m); use --from-source"
  base="${REDDOG_RELEASE_BASE:-}"
  if [ -z "$base" ]; then
    if [ "$VERSION" = latest ]; then
      base="https://github.com/$REPO/releases/latest/download"
    else
      base="https://github.com/$REPO/releases/download/$VERSION"
    fi
  fi
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT INT TERM
  asset="reddog-$triple.tar.gz"
  say "downloading $asset ($VERSION)"
  download "$base/$asset" "$tmp/$asset" || die "download failed: $base/$asset"
  download "$base/$asset.sha256" "$tmp/$asset.sha256" || die "checksum download failed: $base/$asset.sha256"
  want=$(cut -d' ' -f1 < "$tmp/$asset.sha256" | tr 'A-F' 'a-f')
  got=$(sha256_of "$tmp/$asset")
  [ -n "$want" ] && [ "$want" = "$got" ] || die "checksum mismatch for $asset (expected $want, got $got); not installing"
  tar -xzf "$tmp/$asset" -C "$tmp" reddog
  install_file "$tmp/reddog"
  say "installed $TARGET_BIN (sha256 verified)"
fi

case ":$PATH:" in
  *":$DIR:"*) ;;
  *) say "note: $DIR is not on PATH. Add to your shell profile: export PATH=\"$DIR:\$PATH\"" ;;
esac

[ "$QUIET" -eq 1 ] || "$TARGET_BIN" --version
