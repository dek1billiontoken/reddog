#!/bin/sh
# Remove reddog (Linux / macOS). Options: --dir <path>, --purge (also caches).
#   curl -fsSL https://raw.githubusercontent.com/dek1billiontoken/reddog/main/uninstall.sh | sh
set -eu
url="https://raw.githubusercontent.com/dek1billiontoken/reddog/main/install.sh"
here=$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd || true)
if [ -n "$here" ] && [ -f "$here/install.sh" ]; then
  exec sh "$here/install.sh" --uninstall "$@"
fi
curl -fsSL "$url" | sh -s -- --uninstall "$@"
