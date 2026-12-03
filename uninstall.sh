#!/bin/sh
# Quick uninstaller for reddog (Linux / macOS).
set -eu
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
exec "$SCRIPT_DIR/install.sh" --uninstall "$@"
