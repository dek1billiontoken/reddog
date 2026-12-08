#!/bin/sh
# Regression check of the built-in `image` scanner against real, digest-pinned
# images and the public OSV export bucket. Each image must be inventoried
# through its package database and produce at least a known number of
# findings, including a known vulnerable package. Advisories only accumulate
# for these old images, so the minimums stay valid as OSV grows.
#
# usage: scripts/real-images.sh [path/to/reddog]   (needs network and jq)
set -eu

reddog=${1:-./target/release/reddog}
work=${REDDOG_REAL_IMAGES_DIR:-$(mktemp -d)}
intel="$work/intel"

"$reddog" intel sync --out "$intel" --skip-kev --skip-epss \
  --osv-ecosystem "Alpine:v3.19" \
  --osv-ecosystem "Debian:12" \
  --osv-ecosystem "Ubuntu:22.04:LTS" \
  --osv-ecosystem "Red Hat:enterprise_linux:8" \
  --osv-ecosystem "Red Hat:enterprise_linux:9" \
  --osv-ecosystem "Rocky Linux:9" \
  --osv-ecosystem "Go" \
  --osv-ecosystem "crates.io"

fail=0
# image  package-db  min-findings  package-that-must-need-an-upgrade
while read -r image db min pkg; do
  [ -z "$image" ] && continue
  out="$work/$(echo "$image" | tr '/:@' '___')"
  # The image is pulled from the registry, so this is not --offline; the
  # bundle answers when api.osv.dev is unreachable (scanner fallback).
  "$reddog" scan -m code --image "$image" --only image --no-external \
    --intel-dir "$intel" -o "$out" -q --json > "$out.json" 2> "$out.err" || true
  report=$(ls "$out"/*/reddog-report.json 2>/dev/null | head -n 1)
  if [ -z "$report" ]; then
    echo "FAIL $image: no report"; sed 's/^/  /' "$out.err"; fail=1; continue
  fi
  n=$(jq '[.findings[] | select(.duplicate_of == null)] | length' "$report")
  got_db=$(jq -r --arg db "$db" '[.findings[].location.target // "" | select(endswith($db))] | length' "$report")
  has_pkg=$(jq -r --arg p "$pkg" '[.upgrades[] | select(.package == $p)] | length' "$report")
  if [ "$n" -ge "$min" ] && [ "$got_db" -gt 0 ] && [ "$has_pkg" -gt 0 ]; then
    echo "ok   $image: $n findings (min $min), $pkg in upgrade plan"
  else
    echo "FAIL $image: $n findings (min $min), from $db: $got_db, $pkg planned: $has_pkg"
    fail=1
  fi
done <<'EOF'
redhat/ubi9-minimal@sha256:c8c7a06ce1c5fa23c1cbd7a0fd891eacd099bc232aa9985ddb183cfe98d1deaf var/lib/rpm/rpmdb.sqlite 150 openssl-libs
redhat/ubi8-minimal@sha256:33931dce809712888d1a8061bfa676963f517daca993984afed3251bc1fb5987 var/lib/rpm/Packages 150 openssl-libs
rockylinux/rockylinux@sha256:984ef1ce766960f62ee3caebf316ff96a5c8190d1095258f670ee5da1afdf47e var/lib/rpm/rpmdb.sqlite 100 openssl-libs
ubuntu@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb var/lib/dpkg/status 1 openssl
alpine@sha256:51b67269f354137895d43f3b3d810bfacd3945438e94dc5ac55fdac340352f48 lib/apk/db/installed 15 busybox
debian@sha256:9bd077d2f77c754f4f7f5ee9e6ded9ff1dff92c6dce877754da21b917c122c77 var/lib/dpkg/status 100 glibc
EOF

# Reachability on tests/fixtures/reachability: the Go app calls html.Parse
# and the Rust app calls SmallVec::insert_many; both must be "referenced",
# and direct dependencies the code never imports must be "not_imported".
fixtures=$(dirname "$0")/../tests/fixtures/reachability
while read -r app pkg want; do
  [ -z "$app" ] && continue
  out="$work/reach-$app"
  "$reddog" scan -m code -p "$fixtures/$app" --only deps --no-external \
    --intel-dir "$intel" -o "$out" -q --json > /dev/null 2> "$out.err" || true
  report=$(ls "$out"/*/reddog-report.json 2>/dev/null | head -n 1)
  got=0
  if [ -n "$report" ]; then
    got=$(jq --arg p "$pkg" --arg w "$want" \
      '[.findings[] | select(.location.name == $p and .reachability.status == $w)] | length' "$report")
  fi
  if [ "$got" -gt 0 ]; then
    echo "ok   reachability $app: $pkg $want ($got)"
  else
    echo "FAIL reachability $app: no $pkg finding marked $want"; fail=1
  fi
  # Referenced symbols in these apps are called from main: the call graph
  # must find that path.
  if [ "$want" = referenced ] && [ -n "$report" ]; then
    entry=$(jq -r --arg p "$pkg" \
      '[.findings[] | select(.location.name == $p and .reachability.call_path.reached == true)][0].reachability.call_path.path[0] // ""' "$report")
    case "$entry" in
      *:main) echo "ok   call path $app: $pkg from $entry" ;;
      *) echo "FAIL call path $app: $pkg not reached from main (got '$entry')"; fail=1 ;;
    esac
  fi
done <<'EOF'
go golang.org/x/net referenced
go golang.org/x/text not_imported
rust smallvec referenced
rust time not_imported
EOF

exit $fail
