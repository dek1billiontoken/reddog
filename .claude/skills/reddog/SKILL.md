---
name: reddog
description: Run an enterprise vulnerability assessment with the reddog CLI against machines (host), source code (code) or both (all), then triage the JSON report. Use when asked to VA-scan a repo, server, IP range or web service, check for exposed secrets/CVEs/misconfigurations, or verify that a remediation fixed earlier findings.
---

# reddog — VA scanning from the shell

`reddog` is a Rust CLI on PATH (`cargo install --path D:/PROMPT/PROJECT/reddog`).
Progress goes to stderr; `--json` prints a compact summary on stdout. Never interactive when `--json` is set.

## 1. Check what can run

```bash
reddog doctor --json
```

Default scanners are all built-in (secrets, git-history, sast with taint data-flow, iac, deps, license, image, binaries, component-risk, sbom, ports, udp, web, tls, ssh-audit) and need nothing installed.
Third-party engines (semgrep, trivy-fs, trivy-image, gitleaks, nmap, nuclei) run by default when their binary or pinned Docker image is available; add `--no-external` to run only built-in scanners. The built-in `image` scanner covers Debian, Ubuntu, Alpine, Wolfi and RHEL 9+/UBI/Rocky/Alma (`rpmdb.sqlite`); `trivy-image` covers older RPM databases (RHEL 7–8, SUSE, Amazon Linux).

If `api.osv.dev` is blocked, build a bundle from the OSV export bucket with `reddog intel sync --out <dir> --osv-ecosystem "Debian:12"` (repeat per distro/release) and pass `--intel-dir <dir>`: scans fall back to it automatically.
`deps` and KEV/EPSS enrichment fetch advisory data from OSV/CISA/FIRST, and `component-risk` fetches release metadata from deps.dev, over HTTPS; use `--offline` on air-gapped machines or when the user forbids outbound traffic.

## 2. Pick the mode

| User wants | Command |
|---|---|
| source code / repo | `reddog scan -m code -p <dir> --json -q` (secrets + history, SAST, IaC, dependency CVEs, licenses, SBOM) |
| container image | `reddog scan -m code --image <registry/name:tag> --json -q` (anonymous pull, built-in) |
| private / offline image | `docker save <img> -o img.tar` then `reddog scan -m code --image-archive img.tar --json -q` |
| machines / IPs / URLs | `reddog scan -m host -t <ip|cidr|host> --authorized --json -q` |
| credentialed Linux audit | add `--ssh user@host` (key auth only; `--ssh-trivy` for package CVEs) |
| everything | `reddog scan -m all -p <dir> -t <host> --authorized --json -q` |

Rules:
- **Host scans: only pass `--authorized` when the user has confirmed they own or are permitted to test every target.** If unclear, ask first. Never widen scope (CIDR, extra hosts) beyond what the user named.
- Prefer `--ports top` (default). Use `all` only when asked; it is slow and noisy.
- Add `--fail-on high` when the result gates a decision; exit code 2 means the threshold was hit (not a tool error).
- Add `--fail-on-kev` to block any finding whose CVE is in CISA KEV (actively exploited).
- For DOPA/DOEB/AMR/TPA servers, scans from this workstation reach only what the network allows; report unreachable hosts instead of guessing.

## 3. Triage

The summary lists `reports` (JSON/SARIF/HTML paths), per-scanner `status`, and `top_findings`
(sorted by severity, then `kev: true`, then `epss`). Fix KEV findings first — they are exploited in the wild.
Dig in without re-scanning:

```bash
reddog findings --report <json> --min-severity high --json
reddog findings --report <json> --scanner deps --grep CVE-2024 --json
```

For dependency CVEs, recommend the report's `upgrades` entries (one target version per component that clears every fixable advisory) instead of listing per-CVE fixes; name `unresolved` advisories separately.
The report directory also holds `license-obligations.json`, `THIRD-PARTY-NOTICES.md` (from `license`) and `component-risk.json` (inactive/outdated components).

Model files and Hugging Face references are in `ai-models.json`; a `ai-model.pickle-dangerous-import` finding means loading that file runs code — tell the user not to load it.

`reddog ai-review --report <json> --path <dir>` asks Claude whether sast/secrets/iac findings are false positives. It sends masked source snippets to the Claude API, so run it only when the user asks; show `--dry-run` output first if they want to see what is sent. Present `ai_review` verdicts as advice, not as proof.

Report skipped/failed scanners explicitly — a clean result from a scanner that did not run is not clean.
Secrets are masked in reports; never try to recover or print the full value.

## 4. Apply upgrades

`reddog fix --report <json> --path <dir> --dry-run` shows the edits for the report's `upgrades`; drop `--dry-run` (add `--only-verified`) only when the user asked for the change. It edits requirements*.txt, pom.xml and Gradle pins, and prints package-manager commands for lockfile ecosystems; run those only with the user's go-ahead. Never merge or push the result on your own.

## 5. Verify a fix

Re-run the same scan, then:

```bash
reddog diff --base <old json> --head <new json>
```

`fixed` = resolved, `new` = regressions.

## 5. Accept risk

Add a `[[suppress]]` entry with `reason` and `expires` to `reddog.toml` (see `reddog.example.toml`) only when the user decides to accept a finding. Use `--baseline <old json>` to gate only on new findings.

## Exit codes

0 ok · 1 error · 2 `--fail-on` threshold reached · 3 scanner failed with `--strict`
