# reddog — agent notes

Rust CLI for vulnerability assessment (`host` / `code` / `network` / `all`). User docs: `README.md`.

## Commands

```bash
cargo fmt && cargo clippy --all-targets && cargo test   # must stay warning-free
cargo build --release                                   # target/release/reddog(.exe)
```

## Layout

- `src/engine.rs` — the only entry point for scans (CLI calls `execute`). Validation, `--authorized`, `allowed_networks`, policy, gate live here. Do not bypass it.
- `src/triage.rs` — fix order (`now`/`soon`/`track`) from KEV/EPSS/severity and duplicate marking across scanners. Never drops findings: duplicates only gain `duplicate_of`.
- `src/scanners/mod.rs` — registry (`ScannerId`) and orchestration. Host phase order: ports ∥ nmap ∥ ssh-audit ∥ udp → web ∥ tls → nuclei.
- `src/scanners/{code,host}/` — one module per scanner. Built-in rules and external tool parsers are pure functions with tests; keep it that way when adding a scanner.
- `src/scanners/network.rs` — `network` mode: reads local interfaces and routes through OS utilities (Linux falls back to `/proc/net/*` when iproute2 is missing) and writes `network-inventory.json` with the `sources` used. Read-only, never contacts another host.
- `src/scanners/code/inventory.rs` — lockfile parsers shared by `deps`, `license` and `sbom` (including `libs.versions.toml`, `pubspec.lock`, `Package.resolved`, `mix.lock`, `conan.lock`); `manifest.rs` adds pinned versions from `pom.xml` / Gradle when a directory has no lockfile.
- `src/scanners/code/binaries.rs` — native binary SCA (Go buildinfo, `cargo-auditable`, JAR/WAR/EAR, `.deps.json`, plus stripped ELF/PE/Mach-O C/C++ version-banner fingerprinting for 15 libraries); results are also merged into `run_sbom`.
- `src/scanners/code/obligations.rs` — license obligations, pairwise & `--distribution` (`internal`/`saas`/`binary`/`embedded`) conflict matrix emitted as gateable findings, and local `LICENSE`/`COPYING`/`NOTICE` copyright/excerpt extraction into `THIRD-PARTY-NOTICES.md`.
- `reddog rescan --sbom <file>` (and `scan -m code --sbom <file>`) — routes through `engine::execute` (`ScanRequest.sboms`) to re-scan existing CycloneDX/SPDX JSON SBOMs (via `intel::sync::packages_from_sbom`, preserving nested components and licenses) against OSV/offline/KEV/EPSS and license policy without source or build tools.
- `src/scanners/code/rpmdb.rs` — installed RPMs from `rpmdb.sqlite` (minimal read-only SQLite b-tree reader, no C SQLite) and Berkeley DB hash `Packages` (RHEL 7–8). Input is untrusted: keep every offset bounds-checked.
- `src/intel/version.rs` — dpkg / rpm / apk version ordering and `eco_key` (Red Hat repository streams collapse to the release). Use `version::compare(eco, ..)`, not `cmp_version`, wherever an ecosystem is known.
- `src/intel/bulk.rs` — `intel sync --osv-ecosystem`: whole-ecosystem OSV exports into `osv-bulk/`, filtered to the requested release.
- `src/reachability.rs` — source search for the vulnerable package/symbols an advisory names (Go, Rust: symbols; PyPI, npm: imports plus symbols when listed; Maven, Packagist, RubyGems, NuGet: imports only and never claim absence); sets `Finding.reachability` before triage. Absence is only claimed for direct dependencies whose import name is known, and only lowers priority.
- `src/callgraph.rs` — name-based call graph (Go, Rust, Python, JS/TS) that fills `Reachability.call_path` for `referenced` findings: a path from an entry point (main/init, exported/pub, module code, decorated handlers; tests excluded). Over-approximate by design: no path only withholds the `soon` bump in triage, never demotes or hides.
- `scripts/real-images.sh` — end-to-end check on digest-pinned real images and `tests/fixtures/reachability` (workflow `real-images`). Run it after changing image, intel or reachability code.
- `src/scanners/code/iac.rs` — built-in IaC rules (Dockerfile, Compose, Kubernetes); `iac_terraform.rs` (HCL blocks tracked by brace depth) and `iac_workflow.rs` (GitHub Actions: script injection, `pull_request_target`, unpinned actions) plug in through `detect_kind`. Line-based, `reddog:ignore` on a line skips it.
- `src/scanners/code/ai_models.rs` — `ai-models`: model files (pickle opcodes walked, never executed) and Hugging Face references; offline.
- `src/ai_review.rs` — `reddog ai-review`: the only code path that sends source to an outside service (`--provider local|claude|hf|both`, default `local`: Claude API, any OpenAI-compatible endpoint such as the Hugging Face router, a model server on this machine (`local`: loopback-only, no key), or Claude + HF with consensus). Plain `http://` is accepted only for loopback hosts (`intel::http::Url`). Keep it a separate command, mask snippets with `mask_secrets`, and keep verdicts advisory (`Finding.ai_review`; only a high-confidence false positive lowers priority, never deletes or suppresses; an HF or local model answering alone is capped at medium, so it never lowers priority).
- `scripts/ai-review-live.sh` — live check of `ai-review` against the real providers (needs `HF_TOKEN` and/or `ANTHROPIC_API_KEY`). Run it after changing provider code.
- `scripts/ai-review-bench.sh` — labelled true/false-positive set (`tests/fixtures/ai-review-bench`) scored per model (`accuracy`, `would_demote_tp` must stay 0). Pass `ai-review` flags through. Run it after changing the prompt.
- `.claude/skills/reddog/` — the agent skill users install with `npx skills add dek1billiontoken/reddog --skill reddog`: `SKILL.md` (one-message workflow) and `install-reddog.sh`/`.ps1` (release binary with SHA-256 check, else `cargo install --git`). It is copied out of the repo, so it must not reference repo paths. `.github/workflows/release.yml` builds the binaries it downloads: on a push to main whose `Cargo.toml` version has no `v<version>` tag it creates the tag and release itself, so releasing means bumping the version in a PR (a hand-pushed `v*` tag also works).
- `src/notify.rs` — `reddog notify`: summary of active findings (titles, severities, locations; never source) to Slack / Teams / JSON webhook over the strict HTTPS client. The webhook URL is a credential: never print it (errors are redacted to the host).
- `docker/Dockerfile` — image built by `release.yml` (`docker` job) from the release's musl binaries for amd64/arm64 and pushed to `ghcr.io/<owner>/reddog:<tag>` and `:latest`; CI job `docker-image` builds it with the latest release. Base image pinned by digest.
- `Formula/reddog.rb` + `bucket/reddog.json` — Homebrew tap and Scoop bucket served from this repo. Generated by `scripts/package-manifests.sh <tag>` from the release `.sha256` files; `release.yml` (`packages` job) opens a PR with them after each release. Do not edit by hand. CI `install-scripts` installs both.
- `action.yml` — composite GitHub Action: installs a release with `install.sh`, runs `reddog scan --json`, writes a job summary, uploads SARIF, then fails on `gate.failed`. CI job `action` runs it on `tests/fixtures/ai-review-bench`.
- `src/vex.rs` — `reddog vex`: OpenVEX v0.2.0 from a report. `not_affected` only from reddog's own `not_imported` reachability or a suppression reason that starts with an OpenVEX justification name; never invent one.
- `src/trend.rs` — `reddog trend`: series of reports matched by fingerprint (sorted by `finished_at`): new/fixed per scan, MTTR and oldest open age per severity.
- `src/console.rs` + `src/console_api.rs` — `reddog console`: loopback-only page with the CLI's scan options as a form (`POST /api/scan` JSON → `console_api::build_request`) plus saved-report tools (report, diff, trend, vex). Never widen authorization: the source path is fixed and host targets must be in the startup `--target` list; bodies capped at 16 KiB; scans need the `Origin` and `X-Reddog-Console` headers.
- `src/report/upgrade.rs` — per-component upgrade plan (`Report.upgrades`) from findings' `fixed_versions`.
- `src/intel/` — strict HTTPS client (no reqwest), OSV client, deps.dev release metadata (`component-risk`), CVSS v3 calculator, KEV/EPSS enrichment (applied in `engine::execute` after `run_all`).
- `src/runner.rs` — native-or-Docker execution with timeout; Docker images are pinned in `config::Images`.
- `src/scanners/host/audit.sh` — sent over SSH stdin. Must stay POSIX `sh`, read-only, LF line endings (`.gitattributes`).

## Invariants

- Fingerprints must not include line numbers or timestamps (baselines/suppressions depend on them).
- Never emit full secret values; use `secrets::mask`.
- Anything that becomes a process argument (targets, ssh destinations, ports) is validated first — no option injection.
- stdout is reserved for `--json` output; diagnostics go to stderr.
- Verify crate/image versions before bumping (`cargo search`, Docker Hub tags API); never guess.
- Versioning is SemVer `major.feature.fix` (no leading zeros): major for breaking changes (CLI flags, report JSON schema), feature for new capability that keeps old usage working, fix for bug fixes only.
- Supply chain: third-party engines (Semgrep, Trivy, Gitleaks, nmap, Nuclei) run by default — native binary when installed, otherwise the pinned Docker image; `--no-external` / `external = false` restricts a scan to built-in Rust scanners. A new third-party engine must return true from `ScannerId::is_external`. Intel fetching stays data-only (OSV API and export bucket, KEV, EPSS, deps.dev release metadata) over validated HTTPS. When the OSV API fails, scanners and upgrade verification fall back to a local bundle if one exists.
- `--offline` must mean zero outbound requests.
- Source code leaves the machine only through `reddog ai-review`, which the user runs explicitly.

## Adding a scanner

1. Add a variant to `ScannerId` (name, domain, description, external_tool, is_external).
2. Implement `run_<name>(ctx) -> ScanResult` in the matching domain module; parse into `Finding` with a stable `rule_id`.
3. Wire it into `run_all`, add a parser test, update README tables.
