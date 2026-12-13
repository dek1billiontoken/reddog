<p align="center">
  <img src="./assets/reddog.png" alt="reddog mascot: a grinning red cartoon dog in a retro style" width="200">
</p>

<h1 align="center">reddog</h1>

<p align="center">
  <b>English</b> · <a href="README.th.md">ภาษาไทย</a>
</p>

<p align="center">
  <b>Enterprise vulnerability assessment in a single Rust binary.</b><br>
  Scan <b>hosts, networks, source code, containers, and supply chains</b> — on air-gapped machines, in CI, or from an AI agent.<br>
  Pairs with <a href="https://github.com/dek1billiontoken/redguard">redguard</a> (runtime guard) and <a href="https://github.com/dek1billiontoken/ast">ast</a> (testbed).
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> ·
  <a href="#install">Install</a> ·
  <a href="#command-reference">Commands</a> ·
  <a href="#what-it-scans">What It Scans</a> ·
  <a href="#self-protection--hardening">Self-Protection</a> ·
  <a href="#ai-agents-and-ci">AI Agents &amp; CI</a> ·
  <a href="docs/benchmarks.md">Benchmarks</a>
</p>

---

## Why reddog

- **Single static binary, zero runtime setup:** Built in pure safe Rust (`#![forbid(unsafe_code)]`) with native TLS (`rustls`/`ring`), native SAST, taint analysis, secret scanning, IaC checks, and SBOM/container inventory.
- **Air-gapped & offline-first:** Sync KEV, EPSS, and OSV intelligence once (`reddog intel sync`), then scan completely offline with `--offline --intel-dir`.
- **Actionable triage, not noise:** Deduplicates findings, checks import reachability, flags CISA KEV + EPSS scores, generates upgrade plans (`reddog fix`), and exports SARIF, HTML, JSON, CycloneDX/SPDX SBOM, and [OpenVEX](https://openvex.dev).
- **Local-first AI false-positive review:** Optional `reddog ai-review` sends only masked snippets to a local Ollama/llama.cpp server (default), Hugging Face router, or Claude API — never triggered automatically during `scan`.

---

## Quick Start

```bash
# Scan source code & dependencies offline
reddog scan --mode code --path . --offline

# Scan a host/CIDR + source code together and fail CI on HIGH+ findings
reddog scan --mode all --target 10.0.0.10 --path . --fail-on high

# Re-scan an existing CycloneDX/SPDX SBOM against fresh advisories
reddog rescan --sbom sbom.cdx.json

# Launch the local source-code scan console or read-only report viewer
reddog console    # interactive local scan UI on loopback
reddog web        # report viewer on http://127.0.0.1:3000

# Verify reddog's own binary integrity (SHA-256 & permissions)
reddog self-check --config reddog.toml --json
```

---

## Install

### Linux / macOS
```bash
curl -fsSL https://raw.githubusercontent.com/dek1billiontoken/reddog/main/install.sh | sh
# Pin a specific version:
curl -fsSL https://raw.githubusercontent.com/dek1billiontoken/reddog/main/install.sh | sh -s -- --version v0.5.0
```

### Homebrew (macOS / Linux)
```bash
brew tap dek1billiontoken/reddog https://github.com/dek1billiontoken/reddog
brew install reddog
```

### Windows (PowerShell / Scoop)
```powershell
irm https://raw.githubusercontent.com/dek1billiontoken/reddog/main/install.ps1 | iex
# or Scoop:
scoop bucket add reddog https://github.com/dek1billiontoken/reddog
scoop install reddog
```

### From Source
```bash
cargo install --git https://github.com/dek1billiontoken/reddog --locked
```

---

## What It Scans

| Domain | Capabilities |
| --- | --- |
| **Source Code (SAST & Taint)** | Multi-language injection, XSS, unsafe deserialization, weak crypto, path traversal, and intra-procedural taint flow rules (including Rust Axum/Actix/Rocket/Warp) |
| **Secrets & Git History** | High-entropy & provider-specific tokens across working tree and commit history (masked in reports/notifications) |
| **Supply Chain & SBOM** | Lock files, manifests, vendored libs, container images (`--image`, `--image-archive`), RPM/OS packages, CycloneDX/SPDX SBOM, license obligations, OSV/KEV/EPSS + reachability |
| **IaC & CI Workflows** | Terraform, Dockerfiles, Kubernetes, and GitHub Actions misconfigurations |
| **Hosts & Networks** | TCP/UDP port discovery, TLS/certificate & legacy cipher audits, SSH configuration audits, HTTP/CSP security headers, credentialed SSH audits (`--ssh`), and optional third-party wrappers (`nmap`, `nuclei`) |
| **AI Models & Pipelines** | Unsafe model serialization (pickle/torch/joblib/dill/cloudpickle), `trust_remote_code`, unpinned Hugging Face revisions, YAML/Jinja chat-template SSTI, and unsafe MCP server exec rules |

---

## Command Reference

| Command | Purpose |
| --- | --- |
| `reddog scan` | Run host, network, code, container, or combined (`--mode all`) vulnerability assessment |
| `reddog rescan` | Re-scan CycloneDX/SPDX JSON SBOMs against current KEV/EPSS/OSV intelligence |
| `reddog findings` | Query and filter findings in a saved `reddog-report.json` |
| `reddog fix` | Apply recommended version upgrades to pinned manifests and print lockfile commands |
| `reddog ai-review` | Review SAST/secrets/IaC findings for false positives (`local` Ollama/llama.cpp default, `hf`, or `claude`) |
| `reddog notify` | Send new findings summary to Slack, Teams, or JSON webhook (`REDDOG_WEBHOOK_URL`) |
| `reddog vex` | Export package findings as an OpenVEX document |
| `reddog trend` / `diff` / `compare-sbom` | Track MTTR/open age across scans, diff two reports, or compare SBOM coverage |
| `reddog intel` | Sync and inspect offline vulnerability databases (KEV, EPSS, OSV) |
| `reddog self-check` | Verify `reddog` binary SHA-256 digest and permissions (`--expect-sha256` / `REDDOG_SELF_SHA256`) |
| `reddog console` / `web` | Serve loopback scan console or read-only JSON report dashboard |
| `reddog doctor` / `scanners` / `bench` | Check scanner availability, list scanners, or score accuracy against labelled fixtures |

---

## Self-Protection & Hardening

- **Memory Safety:** Enforces `#![forbid(unsafe_code)]` across the entire codebase and uses pure-Rust TLS (`tokio-rustls` + `ring`).
- **Binary & Policy Verification (`self-check`):** Verifies the running binary and policy files (`reddog.toml`) against SHA-256 digests and flags group/world-writable permissions. Release downloads in `install.sh` are verified via `sha256sum`/`shasum`.
- **Supply-Chain Policy:** Includes `deny.toml` (`cargo-deny`) blocking unknown registries, unknown git sources, and wildcard dependencies.
- **Data Privacy:** `reddog notify` never sends source code and masks secrets; `reddog ai-review` defaults to loopback-only local models (`http://127.0.0.1:11434/v1`) so source never leaves your machine.

---

## AI Agents and CI

### Use from an AI Agent
Install the bundled skill:
```bash
npx skills add dek1billiontoken/reddog --skill reddog
```

### GitHub Action
```yaml
- uses: dek1billiontoken/reddog@main
  with:
    path: .
    fail-on: high
    offline: true
```

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Scan clean / passed gate |
| `1` | Execution or configuration error |
| `2` | `--fail-on` / `--fail-on-kev` gate triggered (or `self-check` mismatch) |
| `3` | A scanner failed under `--strict` |

## Development

```bash
cargo test
cargo clippy --all-targets
```

Licensed under [MIT](LICENSE).
