<p align="center">
  <img src="./assets/reddog.png" alt="reddog mascot: a grinning red cartoon dog in a retro style" width="200">
</p>

<h1 align="center">reddog</h1>

<p align="center">
  <b>English</b> · <a href="README.th.md">ภาษาไทย</a>
</p>

<p align="center">
  Enterprise vulnerability assessment in one Rust binary.<br>
  Scan <b>hosts and networks</b> and <b>source code / supply chain</b> — on air-gapped machines, in CI, or from an AI agent.
</p>

<p align="center">
  <a href="#use-it-from-your-ai-agent">Use it from your AI agent</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-scans">What it scans</a> ·
  <a href="#usage-by-task">Usage</a> ·
  <a href="#ai-agents-and-ci">AI agents &amp; CI</a> ·
  <a href="docs/benchmarks.md">Benchmarks</a>
</p>

---

## Use it from your AI agent

**Send your agent one message, get back a triaged security report.** reddog ships as an agent skill for Claude Code, Codex, Cursor and other agents that read `SKILL.md`.

**Step 1: install the skill** (needs Node.js; the installer asks which agent and scope):

```sh
npx skills add dek1billiontoken/reddog --skill reddog
```

Or send this to your agent: *"Install the reddog skill from https://github.com/dek1billiontoken/reddog (`npx skills add dek1billiontoken/reddog --skill reddog`), then tell me you're ready."*

**Step 2: ask in plain words.**

| You say | The agent runs |
| --- | --- |
| "Scan this repo for vulnerabilities" | `reddog scan -m code -p .`, then lists what to fix first with file:line and the fix |
| "Is `nginx:1.25` safe to deploy?" | `reddog scan -m code --image nginx:1.25` and the upgrade plan |
| "Check my server 10.0.0.5, I own it" | `reddog scan -m host -t 10.0.0.5 --authorized` (only after you confirm authorization) |
| "Fix the dependency CVEs" | `reddog fix --dry-run` first; edits files only when you say so |
| "Which of these are false positives? No API please" | `reddog ai-review --provider local` with a model on your machine |

On first use the skill installs reddog for you: a prebuilt release binary when one exists for your platform (checksum verified), otherwise `cargo install --git`. It asks before installing a Rust toolchain, never widens a host scan beyond what you named, and never sends code anywhere unless you ask for `ai-review`.

<details>
<summary>FAQ</summary>

- **Do I need an API key?** No. Scanning is local. Only `ai-review` uses a model, and `--provider local` keeps that on your machine too.
- **Which agents work?** Any agent that loads `SKILL.md` skills. `npx skills add` links it into the agent you pick; you can also copy `.claude/skills/reddog/` by hand.
- **Air-gapped?** Install with `./install.sh --prebuilt ./reddog`, sync an Offline Intel Bundle elsewhere, and scan with `--offline --intel-dir`.
- **Without an agent?** Everything below works from a plain terminal.

</details>

## Video walkthrough

[![reddog tutorial video (2:33, Thai narration and captions). Click to watch the full video](docs/media/reddog-tutorial.gif)](docs/media/reddog-tutorial.mp4)

Click the preview to open the full video.

A 2.5-minute tour covering the three modes, the scan flow (engine → scanners → intel → triage → reports → gate), the HTML report, `ai-models`, `ai-review` with Claude / Hugging Face / both, `fix`, and CI and offline use. Narration is Thai (synthesized with `facebook/mms-tts-tha`) with Thai captions; the commands shown on screen are real.

## Why reddog

- **One tool, both sides.** Hosts: ports, TLS, web, UDP, SSH audit. Code: secrets (including git history), SAST with taint tracking, IaC, dependency CVEs, licenses, SBOM, container images, binaries.
- **Built-in Rust scanners first.** They work out of the box. Third-party engines (Semgrep, Trivy, Gitleaks, nmap, Nuclei) run alongside by default when a binary or pinned Docker image is available; turn them off with `--no-external`.
- **Tells you what to fix first, and how.** Every CVE gets KEV/EPSS, a `now` / `soon` / `track` priority and duplicate merging across scanners. Dependency findings in every supported ecosystem (Go, Rust, Python, JavaScript/TypeScript, Java/Kotlin, PHP, Ruby, .NET) get source reachability. The upgrade plan is re-verified against OSV, and `reddog fix` edits manifests for you.
- **Really works offline.** `--offline` makes zero outbound requests and reads from an Offline Intel Bundle.
- **Built for CI and agents.** `--json` on stdout, stable exit codes, SARIF 2.1.0, and guardrails enforced in code rather than in prompts.

## Quick start

```bash
cargo install --path . --locked          # or use the install scripts below
reddog doctor                            # which scanners are ready to run

reddog scan -m code -p ./my-service --fail-on high       # source code
reddog scan -m host -t 192.168.10.20 --authorized        # a host you are authorized to test
reddog scan -m network --offline                         # this machine's network config
reddog scan                                              # no --mode on a terminal opens a menu
```

Reports land in `reddog-reports/<scan-id>/` as **JSON, SARIF 2.1.0 and HTML**. Every finding has a severity, a stable fingerprint, a remediation and KEV/EPSS data.

## Install

```bash
# Linux / macOS: latest release, SHA-256 verified, into ~/.local/bin
curl -fsSL https://raw.githubusercontent.com/dek1billiontoken/reddog/main/install.sh | sh
# pin a version / other options: --version v0.1.1  --dir DIR  --from-source [--offline]  --prebuilt ./reddog  --uninstall [--purge]
curl -fsSL https://raw.githubusercontent.com/dek1billiontoken/reddog/main/install.sh | sh -s -- --version v0.1.1
```

```bash
# Homebrew (macOS / Linux)
brew tap dek1billiontoken/reddog https://github.com/dek1billiontoken/reddog
brew install reddog
```

```powershell
# Scoop (Windows)
scoop bucket add reddog https://github.com/dek1billiontoken/reddog
scoop install reddog
```

```bash
# Container (linux/amd64, linux/arm64): built-in scanners, no Rust needed
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/src" ghcr.io/dek1billiontoken/reddog scan -m code -p /src --no-external -o /src/reddog-reports
```

```powershell
# Windows: latest release, SHA-256 verified, into %LOCALAPPDATA%\Programs\reddog\bin (added to user PATH)
irm https://raw.githubusercontent.com/dek1billiontoken/reddog/main/install.ps1 | iex
# from a checkout: .\install.ps1 -Version v0.1.1 | -FromSource [-Offline] | -Prebuilt .\reddog.exe | -Uninstall [-Purge]
```

From a checkout, `./install.sh` and `./uninstall.sh` take the same options. `REDDOG_VERSION` and `REDDOG_INSTALL_DIR` set the defaults.

## GitHub Action

```yaml
# .github/workflows/reddog.yml
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # SARIF upload to code scanning
jobs:
  reddog:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dek1billiontoken/reddog@v0.5.0   # or a commit SHA
        with:
          fail-on: high          # critical | high | medium | low | info | none
          # path: .   mode: code   config: reddog.toml   external: "false"   args: --fail-on-kev
```

Findings appear under **Security → Code scanning**, a severity table goes to the job summary, and outputs `report`, `sarif` and `gate-failed` are available to later steps. Linux and macOS runners.

## What it scans

| mode | coverage |
|---|---|
| `code` | Secrets (working tree + **git history**), **SAST + taint**, **IaC**, **dependency CVEs** (lockfile → OSV), **licenses**, **SBOM** (CycloneDX / SPDX), **container images** (registry or `docker save` file), **binary SCA** (Go, Rust, JAR/WAR, .NET), component operational risk |
| `host` | TCP ports and risky services, unauthenticated services (Redis, Docker API, Elasticsearch, …), TLS certificates and **SSLv3 / TLS 1.0 / 1.1 / weak ciphers** (raw handshake), UDP probes, HTTP security headers / cookies / CORS / sensitive files, local audit over SSH |
| `network` | Interfaces, IPs and routing table of the machine running reddog, saved as `network-inventory.json` |
| `all` | code + host + network; needs host targets and `--authorized` |

<details>
<summary><b>All scanners</b> (select with <code>--only</code>, check status with <code>reddog scanners</code>)</summary>

| scanner | mode | what it does | default |
|---|---|---|---|
| `secrets` | code | Secrets in the working tree | ✅ |
| `git-history` | code | Secrets in git history (`git log` with pager / fsmonitor / external diff disabled) | ✅ |
| `sast` | code | Rule packs (JS/TS, Python, Go, Java, PHP, C#, Rust) + intra-file taint data flow (JS/TS, Python, Java, Go, PHP, C#) | ✅ |
| `iac` | code | Dockerfile, docker-compose, Kubernetes, Terraform (public buckets, open ingress, public endpoints, no encryption, IAM `*`, hard-coded secrets, plain HTTP, old TLS), GitHub Actions workflows (script injection, `pull_request_target` checkout, unpinned actions, `write-all`) | ✅ |
| `deps` | code | Inventory from lockfiles and sources → OSV | ✅ (online, or a local OSV database) |
| `license` | code | LICENSE/COPYING, SPDX headers and lockfile licenses against policy; writes `license-obligations.json` and `THIRD-PARTY-NOTICES.md` | ✅ |
| `sbom` | code | CycloneDX 1.6 / SPDX 2.3 with purls | ✅ |
| `image` | code | Anonymous pull (sha256 checked on every layer) or a `docker save` / OCI archive → dpkg / apk / rpm (`rpmdb.sqlite` and Berkeley DB) + lockfiles inside the image → OSV | ✅ with `--image` / `--image-archive` |
| `binaries` | code | Go buildinfo, cargo-auditable, stripped C/C++ ELF/PE/Mach-O version fingerprints (OpenSSL, zlib, curl, SQLite, libpng, libxml2, BusyBox, expat, PCRE2, nghttp2, OpenSSH, mbed TLS, libjpeg-turbo, libssh2, c-ares), JAR/WAR/EAR, .NET `*.deps.json` → OSV | ✅ |
| `ai-models` | code | Model files (pickle imports such as `os.system` / `eval`, unsafe formats) and Hugging Face references (`trust_remote_code=True`, no pinned `revision`); writes `ai-models.json`, adds `machine-learning-model` components to CycloneDX | ✅ (offline) |
| `component-risk` | code | Components with no release in 2+ years, or a used version 3+ years old and behind latest (deps.dev); writes `component-risk.json` | ✅ (online only; skipped with `--offline`) |
| `ports` | host | TCP ports, risky services, unauthenticated-service probes | ✅ |
| `udp` | host | DNS open resolver/version, NTP monlist/mode 6, SNMP `public`, SSDP, memcached | ✅ |
| `tls` | host | Certificates and legacy protocols/ciphers | ✅ |
| `web` | host | HSTS / CSP, HTTP→HTTPS redirect and downgrade, cookies, CORS, sensitive files | ✅ |
| `ssh-audit` | host | Local Linux audit over OpenSSH (key auth) | ✅ with `--ssh` |
| `network-inventory` | network | Network data on Windows, Linux and macOS via OS utilities | ✅ |
| `semgrep` | code | `semgrep` / `semgrep/semgrep:1.187.0` | third-party (default) |
| `trivy-fs`, `trivy-image` | code | `trivy` / `aquasec/trivy:0.76.2` | third-party (default) |
| `gitleaks` | code | `gitleaks` / `zricethezav/gitleaks:v8.30.1` | third-party (default) |
| `nmap` | host | `nmap` / `instrumentisto/nmap:7.98` | third-party (default) |
| `nuclei` | host | `nuclei` / `projectdiscovery/nuclei:v3.11.1` | third-party (default) |

</details>

**Lockfiles:** `Cargo.lock`, `package-lock.json` / `npm-shrinkwrap.json` (v1–v3), `yarn.lock` (v1 / berry), `pnpm-lock.yaml`,
`requirements*.txt` (`==`), `poetry.lock`, `Pipfile.lock`, `uv.lock`, `go.mod`, `composer.lock`, `Gemfile.lock`,
`gradle.lockfile`, `libs.versions.toml` (Gradle version catalog), `packages.lock.json` (NuGet), `pubspec.lock` (Dart/Flutter), `Package.resolved` (Swift), `mix.lock` (Elixir), `conan.lock` (Conan v2). Manifests with only version ranges (`package.json`) are not guessed.

**Manifests without a lockfile:** `pom.xml`, `build.gradle`, `build.gradle.kts` are read only when the directory has no lockfile, and only for exact versions
(including `${property}` / `$var` that resolve to a constant). Ranges, `1.+`, `-SNAPSHOT` and versions inherited from a parent/BOM are skipped; no transitive dependencies.

**Other evidence:** `vendor/` and `dist/` (FreeRTOS, mbed TLS, lwIP, cJSON, littlefs, ThreadX/FileX/LevelX/USBX, TraceRecorder, MQTT-C, jQuery,
CMSIS-Pack `*.pdsc`), Git submodules, and exact versions in `vcpkg.json` / `conanfile.txt`.

## Usage by task

### Source code and supply chain

```bash
reddog scan -m code -p . --fail-on high
reddog scan -m code -p . --fail-on-kev --fail-on critical    # keep exploited CVEs out of main
reddog scan -m code -p . --offline --only sbom               # SBOM only, no network
reddog rescan --sbom app.cdx.json --distribution saas        # continuous SBOM re-scan (no source/build needed)
```

### Container images

```bash
# Anonymous registry pull: reads manifests/layers only, never runs anything from the image
reddog scan -m code --image registry.corp.local/team/api:1.4.2 --sbom-format spdx-json

# Images behind a login, or air-gapped machines: export with docker save and scan the file
docker save team/api:1.4.2 -o api.tar
reddog scan -m code --image-archive api.tar --offline --intel-dir ./offline-intel
```

Supports Debian, Ubuntu, Alpine, Wolfi/Chainguard and RHEL/UBI 8–9+, Rocky, AlmaLinux (`rpmdb.sqlite` and Berkeley DB `Packages`).
Versions are compared with real dpkg / rpm / apk rules (epoch, `~`, `-r`). Release names are not hard-coded, so new distro releases work immediately.

### Hosts and networks

```bash
reddog scan -m host -t 192.168.10.20 -t 10.0.5.0/28 --authorized
reddog scan -m host --ssh admin@192.168.10.20 --ssh-trivy --authorized   # credentialed audit
reddog scan -m all -p . -t app.corp.local --authorized --ports top
```

### Reading and prioritizing results

```bash
reddog findings --report reddog-reports/<id>/reddog-report.json --min-severity high
reddog findings --report reddog-reports/<id>/reddog-report.json --priority now   # fix this cycle
reddog diff --base old/reddog-report.json --head new/reddog-report.json         # new / fixed
REDDOG_WEBHOOK_URL=https://hooks.slack.com/services/… reddog notify --report reddog-reports/<id>/reddog-report.json --base last/reddog-report.json   # new high+ findings to Slack (--format teams|json, --dry-run)
reddog vex --report reddog-reports/<id>/reddog-report.json --author "Security team" -o app.openvex.json   # OpenVEX
reddog trend reddog-reports/                       # per-scan new / fixed, MTTR and open age by severity (same target; --json)
reddog compare-sbom --reference other-tool.cdx.json --candidate reddog-reports/<id>/sbom-src-app.cdx.json   # package coverage vs another SBOM
```

`reddog vex` writes an [OpenVEX](https://openvex.dev) document for package advisories: `affected` with the fix version, `not_affected` (`vulnerable_code_not_in_execute_path`) when reddog showed a direct dependency is never imported, and `not_affected` with your justification when a suppression reason starts with an OpenVEX justification name (`reason = "vulnerable_code_not_present: we never call X"`); other suppressions become `under_investigation`.

Beyond the findings list, `reddog-report.json` contains:

- **Triage**: `priority` (`now` / `soon` / `track`), `reasons` (CISA KEV, EPSS, leaked secret) and `duplicate_of` when several scanners report
  the same CVE (e.g. `deps` and `image`). Duplicates are kept so fingerprints, baselines and suppressions stay stable, but they are left out of the
  main counts and top issues. `findings` hides them by default; `--include-duplicates` shows everything.
- **`upgrades`** (the "Upgrade plan" table in HTML): one entry per vulnerable component, with the lowest version that fixes every fixable advisory
  (`recommended`), what it resolves (`resolves`) and what has no fix yet (`unresolved`). The recommendation is re-checked against OSV (the local
  database with `--offline`); if it is still affected it moves to the next fix, up to 3 rounds. See `verified` and `recommended_advisories`.
- **`license_obligations`**: license obligations per component.
- **`reachability`** (Go, Rust, Python, npm, Maven, Packagist, RubyGems, NuGet): the advisory's vulnerable functions (`vulnerable_symbols`, from Go `imports[].symbols` / RustSec
  `affects.functions`) are searched for in your source. Python (PyPI) and JavaScript/TypeScript (npm) are checked by import, and
  by function when the advisory lists any. Java/Kotlin (Maven) only reports `imported` (an import under the group id), never
  `not_imported`, because Java packages don't map reliably to Maven coordinates; PHP (`use` namespace ~ vendor/package), Ruby
  (`require`) and .NET (`using` namespace ~ package id) work the same way. For Python, `not_imported` is only claimed when
  the import name is known (e.g. `PyYAML` → `yaml`).
  - `referenced`: a call was found (with `file:line`); priority rises to at least `soon`.
    For Go, Rust, Python and JavaScript/TypeScript, `call_path` says whether a name-based call graph links an entry point
    (`main`/`init`, exported or `pub` functions, module-level code, decorated handlers; test files excluded) to the function that
    makes the call, e.g. `cmd/main.go:main → cmd/main.go:handle → Parse`. When `reached` is false the finding keeps its
    severity-based priority but does not get the `soon` bump; it is never hidden or lowered further.
  - `imported`: the package is used but the function was not found.
  - `not_imported`: a direct dependency your code never imports; lowered to `track` unless critical or in KEV.
    Indirect dependencies are never judged unused, since another library may call them.

Other files in the report folder: `license-obligations.json`, `THIRD-PARTY-NOTICES.md` (from `license`), `component-risk.json` (from `component-risk`), SBOM, SARIF, HTML.

### AI false-positive review (`reddog ai-review`)

```bash
R=reddog-reports/<id>/reddog-report.json
reddog ai-review --report $R --path . --dry-run                       # see exactly what would be sent
reddog ai-review --report $R --path .                                 # local model (default, Ollama): no API key, no code leaves the machine
reddog ai-review --report $R --path . --provider claude               # Claude API
reddog ai-review --report $R --path . --provider local \
  --local-endpoint http://127.0.0.1:8080/v1                           # llama.cpp server instead of Ollama
reddog ai-review --report $R --path . --provider hf                   # open model via Hugging Face Inference Providers
# Any OpenAI-compatible gateway works the same way (token in HF_TOKEN), e.g. Kilo's free models:
#   HF_TOKEN=<kilo key> reddog ai-review ... --provider hf \
#     --hf-endpoint https://api.kilo.ai/api/gateway --hf-model nvidia/nemotron-3-ultra-550b-a55b:free
reddog ai-review --report $R --path . --provider both --suppressions ai-suppress.toml
```

A model reads each `sast` / `semgrep` / `secrets` / `iac` finding with the 20 lines around it and answers
`true_positive`, `false_positive` or `uncertain` with a confidence and a short rationale, stored in `ai_review`.

- **Advisory only:** a high-confidence false positive drops to `track` (unless in CISA KEV); nothing is deleted or suppressed.
- **A Hugging Face / local model alone never lowers priority:** with `--provider hf` or `local` its confidence is capped at medium (its own answer is kept in `opinions`). Lowering priority takes Claude, or Claude and the HF model agreeing under `--provider both`.
  `--suppressions` writes candidate `[[suppress]]` entries, with the rationale as the reason, for a person to review.
- **What leaves the machine:** only this command sends code, and only the snippets shown by `--dry-run`. Long high-entropy tokens
  are masked (`AKIA…[20 chars]`) first. `scan` and `--offline` never call it.
- **Local setup (no API):** install [Ollama](https://ollama.com), then `ollama pull qwen2.5-coder:7b` (about 4.7 GB; runs on a laptop CPU, faster with a GPU). Or run any GGUF with llama.cpp: `llama-server -m qwen2.5-coder-7b-instruct-q4_k_m.gguf --port 8080` and pass `--local-endpoint http://127.0.0.1:8080/v1`. Models below ~7B answer inconsistently; use 7B or larger.
- **Credentials (Claude):** `ant auth login` then `export ANTHROPIC_AUTH_TOKEN=$(ant auth print-credentials --access-token)`, or set `ANTHROPIC_API_KEY`.
  `ANTHROPIC_BASE_URL` points at a gateway; `REDDOG_CA_BUNDLE` / `HTTPS_PROXY` apply as for other feeds.
- **Providers:**

  | `--provider` | who answers | when to use it |
  |---|---|---|
  | `claude` | Claude API, `--model claude-opus-5-5` | best judgement on unfamiliar code |
  | `hf` | any OpenAI-compatible Chat Completions endpoint: the [Hugging Face router](https://huggingface.co/docs/inference-providers) (`HF_TOKEN`, default `--hf-model Qwen/Qwen3-Coder-30B-A3B-Instruct`) or a local server (llama.cpp, vLLM, TGI, Ollama) | open models; air-gapped review with a local server (plain `http://` is accepted for loopback only) |
  | `local` (default) | a model server on this machine: [Ollama](https://ollama.com) by default (`http://127.0.0.1:11434/v1`, `--local-model qwen2.5-coder:7b`), or llama.cpp / vLLM via `--local-endpoint` | no API key, no account, no cost; works air-gapped. The endpoint must be `http://` on 127.0.0.1, ::1 or localhost, so source never leaves the machine. Like `hf`, its confidence is capped at medium |
  | `both` | Claude and the HF model in parallel | fewer wrong demotions: the verdict stands only when both agree (at the lower confidence); disagreement is `uncertain`, and if one fails the other is capped at medium. Each model's answer is kept in `ai_review.opinions` |

- Defaults: `--provider local`, `--model claude-opus-5-5` (for `claude`), `--max 25` findings (highest severity first), `--concurrency 4`. Requests use structured output
  and the API's server-side fallback, so a safety decline on security code is retried on another model.

### Fixing dependencies (`reddog fix`)

```bash
reddog fix --report reddog-reports/<id>/reddog-report.json --path . --dry-run         # preview
reddog fix --report reddog-reports/<id>/reddog-report.json --path . --only-verified
```

`fix` works from the report's `upgrades`:

- **Edits files directly:** `requirements*.txt` (`name==ver`, including extras/markers), `pom.xml` (`<version>` or the property it references), `build.gradle(.kts)` (`"g:a:ver"` or a `$var`).
- **Prints commands to run:** ecosystems whose lockfile must be regenerated by the package manager, e.g. `npm install x@v`, `cargo update -p x --precise v`,
  `go get x@vX`, `poetry add`, `composer require`. reddog never runs these itself.
- **OS packages in images:** prints a Dockerfile `RUN` line (`dnf`/`microdnf`, `apk add --upgrade`, or `apt-get upgrade`, because Debian/Ubuntu
  advisories name the source package), then rebuild the image or move to a newer base image.
- `--only-verified` skips versions that are still affected after re-checking; `--json` prints JSON.
- Report paths must be relative and inside `--path`, and package names in suggested commands must be shell-safe.

### Exit codes

| code | meaning |
|---|---|
| 0 | success |
| 1 | error (bad input, bad config, …) |
| 2 | an active finding ≥ `--fail-on`, or in CISA KEV (`--fail-on-kev`) |
| 3 | a scanner failed (with `--strict`) |

## Web UI

**View existing reports:** run `reddog web` and open `http://127.0.0.1:3000`. The Rust server renders the dashboard and includes a sample report. Pick one or more `reddog-report.json` files to see your own results. The browser reads those files locally and keeps them until you clear the page or reload it.
For offline viewing without a server, open [web/index.html](web/index.html). The dashboard uses the latest result per scope and mode. For reports with relative paths such as `.`, give a project name on import to keep history together.

- **Overview**: components to upgrade (KEV and severity first) and components with license obligations to review (forbidden / restricted / reciprocal / unknown), across all scopes.
- **Scope detail**: results, scanner status, the CI gate computed at scan time, and the "Upgrade plan" and "License obligations" tables.
  Search by CVE or file name, filter by severity and status, open details and remediation. Reports from older versions still open.

**Scan from the browser:** run `reddog console --path . --authorized [--target 10.0.0.0/24 ...]` and open the loopback URL it prints. The page is a form with the CLI's scan options: mode (code, network, and host / all for the `--target`s you authorized at start), scanners, online intel, third-party engines, `.gitignore`d files, fail-on / KEV gate, git depth, SBOM format and a baseline picked from saved reports. It shows the equivalent `reddog scan` command as you choose. Saved reports in `reddog-reports/` can be opened, compared (diff), followed over time (trend / MTTR) and exported as OpenVEX. The console never scans anything outside the `--path` and `--target`s given on the command line. Stop with Ctrl+C.

## External data and offline mode

| what | from | used for |
|---|---|---|
| advisories (JSON) | OSV.dev | matching CVEs to packages, verifying recommended versions |
| KEV feed (JSON, cached 24 h) | CISA | exploited CVEs get `[KEV]` and at least high |
| EPSS (JSON) | FIRST | 30-day exploitation probability, for ordering |
| release metadata | deps.dev | `component-risk` |

- HTTPS verifies certificates fully (webpki roots + `REDDOG_CA_BUNDLE` for a corporate CA), honours `HTTPS_PROXY` / `NO_PROXY`, and can point at internal mirrors via `osv_url`, `osv_bulk_url`, `kev_url`, `epss_url`.
- If the OSV API is unreachable (e.g. blocked by a corporate proxy) but the intel dir has a bundle, `deps` / `image` / `binaries` and upgrade verification use the bundle
  and say so in the scanner's `errors` instead of failing. A feed that fails during `intel sync` is only a warning; other sources keep syncing.
- `--offline` / `offline = true` makes no outbound requests:
  - Data comes from `--intel-dir` / `intel_dir` / `REDDOG_INTEL_DIR` (`kev.json`, `epss.json` / `epss.csv`, `osv/`). Without a local OSV database, `deps` is skipped.
  - External engines are forced offline (`trivy --offline-scan --skip-db-update --skip-java-db-update`, `nuclei -no-interactsh`, `nmap` without `vulners`,
    `semgrep` with local rule paths only) and Docker runs with `--pull=never`.
- External engines **run by default**: the local binary first, otherwise a pinned Docker image (`--cap-drop ALL`, read-only mounts).
  Use `--no-external` or `external = false` for built-in Rust scanners only (`--with-external` forces them on when config disables them).

**Offline Intel Bundle**: prepare on a connected machine, use on the air-gapped one.

```bash
reddog intel sync --path . --out ./offline-intel
reddog intel sync --sbom reddog-reports/<id>/sbom-src-app.cdx.json --out ./offline-intel
# Whole ecosystems from the OSV export bucket: works even when api.osv.dev is blocked, and covers images you have not scanned yet
reddog intel sync --out ./offline-intel --osv-ecosystem "Debian:12" --osv-ecosystem "Ubuntu:24.04:LTS" \
  --osv-ecosystem "Alpine:v3.21" --osv-ecosystem "Red Hat:enterprise_linux:9"
reddog intel status --intel-dir ./offline-intel
reddog scan -m code -p . --offline --intel-dir ./offline-intel
```

## Policy (`reddog.toml`)

See [`reddog.example.toml`](reddog.example.toml).

- **Suppressions with a reason and expiry** (match by fingerprint / rule_id / location prefix). Expired ones count again and warn.
- **Baseline** (`--baseline report.json`): existing findings don't count toward the gate; you see only new ones.
- **`allowed_networks`** limits target scope (or env `REDDOG_ALLOWED_NETWORKS`).
- **License policy & conflicts** (`[license]` deny / allow / min_severity / `distribution = "internal"|"saas"|"binary"|"embedded"`), detecting pairwise incompatibilities (e.g. GPL-2.0-only + Apache-2.0) and distribution conflicts, plus extracting local `LICENSE`/`NOTICE` copyright excerpts into `THIRD-PARTY-NOTICES.md`.
- **Image mirrors** for internal registries.

## AI agents and CI

reddog is designed to be called directly from a shell by an agent:

- `--json` prints a summary on **stdout** (progress goes to stderr), with no prompts when not on a TTY.
- `reddog findings --json`, `reddog diff`, `reddog fix --json`, `reddog ai-review --json`, `reddog doctor --json`, `reddog scanners --json`.
- Stable exit codes to branch on, and a Claude Code skill in [.claude/skills/reddog](.claude/skills/reddog/SKILL.md).

**Guardrails enforced in code**, not in prompts:

- Host scans always require `--authorized`.
- Targets are validated (IP / CIDR / hostname only, preventing option injection into nmap / ssh) and host counts are capped (`--max-hosts`).
- `allowed_networks` bounds what an agent can scan on its own.
- Secrets in reports are always masked (`AKIA…[20 chars]`); gitleaks runs with `--redact`.
- Containers run with `--cap-drop ALL --security-opt no-new-privileges` and a read-only source mount.

**GitHub Actions:**

```yaml
- run: cargo install --git <repo-url> reddog
- run: reddog scan -m code -p . --fail-on high --fail-on-kev -f sarif,html -o out
- uses: github/codeql-action/upload-sarif@<commit-sha>   # pin actions to a commit SHA
  if: always()
  with: { sarif_file: out }
```

**Nightly autofix PRs:** [`.github/workflows/reddog-autofix.yml`](.github/workflows/reddog-autofix.yml) (can also be run manually)
scans `deps` / `binaries`, runs `reddog fix --only-verified`, and if files changed opens `reddog/autofix-<date>` with the advisories fixed and the lockfile commands you still need to run.
It **never merges** and won't open another while an autofix PR is still open. Setup:

1. Settings → Actions → General → enable "Allow GitHub Actions to create and approve pull requests".
2. (Optional) PRs opened with `GITHUB_TOKEN` don't trigger CI. Add a fine-grained token (contents + pull-requests write) as the secret `REDDOG_AUTOFIX_TOKEN` if you want CI to run.

## Measuring accuracy

[`scripts/real-images.sh`](scripts/real-images.sh) scans real digest-pinned images (UBI 8/9, Rocky 9, Ubuntu 22.04, Debian 12, Alpine 3.19)
against the OSV export and checks reachability on [tests/fixtures/reachability](tests/fixtures/reachability). It runs weekly in the `real-images` workflow
and on PRs that touch image, intel or reachability code.

`reddog bench` is a regression gate for `sast` and `secrets` on labelled samples (used in CI), plus a corpus per language and vulnerability class.
How to run it, how it scores and what the numbers do and don't say: [docs/benchmarks.md](docs/benchmarks.md).

## Limitations

- **`sast`**: line rules (regex) plus intra-file taint with a heuristic lexer (not a full parser), following variables within a function's scope.
  No cross-function / cross-file tracking and no alias analysis. Skip a line with a `reddog:ignore` comment.
- **`image`**: dpkg (including distroless `status.d`), apk and rpm (`rpmdb.sqlite`, Berkeley DB); gzip and zstd layers.
  Not yet: NDB rpmdb (SUSE — use `trivy-image`), distros without OSV data (CentOS, Fedora, Amazon Linux), and images behind a login (use `docker save` + `--image-archive`).
  Debian/Ubuntu advisories in OSV include issues the distro hasn't fixed yet, so expect many findings. The Ubuntu OSV export is about 1 GB; name the release in `--osv-ecosystem`.
- **reachability**: text search over source plus a name-based call graph (no type resolution). Calls through interfaces/traits, reflection or other dependencies' code aren't followed, and same-name functions are merged, so a call path is "likely", not proof.
  `referenced` is stronger evidence than absence. Go and Rust only.
- **`ai-review`**: verdicts come from a language model reading 41 lines of context, so they can be wrong in both directions. Hosted providers bill per request; small local models are noticeably weaker judges than Claude, so on their own they are capped at medium confidence and cannot lower priorities; use `--provider both` for that.
- **`ai-models`**: detects models by file extension and by `from_pretrained` / `pipeline` / `hf_hub_download` / `SentenceTransformer` calls with a literal `org/name`; model licenses and cards are not fetched. The pickle walk reads imports, not behaviour, so an unusual module it doesn't list is not flagged.
- **`binaries`**: embedded metadata (Go ≥ 1.18, Rust built with cargo-auditable, JARs with pom.properties / MANIFEST, `.deps.json`) plus version-banner fingerprinting in stripped ELF/PE/Mach-O binaries for 15 common C/C++ libraries (OpenSSL, zlib, curl, SQLite, libpng, libxml2, BusyBox, expat, PCRE2, nghttp2, OpenSSH, mbed TLS, libjpeg-turbo, libssh2, c-ares); other stripped C/C++ libraries without version banners are not detected.
  Files ignored by `.gitignore` (e.g. `target/`, `dist/`) are skipped unless `--include-ignored`.
- **`deps`**: online, only OSV-supported ecosystems are queried; with a local OSV database the whole inventory is used. Exact versions required.
- **`license`**: uses LICENSE files, SPDX headers and local inventory license data. Obligations are summarized per license family (for OR, the least restrictive), with pairwise and `--distribution` (`internal`/`saas`/`binary`/`embedded`) conflict checks.
  `THIRD-PARTY-NOTICES.md` includes copyright lines and excerpts (up to 1,200 chars/file) extracted from local `LICENSE`/`COPYING`/`NOTICE` files; it is a review checklist, not legal advice.
- **Manifests (`pom.xml`, Gradle)**: direct dependencies with exact versions only. Maven/Gradle aren't run, so no transitive dependencies,
  no versions from parent POMs / BOMs / version catalogs (`libs.*`), and no Gradle plugins.
- **Upgrade plan / `fix`**: picks each advisory's nearest fix and takes the highest; re-checked against OSV up to 3 rounds (not with `--offline` and no local OSV database).
  Breaking changes aren't checked, and the version isn't guaranteed to exist in the registry.
- **`component-risk`**: online only (deps.dev); npm, PyPI, Go, Maven, crates.io, NuGet. Based on release dates only, not commit activity or maintainer count.
- **Legacy TLS probe**: sends a raw ClientHello and reads the first ServerHello. It confirms the server *accepts* a protocol/cipher but doesn't complete the handshake.
- **`udp`**: probes known services only (53, 123, 161, 1900, 11211) and reports only those that answer; not a general port scan
  (filtered and closed look the same). `nmap` uses TCP connect `-sT`.
- **`ssh-audit`**: Linux/POSIX only; checks that need root are skipped without passwordless sudo.
- CVEs from nmap/vulners (third-party) are matched by version and may be false positives when a distro backports patches.

## Development

```bash
cargo fmt && cargo clippy --all-targets && cargo test   # must stay warning-free
cargo build --release                                   # target/release/reddog(.exe)
```

| path | role |
|---|---|
| `src/engine.rs` | single scan entry point: validation, guardrails, enrichment, gate |
| `src/scanners/{code,host}/` | one module per scanner; parsers/rules are pure functions with tests |
| `src/reachability.rs` | Vulnerable package/symbol search (Go, Rust, Python, npm, Maven, Packagist, RubyGems, NuGet) |
| `src/callgraph.rs` | Name-based call graph: entry point → function that references a vulnerable symbol (Go, Rust, Python, JS/TS) |
| `src/intel/` | HTTPS client, OSV, deps.dev, registry, CVSS v3, KEV/EPSS (data only) |
| `src/report/` | JSON / SARIF / HTML and the upgrade plan (`upgrade.rs`) |
| `src/fix.rs` | `reddog fix` |
| `src/ai_review.rs` | `reddog ai-review` (Claude API) |
| `src/runner.rs` | native or Docker execution of external engines with timeouts |
| `web/` | static portfolio web UI |

Rules for contributors and AI agents: [CLAUDE.md](CLAUDE.md).
