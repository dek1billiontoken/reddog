<p align="center">
  <img src="./assets/reddog.png" alt="มาสคอต reddog หมาแดงยิ้มกวนสไตล์การ์ตูนย้อนยุค" width="200">
</p>

<h1 align="center">reddog</h1>

<p align="center"><a href="assets/reddog.png">ดาวน์โหลดโลโก้ PNG พื้นหลังโปร่งใส</a></p>

เครื่องมือ Vulnerability Assessment ระดับองค์กร เขียนด้วย Rust — เลือกสแกนได้ 3 แบบ

| mode | สแกนอะไร |
|---|---|
| `host` (เครื่อง) | TCP ports + บริการเสี่ยง, probe บริการที่ไม่มี auth (Redis/Docker API/Elasticsearch/…), TLS certificate + **SSLv3/TLS 1.0/1.1/cipher อ่อน** (raw handshake), HTTP security headers/cookies/CORS/ไฟล์อ่อนไหว, audit ภายในเครื่องผ่าน SSH |
| `code` (source code / supply chain) | Secrets (working tree + **git history**), **SAST**, **IaC** (Dockerfile/compose/k8s), **CVE ของ dependency** (lockfile → OSV), **license compliance**, **SBOM** CycloneDX/SPDX, container image built-in (`--image` ดึงจาก registry / `--image-archive` ไฟล์ `docker save`), **binary SCA** (Go, Rust cargo-auditable, JAR/WAR, .NET) |
| `all` | ทั้งสองอย่าง (รันพร้อมกัน) |

ผลลัพธ์รวมเป็นโมเดลเดียว (severity, fingerprint คงที่, remediation, **KEV/EPSS**) แล้วออกเป็น **JSON / SARIF 2.1.0 / HTML** ในโฟลเดอร์ `reddog-reports/<scan-id>/`

## ติดตั้ง

### ติดตั้งไวด้วยสคริปต์

```powershell
# Windows (PowerShell)
.\install.ps1                  # build release แล้วติดตั้งลง %USERPROFILE%\.cargo\bin
.\install.ps1 -Offline         # ใช้ Cargo cache ในเครื่องไม่ออกเน็ต
.\install.ps1 -Prebuilt .\reddog.exe -AddToPath   # เครื่องปิดที่ไม่มี Rust/Cargo
.\uninstall.ps1                # ถอนการติดตั้ง (เพิ่ม -Purge เพื่อลบ cache ด้วย)
```

```bash
# Linux / macOS (POSIX sh)
./install.sh                   # build release แล้วติดตั้งลง ~/.cargo/bin (หรือ ~/.local/bin)
./install.sh --offline         # build แบบออฟไลน์
./install.sh --prebuilt ./reddog   # เครื่องปิดที่ไม่มี Rust/Cargo
./uninstall.sh                 # ถอนการติดตั้ง (เพิ่ม --purge เพื่อลบ cache ด้วย)
```

หรือติดตั้งผ่าน Cargo โดยตรง:

```bash
cargo install --path . --locked   # ได้ไบนารี reddog ใน ~/.cargo/bin
reddog doctor                     # ดูว่าแต่ละ scanner จะรันแบบไหน
```

## เปิดผลสแกนบนเว็บ

### สแกนโค้ดจากหน้าเว็บ

```bash
reddog console --path . --authorized
```

เปิด URL ที่แสดงในเทอร์มินัล แล้วกดสแกน หน้าเว็บใช้ตัวสแกนโค้ดแบบออฟไลน์ของ reddog กับโฟลเดอร์ที่ระบุใน `--path` เมื่อสแกนเสร็จจะเปิดผลบนหน้าเว็บและบันทึกรายงานลง `reddog-reports/` สั่งหยุดเว็บด้วย Ctrl+C ในเทอร์มินัล

### เปิดรายงานที่มีอยู่

เปิด [web/index.html](web/index.html) ในเบราว์เซอร์ แล้วเลือกไฟล์ `reddog-report.json` จากโฟลเดอร์ผลสแกน หน้าเว็บอ่านไฟล์บนเครื่องและใช้ได้แบบออฟไลน์ ค้นหาด้วย CVE หรือชื่อไฟล์ กรองตามความรุนแรงและสถานะ แล้วกดที่รายการเพื่อดูรายละเอียดและวิธีแก้ไขได้

```bash
reddog scan -m code -p . --offline -f json
```

## Supply-chain: ไม่รันโค้ดของ scanner ภายนอกโดยค่าเริ่มต้น

เครื่องมือสแกนเองก็เป็นเป้าโจมตีได้ (binary/image/template ถูกแก้ไขแล้วรันด้วยสิทธิ์ของเรา)
reddog จึงทำ scanner หลักทั้งหมดเป็น **built-in Rust** และสิ่งที่ดึงจากภายนอกมีแค่ **ข้อมูล** — ไม่ดาวน์โหลดโค้ดหรือ template มารันเด็ดขาด

| ดึงอะไร | จากไหน | ใช้ทำอะไร |
|---|---|---|
| advisory (JSON) | OSV.dev (`osv_url` ชี้ mirror ภายในได้) | จับคู่ CVE กับ package ใน lockfile |
| KEV feed (JSON, cache 24 ชม.) | CISA | finding ที่ CVE ถูกโจมตีจริงจะขึ้น `[KEV]` และอย่างน้อย high |
| EPSS (JSON) | FIRST | โอกาสถูกโจมตีใน 30 วัน ใช้จัดลำดับ |

- HTTPS ตรวจ certificate เต็ม (webpki roots + `REDDOG_CA_BUNDLE` สำหรับ CA องค์กร), รองรับ `HTTPS_PROXY`/`NO_PROXY` และตั้ง mirror ภายในได้ครบทั้ง `osv_url`, `kev_url`, `epss_url`
- `--offline` / `offline = true` = ไม่ออกเน็ตเลย:
  - อ่านฐานข้อมูลท้องถิ่นจาก `--intel-dir` / `intel_dir` / `REDDOG_INTEL_DIR` (`kev.json`, `epss.json`/`epss.csv`, `osv/`) โดยอัตโนมัติ (ถ้าไม่มี local OSV DB ตัว `deps` จึงจะ skip)
  - Engine ภายนอกจะถูกบังคับโหมดออฟไลน์อัตโนมัติ (`trivy` ส่ง `--offline-scan --skip-db-update --skip-java-db-update`, `nuclei` ส่ง `-no-interactsh`, `nmap` ตัด `vulners`, `semgrep` รับเฉพาะ rule path บนเครื่อง)
- Engine ภายนอก (Semgrep, Trivy, Gitleaks, nmap, Nuclei) **ปิดไว้** เปิดด้วย `--with-external` / `external = true`
  หรือระบุชื่อใน `--only` — ใช้ไบนารีในเครื่องก่อน ไม่มีจึงใช้ Docker image ที่ pin เวอร์ชัน (`--cap-drop ALL`, read-only mount)

| scanner | domain | engine | ค่าเริ่มต้น |
|---|---|---|---|
| secrets | code | built-in | ✅ |
| git-history | code | built-in (เรียก `git log` แบบปิด pager/fsmonitor/external diff) | ✅ |
| sast | code | built-in rule pack (JS/TS, Python, Go, Java, PHP, C#, Rust) + taint data-flow ในไฟล์ (JS/TS, Python, Java, Go, PHP, C#) | ✅ |
| image | code | built-in: ดึง image แบบ anonymous (ตรวจ sha256 ทุก layer) หรืออ่าน `docker save`/OCI archive → dpkg/apk + lockfile ใน image → OSV | ✅ (เมื่อให้ `--image`/`--image-archive`) |
| binaries | code | built-in: Go buildinfo, cargo-auditable, JAR/WAR/EAR (pom.properties, JAR ซ้อน), .NET `*.deps.json` → OSV | ✅ |
| iac | code | built-in (Dockerfile, docker-compose, Kubernetes) | ✅ |
| deps | code | inventory จาก lockfile และซอร์ส + OSV | ✅ (ออนไลน์หรือใช้ฐาน OSV ในเครื่อง) |
| license | code | built-in (LICENSE/COPYING, SPDX header, license ใน lockfile) | ✅ |
| sbom | code | built-in (CycloneDX 1.6 / SPDX 2.3 พร้อม purl) | ✅ |
| ports, web, tls | host | built-in (web: HSTS/CSP strength, redirect HTTP→HTTPS/downgrade, cookie, CORS) | ✅ |
| udp | host | built-in (DNS open resolver/version, NTP monlist/mode 6, SNMP `public`, SSDP, memcached) | ✅ |
| ssh-audit | host | OpenSSH client (key auth) | ✅ |
| semgrep | code | `semgrep` / `semgrep/semgrep:1.187.0` | opt-in |
| trivy-fs, trivy-image | code | `trivy` / `aquasec/trivy:0.76.2` | opt-in |
| gitleaks | code | `gitleaks` / `zricethezav/gitleaks:v8.30.1` | opt-in |
| nmap | host | `nmap` / `instrumentisto/nmap:7.98` | opt-in |
| nuclei | host | `nuclei` / `projectdiscovery/nuclei:v3.11.1` | opt-in |

Lockfile ที่รองรับ: `Cargo.lock`, `package-lock.json`/`npm-shrinkwrap.json` (v1–v3), `yarn.lock` (v1/berry), `pnpm-lock.yaml`,
`requirements*.txt` (`==`), `poetry.lock`, `Pipfile.lock`, `uv.lock`, `go.mod`, `composer.lock`, `Gemfile.lock`,
`gradle.lockfile`, `packages.lock.json` (NuGet) — manifest ที่มีแต่ช่วงเวอร์ชัน (`package.json`, `pom.xml` ไม่มี lock) จะไม่เดา

## ใช้งาน

```bash
# ไม่ใส่ --mode บน terminal จะมีเมนูให้เลือก เครื่อง / source code / ทั้งหมด
reddog scan

# Source code
reddog scan -m code -p ./my-service --fail-on high

# เครื่อง (ต้องยืนยันสิทธิ์ทดสอบด้วย --authorized)
reddog scan -m host -t 192.168.10.20 -t 10.0.5.0/28 --authorized
reddog scan -m host --ssh admin@192.168.10.20 --ssh-trivy --authorized   # credentialed audit

# ห้ามปล่อย CVE ที่ถูกโจมตีจริง (CISA KEV) เข้า main
reddog scan -m code -p . --fail-on-kev --fail-on critical

# เครื่องที่ไม่มีเน็ต — รันแบบออฟไลน์ล้วน หรืออ่าน bundle จาก --intel-dir
reddog scan -m code -p . --offline
reddog scan -m code -p . --offline --intel-dir ./offline-intel

# เตรียม Offline Intel Bundle จากเครื่องที่มีเน็ต (ดึง KEV + EPSS + OSV จาก lockfile/SBOM)
reddog intel sync --path . --out ./offline-intel
reddog intel sync --sbom reddog-reports/<id>/sbom-src-app.cdx.json --out ./offline-intel
reddog intel status --intel-dir ./offline-intel

# Container image + SBOM แบบ SPDX (built-in: ดึง manifest/layer แบบ anonymous, ไม่รันอะไรจาก image)
reddog scan -m code --image registry.corp.local/team/api:1.4.2 --sbom-format spdx-json

# Image ส่วนตัวหรือเครื่อง offline: export ด้วย docker save แล้วสแกนไฟล์
docker save team/api:1.4.2 -o api.tar
reddog scan -m code --image-archive api.tar --offline --intel-dir ./offline-intel

# ทั้งหมด
reddog scan -m all -p . -t app.corp.local --authorized --ports top

# ดู/กรองผลจากรายงานเดิมโดยไม่ต้องสแกนใหม่
reddog findings --report reddog-reports/<id>/reddog-report.json --min-severity high
reddog diff --base old/reddog-report.json --head new/reddog-report.json   # new / fixed
```

### Exit codes

| code | ความหมาย |
|---|---|
| 0 | สำเร็จ |
| 1 | error (input ผิด, config ผิด, …) |
| 2 | มี finding ที่ active ≥ `--fail-on` หรืออยู่ใน CISA KEV (`--fail-on-kev`) |
| 3 | มี scanner ล้มเหลว (เมื่อใช้ `--strict`) |

## Policy (`reddog.toml`)

ดู [`reddog.example.toml`](reddog.example.toml) — รองรับ
- **suppression พร้อมเหตุผลและวันหมดอายุ** (match ด้วย fingerprint / rule_id / location prefix) — หมดอายุแล้วจะกลับมานับใหม่และเตือน
- **baseline** (`--baseline report.json`) — finding เดิมไม่นับใน gate เห็นแค่ของใหม่
- **`allowed_networks`** — guardrail จำกัดขอบเขต target (หรือ env `REDDOG_ALLOWED_NETWORKS`)
- **license policy** (`[license]` deny / allow / min_severity) — ตรวจ GPL/AGPL/SSPL ตามนโยบายองค์กร
- **image mirror** สำหรับ registry ภายใน

## เทียบกับ Black Duck

### วัดความครอบคลุมของรายการแพ็กเกจ

ใช้ซอร์ส commit เดียวกันและตั้งขอบเขต dependency ให้ตรงกันทั้งสองฝั่ง จากนั้นส่งออก SBOM จาก Black Duck เป็น CycloneDX หรือ SPDX 2.x JSON แล้วเทียบกับ SBOM ของ reddog บนเครื่องได้โดยไม่ใช้เครือข่าย

```bash
reddog scan -m code -p . --offline --only sbom
reddog compare-sbom --reference blackduck.cdx.json --candidate reddog-reports/<scan-id>/sbom-src-0-reddog.cdx.json
```

`reference_coverage` คือสัดส่วน PURL แบบระบุเวอร์ชันของฝั่งอ้างอิงที่พบทั้งสองฝั่ง มีค่าระหว่าง 0–1 หรือ `null` เมื่อฝั่งอ้างอิงไม่มี PURL ที่จับคู่ได้ ผล JSON แสดงรายการที่ตรงกัน รายการที่มีเฉพาะแต่ละฝั่ง และรายการที่จับคู่ไม่ได้แยกกัน คำสั่งนี้วัดรายการแพ็กเกจ ส่วน CVE และเงื่อนไข license ต้องเทียบจากรายงานของแต่ละระบบเพิ่มเติม

ผล `normalized_matches` นับคู่ชื่อและเวอร์ชันหลังปรับชื่อเรียกและรูปแบบเวอร์ชัน เช่น `FreeRTOS-Kernel` กับ `FreeRTOS` ส่วน `name_version_candidates` แสดงรายการอ้างอิงที่ไม่มี PURL และมีคู่ให้ตรวจทาน ทั้งสองช่องรายงานแยกจาก `matched` และ `reference_coverage` ซึ่งใช้ PURL แบบระบุเวอร์ชัน โดยตัด qualifier และ subpath ก่อนเทียบ

Inventory แบบออฟไลน์อ่านหลักฐานใน `vendor/` และ `dist/` ด้วย รองรับ FreeRTOS, mbed TLS, lwIP, cJSON, littlefs, ThreadX/FileX/LevelX/USBX, TraceRecorder, MQTT-C, jQuery, CMSIS-Pack (`*.pdsc`), Git submodule และเวอร์ชันที่ระบุแน่นอนใน `vcpkg.json` / `conanfile.txt` เวอร์ชัน submodule มาจาก tag หรือ commit ในเครื่อง รายการที่ตรวจพบเข้า SBOM และใช้จับคู่กับฐาน OSV ในเครื่องได้ ส่วน `license` ใช้ข้อมูล license ที่พบจากหลักฐานในเครื่อง

ผลเทียบกับ Black Duck จากซอร์สในเครื่อง โดยใช้ตัวเปรียบเทียบรุ่นเดียวกันกับ SBOM ก่อนและหลังปรับ inventory

| ชุดซอร์ส | PURL ตรงกัน | ชื่อและเวอร์ชันหลังปรับรูปแบบ |
|---|---:|---:|
| X-CUBE-ST67W61 | 0 → 2 จาก 2 | 0 → 5 |
| STM32CubeC0 | 0 → 1 จาก 6 | 1 → 2 |

ชุด STM32CubeC0 มี commit ที่ Git ระบุไว้สำหรับ submodule แต่ยังไม่มีไฟล์ checkout ให้ตรวจเวอร์ชันจาก header

ข้อมูลฝั่ง Black Duck อ้างอิงจากความสามารถของผลิตภัณฑ์ที่เปิดเผยทั่วไป ควรตรวจกับเวอร์ชัน/สัญญาที่ใช้จริง

| ความสามารถ | reddog | Black Duck | หมายเหตุ |
|---|---|---|---|
| CVE ของ dependency (lockfile) | ✅ `deps` built-in + OSV | ✅ | Black Duck มีฐาน BDSA ของตัวเอง; OSV รวม GHSA/PyPA/RustSec/Go/NVD alias |
| ลำดับความสำคัญตามการโจมตีจริง | ✅ CISA KEV + EPSS ทุก finding ที่มี CVE, `--fail-on-kev` | ✅ | |
| Container image (OS + app packages) | ✅ `image` built-in (Debian/Ubuntu/Alpine + lockfile ใน image) | ✅ | RPM distro (RHEL/Fedora/Amazon Linux) ยังไม่รองรับ — ใช้ `trivy-image` (opt-in) |
| License compliance + policy | ✅ `license` built-in + `[license]` | ✅ | Black Duck มี legal report และ obligation tracking ละเอียดกว่า |
| SBOM CycloneDX / SPDX | ✅ `sbom` built-in (purl) | ✅ | |
| Policy, ข้อยกเว้นมีวันหมดอายุ, baseline | ✅ `reddog.toml`, `--baseline` | ✅ | Black Duck มี approval workflow บน UI |
| CI gate | ✅ exit code + SARIF | ✅ | |
| SAST | ⚠️ `sast` rule pack + taint ภายในไฟล์ (Semgrep opt-in) | ➕ Coverity (ขายแยก) | ยังไม่ตาม flow ข้ามฟังก์ชัน/ข้ามไฟล์ |
| Secrets (รวม git history) | ✅ `secrets` + `git-history` built-in | ⚠️ จำกัด | |
| IaC / Dockerfile / k8s | ✅ `iac` built-in | ⚠️ จำกัด | |
| สแกนเครื่อง / network / TLS / web | ✅ host mode (รวม legacy TLS probe) | ❌ | นอกขอบเขต Black Duck |
| AI agent (`--json` CLI) + guardrail | ✅ | ❌ | |
| ไม่ต้องรันโค้ด scanner ของบุคคลที่สาม | ✅ ค่าเริ่มต้น | ❌ agent ของผู้ขาย | |
| Snippet scanning (โค้ด copy-paste) | ❌ | ✅ | ต้องใช้ knowledge base ขนาดใหญ่ ไม่มีของ open source เทียบได้ |
| Binary analysis (ไฟล์ไม่มี manifest) | ⚠️ `binaries` (metadata ที่ฝังในไฟล์: Go, cargo-auditable, JAR, .NET) | ✅ | ไม่มี signature matching สำหรับ C/C++ ที่ไม่มี metadata |
| Dashboard กลางหลายทีม / RBAC | ❌ ไฟล์รายงาน (ส่งต่อเข้า DefectDojo/GitHub ผ่าน SARIF ได้) | ✅ | |
| ค่าใช้จ่าย | ฟรี | License เชิงพาณิชย์ | |

## ใช้กับ AI agent / automation

ออกแบบให้ agent เรียกผ่าน shell ได้โดยตรง:
- `--json` พิมพ์สรุปแบบ machine-readable บน **stdout** (progress ไปที่ stderr), ไม่มี prompt เมื่อไม่ใช่ TTY
- `reddog findings --json`, `reddog diff`, `reddog doctor --json`, `reddog scanners --json`
- exit code คงที่สำหรับตัดสินใจต่อ

ข้อจำกัดด้านความปลอดภัยที่บังคับในโค้ด (ไม่ได้พึ่งคำสั่งใน prompt):
- host scan ต้องมี `authorized: true` ทุกครั้ง
- target ถูก validate (IP/CIDR/hostname เท่านั้น — กัน option injection เข้า nmap/ssh) และจำกัดจำนวน host (`--max-hosts`)
- `allowed_networks` จำกัดขอบเขตเมื่อให้ agent รันเอง
- secret ในรายงานถูก mask เสมอ (`AKIA…[20 chars]`), gitleaks รันด้วย `--redact`
- container รันด้วย `--cap-drop ALL --security-opt no-new-privileges` และ mount source แบบ read-only

## CI ตัวอย่าง (GitHub Actions)

```yaml
- run: cargo install --git <repo-url> reddog
- run: reddog scan -m code -p . --fail-on high --fail-on-kev -f sarif,html -o out
- uses: github/codeql-action/upload-sarif@<commit-sha>   # pin actions to a commit SHA
  if: always()
  with: { sarif_file: out }
```

## ข้อจำกัด

- `sast` = rule แบบบรรทัด (regex) + taint ภายในไฟล์ (heuristic lexer ไม่ใช่ parser เต็ม): ตามตัวแปรใน scope ของฟังก์ชัน
  ไม่ตามข้ามฟังก์ชัน/ข้ามไฟล์ และไม่เข้าใจ alias; ข้ามบรรทัดด้วย comment `reddog:ignore`
- `image` รองรับ dpkg (รวม distroless `status.d`) และ apk; RPM, layer แบบ zstd และ image ที่ต้อง login ยังไม่รองรับ
  (image ส่วนตัวให้ใช้ `docker save` + `--image-archive`); advisory ของ Debian/Ubuntu ใน OSV รวมรายการที่ distro
  ยังไม่ออก fix จึงมีจำนวน finding มาก; `--offline` เทียบเวอร์ชัน dpkg/apk ด้วยตัวเปรียบเทียบทั่วไป อาจคลาดเคลื่อนกับ epoch/`~`
- `binaries` อ่านเฉพาะ metadata ที่ฝังในไฟล์ (Go ≥1.18, Rust ที่ build ด้วย cargo-auditable, JAR ที่มี pom.properties/MANIFEST,
  `.deps.json`) และข้ามไฟล์ที่ `.gitignore` ไว้ (เช่น `target/`, `dist/`) เว้นแต่ใช้ `--include-ignored`
- `deps` ส่งเฉพาะ ecosystem ที่รองรับไปยัง OSV ออนไลน์ และใช้รายการ inventory ทั้งหมดเมื่อจับคู่กับฐาน OSV ในเครื่อง เวอร์ชันต้องมีหลักฐานแน่นอน
- `license` ใช้ LICENSE, SPDX header และข้อมูล license จาก inventory ในเครื่อง
- legacy TLS probe ส่ง ClientHello ดิบแล้วอ่าน ServerHello แรก — ยืนยันว่าเซิร์ฟเวอร์ "ยอม" protocol/cipher แต่ไม่ได้ทำ handshake จนจบ
- CVE จาก nmap/vulners (opt-in) เป็นการจับคู่จากเวอร์ชัน (อาจ false positive ถ้า distro backport patch)
- `ssh-audit` รองรับเฉพาะ Linux/POSIX; การตรวจที่ต้องใช้สิทธิ์ root จะข้ามถ้าไม่มี passwordless sudo
- `udp` ส่ง probe เฉพาะบริการที่รู้จัก (53, 123, 161, 1900, 11211) — UDP ไม่มี handshake จึงรายงานเฉพาะบริการที่ตอบกลับ
  ไม่ใช่ port scan ทั่วไป (port ที่ filtered กับ closed แยกไม่ออก); `nmap` ยังใช้ TCP connect `-sT`

## พัฒนา

```bash
cargo fmt && cargo clippy --all-targets && cargo test
```

โครงสร้าง: `src/scanners/{code,host}` (scanner แต่ละตัวมี parser/rule เป็น pure function + test),
`src/intel/` (HTTPS client, OSV, CVSS v3 calculator, KEV/EPSS — ดึงข้อมูลเท่านั้น),
`src/engine.rs` (validation/guardrail/enrichment/gate), `src/report/` (JSON/SARIF/HTML),
`src/runner.rs` (รัน engine ภายนอกแบบ native หรือ Docker พร้อม timeout)
