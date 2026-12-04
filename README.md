<p align="center">
  <img src="./assets/reddog.png" alt="มาสคอต reddog หมาแดงยิ้มกวนสไตล์การ์ตูนย้อนยุค" width="200">
</p>

<h1 align="center">reddog</h1>

<p align="center">
  เครื่องมือ Vulnerability Assessment ระดับองค์กร เขียนด้วย Rust<br>
  สแกนได้ทั้ง <b>เครื่อง/เครือข่าย</b> และ <b>source code / supply chain</b> ในไบนารีเดียว
</p>

---

## ทำไมต้อง reddog

- **scanner หลักเป็น built-in Rust** — ใช้งานได้ทันทีโดยไม่ต้องพึ่งเครื่องมือภายนอก และรัน third-party engine (Semgrep, Trivy, Gitleaks, nmap, Nuclei) เพิ่มเป็นค่าเริ่มต้นเมื่อมีไบนารีหรือ Docker ที่ pin เวอร์ชัน ปิดได้ด้วย `--no-external`
- **ครบในตัวเดียว** — port/TLS/web/UDP/SSH audit ฝั่งเครื่อง และ secrets, SAST, IaC, CVE ของ dependency, license, SBOM, container image, binary ฝั่งโค้ด
- **ใช้ในเครื่องปิดได้** — `--offline` คือไม่ออกเน็ตเลยจริง ๆ อ่านฐานข้อมูลจาก Offline Intel Bundle แทน
- **พร้อมสำหรับ CI และ AI agent** — `--json` บน stdout, exit code คงที่, SARIF 2.1.0 และ guardrail ที่บังคับในโค้ด
- **จัดลำดับตามการโจมตีจริง** — ทุก finding ที่มี CVE ถูกเติม KEV/EPSS, ให้ priority `now`/`soon`/`track`, ยุบรายการซ้ำ และบล็อกด้วย `--fail-on-kev` ได้

## เริ่มต้นใช้งาน

```bash
# ติดตั้ง (ต้องมี Rust) — หรือใช้สคริปต์ในหัวข้อ "ติดตั้ง"
cargo install --path . --locked
reddog doctor                       # ดูว่าแต่ละ scanner พร้อมรันหรือไม่

# สแกน source code
reddog scan -m code -p ./my-service --fail-on high

# สแกนเครื่อง (ต้องยืนยันว่าได้รับอนุญาตให้ทดสอบ)
reddog scan -m host -t 192.168.10.20 --authorized

# อ่านการตั้งค่าเครือข่ายของเครื่องที่รัน reddog
reddog scan -m network --offline

# ไม่ใส่ --mode บน terminal จะมีเมนูให้เลือก
reddog scan
```

ผลลัพธ์อยู่ที่ `reddog-reports/<scan-id>/` เป็น **JSON / SARIF 2.1.0 / HTML** — ทุก finding มี severity, fingerprint คงที่, วิธีแก้ และ KEV/EPSS

## สแกนอะไรได้บ้าง

| mode | ครอบคลุม |
|---|---|
| `host` | TCP ports + บริการเสี่ยง, บริการที่ไม่มี auth (Redis / Docker API / Elasticsearch / …), TLS certificate + **SSLv3 / TLS 1.0 / 1.1 / cipher อ่อน** (raw handshake), UDP probe, HTTP security headers / cookies / CORS / ไฟล์อ่อนไหว, audit ภายในเครื่องผ่าน SSH |
| `code` | Secrets (working tree + **git history**), **SAST + taint**, **IaC**, **CVE ของ dependency** (lockfile → OSV), **license**, **SBOM** CycloneDX / SPDX, **container image** (registry หรือไฟล์ `docker save`), **binary SCA** (Go, Rust, JAR/WAR, .NET) |
| `network` | อ่านข้อมูล interface, IP และ routing table ของเครื่องที่รัน reddog แล้วบันทึกเป็น `network-inventory.json` |
| `all` | รันโหมด code, host และ network ร่วมกัน โหมดนี้ต้องมีเป้าหมายสำหรับส่วน host และระบุ `--authorized` |

### Scanner

| scanner | mode | ทำอะไร | ค่าเริ่มต้น |
|---|---|---|---|
| `secrets` | code | ค้น secret ใน working tree | ✅ |
| `git-history` | code | ค้น secret ในประวัติ git (`git log` แบบปิด pager / fsmonitor / external diff) | ✅ |
| `sast` | code | rule pack (JS/TS, Python, Go, Java, PHP, C#, Rust) + taint data-flow ภายในไฟล์ (JS/TS, Python, Java, Go, PHP, C#) | ✅ |
| `iac` | code | Dockerfile, docker-compose, Kubernetes | ✅ |
| `deps` | code | inventory จาก lockfile และซอร์ส → OSV | ✅ (ออนไลน์ หรือฐาน OSV ในเครื่อง) |
| `license` | code | LICENSE/COPYING, SPDX header, license ใน lockfile เทียบกับ policy | ✅ |
| `sbom` | code | CycloneDX 1.6 / SPDX 2.3 พร้อม purl | ✅ |
| `image` | code | ดึง image แบบ anonymous (ตรวจ sha256 ทุก layer) หรืออ่าน `docker save` / OCI archive → dpkg / apk + lockfile ใน image → OSV | ✅ เมื่อให้ `--image` / `--image-archive` |
| `binaries` | code | Go buildinfo, cargo-auditable, JAR/WAR/EAR (pom.properties, JAR ซ้อน), .NET `*.deps.json` → OSV | ✅ |
| `ports` | host | TCP port + บริการเสี่ยง + probe บริการไม่มี auth | ✅ |
| `udp` | host | DNS open resolver/version, NTP monlist/mode 6, SNMP `public`, SSDP, memcached | ✅ |
| `tls` | host | certificate + protocol/cipher เก่า | ✅ |
| `web` | host | HSTS / CSP, redirect HTTP→HTTPS และ downgrade, cookie, CORS, ไฟล์อ่อนไหว | ✅ |
| `ssh-audit` | host | audit ภายในเครื่อง Linux ผ่าน OpenSSH (key auth) | ✅ เมื่อให้ `--ssh` |
| `network-inventory` | network | อ่านข้อมูลเครือข่ายในเครื่องบน Windows, Linux และ macOS ด้วยคำสั่งของระบบ | ✅ |
| `semgrep` | code | `semgrep` / `semgrep/semgrep:1.187.0` | third-party (default) |
| `trivy-fs`, `trivy-image` | code | `trivy` / `aquasec/trivy:0.76.2` | third-party (default) |
| `gitleaks` | code | `gitleaks` / `zricethezav/gitleaks:v8.30.1` | third-party (default) |
| `nmap` | host | `nmap` / `instrumentisto/nmap:7.98` | third-party (default) |
| `nuclei` | host | `nuclei` / `projectdiscovery/nuclei:v3.11.1` | third-party (default) |

**Lockfile ที่รองรับ:** `Cargo.lock`, `package-lock.json` / `npm-shrinkwrap.json` (v1–v3), `yarn.lock` (v1 / berry), `pnpm-lock.yaml`,
`requirements*.txt` (`==`), `poetry.lock`, `Pipfile.lock`, `uv.lock`, `go.mod`, `composer.lock`, `Gemfile.lock`,
`gradle.lockfile`, `packages.lock.json` (NuGet) — manifest ที่มีแต่ช่วงเวอร์ชัน (`package.json`, `pom.xml` ที่ไม่มี lock) จะไม่เดาเวอร์ชัน

นอกจาก lockfile ยังอ่านหลักฐานใน `vendor/` และ `dist/` (FreeRTOS, mbed TLS, lwIP, cJSON, littlefs, ThreadX/FileX/LevelX/USBX,
TraceRecorder, MQTT-C, jQuery, CMSIS-Pack `*.pdsc`), Git submodule และเวอร์ชันที่ระบุแน่นอนใน `vcpkg.json` / `conanfile.txt`

## ติดตั้ง

```powershell
# Windows (PowerShell)
.\install.ps1                                     # build release แล้วติดตั้งลง %USERPROFILE%\.cargo\bin
.\install.ps1 -Offline                            # ใช้ Cargo cache ในเครื่อง ไม่ออกเน็ต
.\install.ps1 -Prebuilt .\reddog.exe -AddToPath   # เครื่องปิดที่ไม่มี Rust/Cargo
.\uninstall.ps1                                   # ถอนการติดตั้ง (-Purge ลบ cache ด้วย)
```

```bash
# Linux / macOS (POSIX sh)
./install.sh                       # build release แล้วติดตั้งลง ~/.cargo/bin (หรือ ~/.local/bin)
./install.sh --offline             # build แบบออฟไลน์
./install.sh --prebuilt ./reddog   # เครื่องปิดที่ไม่มี Rust/Cargo
./uninstall.sh                     # ถอนการติดตั้ง (--purge ลบ cache ด้วย)
```

## ตัวอย่างการใช้งาน

### Source code และ supply chain

```bash
reddog scan -m code -p . --fail-on high
reddog scan -m code -p . --fail-on-kev --fail-on critical    # ห้าม CVE ที่ถูกโจมตีจริงเข้า main
reddog scan -m code -p . --offline --only sbom               # ทำ SBOM อย่างเดียว ไม่ออกเน็ต
```

### Container image

```bash
# ดึงจาก registry แบบ anonymous — อ่าน manifest/layer เท่านั้น ไม่รันอะไรจาก image
reddog scan -m code --image registry.corp.local/team/api:1.4.2 --sbom-format spdx-json

# image ที่ต้อง login หรือเครื่องปิด: export ด้วย docker save แล้วสแกนไฟล์
docker save team/api:1.4.2 -o api.tar
reddog scan -m code --image-archive api.tar --offline --intel-dir ./offline-intel
```

### เครื่องและเครือข่าย

```bash
reddog scan -m host -t 192.168.10.20 -t 10.0.5.0/28 --authorized
reddog scan -m host --ssh admin@192.168.10.20 --ssh-trivy --authorized   # credentialed audit
reddog scan -m all -p . -t app.corp.local --authorized --ports top
```

### ดูผลและติดตามการแก้ไข

```bash
reddog findings --report reddog-reports/<id>/reddog-report.json --min-severity high
reddog findings --report reddog-reports/<id>/reddog-report.json --priority now   # ต้องแก้รอบนี้
reddog diff --base old/reddog-report.json --head new/reddog-report.json    # new / fixed
```

ทุกรายการมี **triage** ในตัวรายงาน: `priority` (`now` / `soon` / `track`), `reasons` (CISA KEV, EPSS, secret หลุด)
และ `duplicate_of` เมื่อ CVE เดียวกันถูกพบจากหลาย scanner (เช่น `deps` กับ `image`) — รายการซ้ำยังถูกเก็บไว้
เพื่อให้ fingerprint/baseline/suppression คงที่ แต่ไม่ถูกนับในหน้ารายการหลักและ top issues
`findings` ซ่อนรายการซ้ำเป็นค่าเริ่มต้น ใช้ `--include-duplicates` เมื่อต้องการเห็นทั้งหมด

### Exit codes

| code | ความหมาย |
|---|---|
| 0 | สำเร็จ |
| 1 | error (input ผิด, config ผิด, …) |
| 2 | มี finding ที่ active ≥ `--fail-on` หรืออยู่ใน CISA KEV (`--fail-on-kev`) |
| 3 | มี scanner ล้มเหลว (เมื่อใช้ `--strict`) |

## หน้าเว็บ

เปิด `web/index.html` แล้วเลือก `reddog-report.json` หลายไฟล์เพื่อดูภาพรวม รายงานอยู่ในเบราว์เซอร์และล้างได้จากหน้าเว็บ ระบบใช้ผลล่าสุดต่อขอบเขตและโหมด หากรายงานใช้ path แบบสัมพัทธ์ เช่น `.` ให้ระบุชื่อโปรเจกต์ตอนนำเข้าเพื่อรวมประวัติของโปรเจกต์เดียวกัน

กดชื่อขอบเขตเพื่อดูผลและสถานะเครื่องมือตรวจ รายงานใหม่มีผล CI gate ที่คำนวณตอนสแกน ส่วนรายงานเก่าที่ไม่มีข้อมูลนี้ยังเปิดดูผลเดิมได้

**สแกนโค้ดจากหน้าเว็บ** — `reddog console --path . --authorized` แล้วเปิด URL ที่แสดงในเทอร์มินัล กดสแกนได้เลย
หน้าเว็บใช้ตัวสแกนโค้ดแบบออฟไลน์กับโฟลเดอร์ใน `--path` บันทึกรายงานลง `reddog-reports/` หยุดด้วย Ctrl+C

**เปิดรายงานที่มีอยู่** — เปิด [web/index.html](web/index.html) แล้วเลือกไฟล์ `reddog-report.json`
อ่านไฟล์บนเครื่องและใช้ได้แบบออฟไลน์ ค้นหาด้วย CVE หรือชื่อไฟล์ กรองตามความรุนแรงและสถานะ กดดูรายละเอียดและวิธีแก้ได้

## ข้อมูลภายนอกและโหมดออฟไลน์

| ดึงอะไร | จากไหน | ใช้ทำอะไร |
|---|---|---|
| advisory (JSON) | OSV.dev | จับคู่ CVE กับ package |
| KEV feed (JSON, cache 24 ชม.) | CISA | finding ที่ CVE ถูกโจมตีจริงขึ้น `[KEV]` และอย่างน้อย high |
| EPSS (JSON) | FIRST | โอกาสถูกโจมตีใน 30 วัน ใช้จัดลำดับ |

- HTTPS ตรวจ certificate เต็ม (webpki roots + `REDDOG_CA_BUNDLE` สำหรับ CA องค์กร), รองรับ `HTTPS_PROXY` / `NO_PROXY`
  และชี้ mirror ภายในได้ทั้ง `osv_url`, `kev_url`, `epss_url`
- `--offline` / `offline = true` ไม่ออกเน็ตเลย:
  - อ่านฐานข้อมูลจาก `--intel-dir` / `intel_dir` / `REDDOG_INTEL_DIR` (`kev.json`, `epss.json` / `epss.csv`, `osv/`) อัตโนมัติ
    ถ้าไม่มีฐาน OSV ในเครื่อง `deps` จะ skip
  - engine ภายนอกถูกบังคับโหมดออฟไลน์ (`trivy --offline-scan --skip-db-update --skip-java-db-update`, `nuclei -no-interactsh`,
    `nmap` ตัด `vulners`, `semgrep` รับเฉพาะ rule path บนเครื่อง) และ Docker ถูกสั่ง `--pull=never` จึงไม่ดึง image จากเน็ต
- engine ภายนอก (Semgrep, Trivy, Gitleaks, nmap, Nuclei) **รันเป็นค่าเริ่มต้น** ใช้ไบนารีในเครื่องก่อน ไม่มีจึงใช้ Docker image ที่ pin เวอร์ชัน (`--cap-drop ALL`, mount แบบ read-only)
  ถ้าต้องการเฉพาะ scanner ที่เขียนด้วย Rust ล้วน ใช้ `--no-external` หรือ `external = false` ใน `reddog.toml`
  (`--with-external` ยังใช้ได้ เพื่อบังคับเปิดเมื่อ config ปิดไว้)

เตรียม **Offline Intel Bundle** จากเครื่องที่มีเน็ต แล้วนำไปใช้ในเครื่องปิด:

```bash
reddog intel sync --path . --out ./offline-intel
reddog intel sync --sbom reddog-reports/<id>/sbom-src-app.cdx.json --out ./offline-intel
reddog intel status --intel-dir ./offline-intel
reddog scan -m code -p . --offline --intel-dir ./offline-intel
```

## Policy (`reddog.toml`)

ดูตัวอย่างที่ [`reddog.example.toml`](reddog.example.toml)

- **suppression พร้อมเหตุผลและวันหมดอายุ** (match ด้วย fingerprint / rule_id / location prefix) หมดอายุแล้วกลับมานับและเตือน
- **baseline** (`--baseline report.json`) finding เดิมไม่นับใน gate เห็นแค่ของใหม่
- **`allowed_networks`** จำกัดขอบเขต target (หรือ env `REDDOG_ALLOWED_NETWORKS`)
- **license policy** (`[license]` deny / allow / min_severity) เช่น ตรวจ GPL / AGPL / SSPL ตามนโยบายองค์กร
- **image mirror** สำหรับ registry ภายใน

## ใช้กับ AI agent และ CI

reddog ออกแบบให้ agent เรียกผ่าน shell ได้ตรง ๆ:

- `--json` พิมพ์สรุปบน **stdout** (progress ไป stderr) และไม่มี prompt เมื่อไม่ใช่ TTY
- `reddog findings --json`, `reddog diff`, `reddog doctor --json`, `reddog scanners --json`
- exit code คงที่ใช้ตัดสินใจต่อได้

Guardrail ที่บังคับในโค้ด ไม่ได้พึ่งคำสั่งใน prompt:

- host scan ต้องมี `--authorized` ทุกครั้ง
- target ถูก validate (IP / CIDR / hostname เท่านั้น กัน option injection เข้า nmap / ssh) และจำกัดจำนวน host (`--max-hosts`)
- `allowed_networks` จำกัดขอบเขตเมื่อให้ agent รันเอง
- secret ในรายงานถูก mask เสมอ (`AKIA…[20 chars]`), gitleaks รันด้วย `--redact`
- container รันด้วย `--cap-drop ALL --security-opt no-new-privileges` และ mount source แบบ read-only

ตัวอย่าง GitHub Actions:

```yaml
- run: cargo install --git <repo-url> reddog
- run: reddog scan -m code -p . --fail-on high --fail-on-kev -f sarif,html -o out
- uses: github/codeql-action/upload-sarif@<commit-sha>   # pin actions to a commit SHA
  if: always()
  with: { sarif_file: out }
```

## เทียบกับ Black Duck

### รันชุดทดสอบจากประกาศสาธารณะ

```powershell
powershell -NoProfile -File ./scripts/compare-public-advisories.ps1 -Reddog ./target/debug/reddog.exe
```

สคริปต์ดาวน์โหลด JAR รุ่นที่ระบุของ Log4j, Jetty และ Commons FileUpload จาก Maven Central ตรวจ SHA-256 แล้วให้ reddog อ่าน metadata ในไฟล์และเทียบ CVE ที่ประกาศไว้ ผลแต่ละเวอร์ชันและแหล่งอ้างอิงอยู่ใน `comparison.json` การทดสอบนี้ใช้ OSV ออนไลน์และวัดเฉพาะ CVE ที่ระบุในชุดทดสอบ

ข้อมูลฝั่ง Black Duck อ้างอิงจากความสามารถที่เปิดเผยทั่วไป ควรตรวจกับเวอร์ชัน/สัญญาที่ใช้จริง

| ความสามารถ | reddog | Black Duck | หมายเหตุ |
|---|---|---|---|
| CVE ของ dependency | ✅ `deps` + OSV | ✅ | Black Duck มีฐาน BDSA ของตัวเอง; OSV รวม GHSA / PyPA / RustSec / Go / NVD alias |
| จัดลำดับตามการโจมตีจริง | ✅ KEV + EPSS, `--fail-on-kev` | ✅ | |
| Container image | ✅ `image` (Debian / Ubuntu / Alpine + lockfile ใน image) | ✅ | RPM distro ยังไม่รองรับ — ใช้ `trivy-image` (third-party) |
| License compliance + policy | ✅ `license` + `[license]` | ✅ | Black Duck มี legal report และ obligation tracking ละเอียดกว่า |
| SBOM CycloneDX / SPDX | ✅ ส่งออกและอ่านได้ทั้งสองแบบ | ✅ | `compare-sbom` ใช้ SBOM ที่ Black Duck export เป็นฝั่งอ้างอิงได้ |
| Policy, ข้อยกเว้นมีวันหมดอายุ, baseline | ✅ `reddog.toml`, `--baseline` | ✅ | Black Duck มี approval workflow บน UI |
| CI gate | ✅ exit code, SARIF และ gate ที่บันทึกในรายงาน | ✅ | หน้าเว็บแสดงขอบเขตที่ไม่ผ่าน gate พร้อมเกณฑ์ที่ใช้ |
| SAST | ⚠️ rule pack + taint ภายในไฟล์ (Semgrep third-party) | ➕ Coverity (ขายแยก) | ยังไม่ตาม flow ข้ามฟังก์ชัน / ข้ามไฟล์ |
| Secrets (รวม git history) | ✅ | ⚠️ จำกัด | |
| IaC / Dockerfile / k8s | ✅ | ⚠️ จำกัด | |
| สแกนเครื่อง / network / TLS / web | ✅ host mode + `network` (interface/route ของเครื่องที่รัน) | ❌ | นอกขอบเขต Black Duck |
| AI agent (`--json` CLI) + guardrail | ✅ | ❌ | |
| ไม่ต้องรันโค้ด scanner ของบุคคลที่สาม | ✅ ค่าเริ่มต้น | ❌ agent ของผู้ขาย | |
| Snippet scanning | ❌ | ✅ | ต้องใช้ knowledge base ขนาดใหญ่ |
| Binary analysis | ⚠️ metadata ที่ฝังในไฟล์ (Go, cargo-auditable, JAR, .NET) | ✅ | ไม่มี signature matching สำหรับ C/C++ |
| Dashboard กลาง / RBAC | ⚠️ หน้าเว็บ portfolio จากไฟล์รายงาน (ไม่ต้องติดตั้ง แต่ไม่มี RBAC หรือเซิร์ฟเวอร์กลาง) | ✅ Hub + RBAC | |
| เทียบ SBOM / ไลเซนส์ / advisory กับรายงาน Black Duck | ✅ `compare-sbom --candidate-report` ต่อ PURL | ➖ ใช้ UI/รายงานแยก | ใช้ SBOM และรายงาน JSON จาก Black Duck เป็นฝั่งอ้างอิง |
| ค่าใช้จ่าย | ฟรี | License เชิงพาณิชย์ | |

### วัดความครอบคลุมของ SBOM

ใช้ซอร์ส commit เดียวกันและขอบเขต dependency เดียวกัน ส่งออก SBOM จาก Black Duck (CycloneDX หรือ SPDX 2.x JSON) แล้วเทียบแบบออฟไลน์:

```bash
reddog scan -m code -p . --offline --only sbom
reddog compare-sbom --reference blackduck.cdx.json --candidate reddog-reports/<scan-id>/sbom-src-0-reddog.cdx.json
```

- `reference_coverage` — สัดส่วน PURL แบบระบุเวอร์ชันของฝั่งอ้างอิงที่พบทั้งสองฝั่ง (0–1 หรือ `null` ถ้าฝั่งอ้างอิงไม่มี PURL) ตัด qualifier และ subpath ก่อนเทียบ
- `normalized_matches` — คู่ชื่อและเวอร์ชันหลังปรับรูปแบบ (เช่น `FreeRTOS-Kernel` กับ `FreeRTOS`) นับแยกจาก `matched`
- `name_version_candidates` — รายการอ้างอิงที่ไม่มี PURL แต่มีคู่ให้ตรวจทาน

สำหรับแพ็กเกจที่ PURL ตรงกัน `license_comparison` แสดงป้ายไลเซนส์ที่ระบุไว้ในแต่ละไฟล์ และบอกเมื่อข้อมูลขาด ค่านี้ใช้ตรวจชื่อและ expression ที่รายงาน ส่วนข้อผูกพันตามไลเซนส์ยังต้องประเมินจากการใช้งานจริง

หาก Black Duck ส่งออก CycloneDX ที่มี `vulnerabilities` ให้ใช้ SBOM และ JSON report ของ reddog จากรอบสแกนเดียวกัน

```bash
reddog scan -m code -p . --only deps,sbom
reddog compare-sbom --reference blackduck.cdx.json --candidate reddog-reports/<scan-id>/sbom-src-0-reddog.cdx.json --candidate-report reddog-reports/<scan-id>/reddog-report.json
```

`advisory_comparison` เทียบรหัสช่องโหว่ต่อ PURL โดยใช้รหัส advisory และ CVE ที่ reddog พบ ค่า `null` หมายถึงมีข้อมูลช่องโหว่ไม่ครบสองฝั่ง ดูสถานะการสแกน `deps` และจำนวนรายการที่ผูกกับแพ็กเกจไม่ได้ใน `advisory_inputs` รหัสที่อยู่ฝั่งเดียวอาจเป็นรหัสคนละแบบของช่องโหว่เดียวกัน จึงต้องตรวจ alias ประกอบ

ผลจากซอร์สในเครื่อง (ก่อน → หลังปรับ inventory):

| ชุดซอร์ส | PURL ตรงกัน | ชื่อและเวอร์ชันหลังปรับรูปแบบ |
|---|---:|---:|
| X-CUBE-ST67W61 | 0 → 2 จาก 2 | 0 → 5 |
| STM32CubeC0 | 0 → 1 จาก 6 | 1 → 2 |

STM32CubeC0 มี commit ของ submodule ใน Git แต่ยังไม่มีไฟล์ checkout ให้ตรวจเวอร์ชันจาก header

## ข้อจำกัด

- **`sast`** — rule แบบบรรทัด (regex) + taint ภายในไฟล์ด้วย heuristic lexer (ไม่ใช่ parser เต็ม) ตามตัวแปรใน scope ของฟังก์ชัน
  ไม่ตามข้ามฟังก์ชัน / ข้ามไฟล์ และไม่เข้าใจ alias; ข้ามบรรทัดด้วย comment `reddog:ignore`
- **`image`** — รองรับ dpkg (รวม distroless `status.d`) และ apk; ยังไม่รองรับ RPM, layer แบบ zstd และ image ที่ต้อง login
  (ใช้ `docker save` + `--image-archive` แทน) advisory ของ Debian/Ubuntu ใน OSV รวมรายการที่ distro ยังไม่ออก fix จึงมี finding มาก;
  `--offline` เทียบเวอร์ชัน dpkg/apk ด้วยตัวเปรียบเทียบทั่วไป อาจคลาดเคลื่อนกับ epoch / `~`
- **`binaries`** — อ่านเฉพาะ metadata ที่ฝังในไฟล์ (Go ≥ 1.18, Rust ที่ build ด้วย cargo-auditable, JAR ที่มี pom.properties / MANIFEST, `.deps.json`)
  และข้ามไฟล์ที่ `.gitignore` ไว้ (เช่น `target/`, `dist/`) เว้นแต่ใช้ `--include-ignored`
- **`deps`** — ส่งเฉพาะ ecosystem ที่ OSV รองรับเมื่อออนไลน์ ใช้ inventory ทั้งหมดเมื่อใช้ฐาน OSV ในเครื่อง และต้องมีเวอร์ชันแน่นอน
- **`license`** — ใช้ LICENSE, SPDX header และข้อมูล license จาก inventory ในเครื่อง
- **legacy TLS probe** — ส่ง ClientHello ดิบแล้วอ่าน ServerHello แรก ยืนยันว่าเซิร์ฟเวอร์ "ยอม" protocol/cipher แต่ไม่ได้ handshake จนจบ
- **`udp`** — probe เฉพาะบริการที่รู้จัก (53, 123, 161, 1900, 11211) รายงานเฉพาะบริการที่ตอบกลับ ไม่ใช่ port scan ทั่วไป
  (filtered กับ closed แยกไม่ออก); `nmap` ใช้ TCP connect `-sT`
- **`ssh-audit`** — รองรับเฉพาะ Linux/POSIX; การตรวจที่ต้องใช้ root จะข้ามถ้าไม่มี passwordless sudo
- CVE จาก nmap/vulners (third-party) จับคู่จากเวอร์ชัน อาจ false positive ถ้า distro backport patch

## พัฒนา

```bash
cargo fmt && cargo clippy --all-targets && cargo test   # ต้องไม่มี warning
cargo build --release                                   # target/release/reddog(.exe)
```

| path | หน้าที่ |
|---|---|
| `src/engine.rs` | จุดเข้าเดียวของการสแกน: validation, guardrail, enrichment, gate |
| `src/scanners/{code,host}/` | scanner ละ module — parser/rule เป็น pure function พร้อม test |
| `src/intel/` | HTTPS client, OSV, registry, CVSS v3, KEV/EPSS (ดึงข้อมูลเท่านั้น) |
| `src/report/` | JSON / SARIF / HTML |
| `src/runner.rs` | รัน engine ภายนอกแบบ native หรือ Docker พร้อม timeout |

กติกาสำหรับผู้พัฒนาและ AI agent อยู่ใน [CLAUDE.md](CLAUDE.md)
