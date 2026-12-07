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
| `license` | code | LICENSE/COPYING, SPDX header, license ใน lockfile เทียบกับ policy เขียน `license-obligations.json` (ข้อผูกพันต่อ component) และ `THIRD-PARTY-NOTICES.md` | ✅ |
| `sbom` | code | CycloneDX 1.6 / SPDX 2.3 พร้อม purl | ✅ |
| `image` | code | ดึง image แบบ anonymous (ตรวจ sha256 ทุก layer) หรืออ่าน `docker save` / OCI archive → dpkg / apk + lockfile ใน image → OSV | ✅ เมื่อให้ `--image` / `--image-archive` |
| `binaries` | code | Go buildinfo, cargo-auditable, JAR/WAR/EAR (pom.properties, JAR ซ้อน), .NET `*.deps.json` → OSV | ✅ |
| `component-risk` | code | operational risk: component ที่ไม่มี release ใหม่เกิน 2 ปี หรือเวอร์ชันที่ใช้เก่าเกิน 3 ปีและตามหลังรุ่นล่าสุด (ข้อมูล release จาก deps.dev) เขียน `component-risk.json` | ✅ (ออนไลน์เท่านั้น ข้ามเมื่อ `--offline`) |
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
`gradle.lockfile`, `packages.lock.json` (NuGet) — manifest ที่มีแต่ช่วงเวอร์ชัน (`package.json`) จะไม่เดาเวอร์ชัน

**Manifest ที่ไม่มี lockfile:** `pom.xml`, `build.gradle`, `build.gradle.kts` จะถูกอ่านเฉพาะเมื่อโฟลเดอร์เดียวกันไม่มี lockfile และเอาเฉพาะเวอร์ชันที่ระบุแน่นอน (รวม `${property}` / `$var` ที่ resolve เป็นค่าคงที่ได้) ช่วงเวอร์ชัน, `1.+`, `-SNAPSHOT` และเวอร์ชันที่สืบทอดจาก parent/BOM จะถูกข้าม ไม่รวม transitive dependency เพราะต้องให้ build tool resolve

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

รายงานยังมี `upgrades` (และตาราง "Upgrade plan" ในหน้า HTML): หนึ่งรายการต่อ component ที่มีช่องโหว่ บอกเวอร์ชัน
ต่ำสุดที่แก้ advisory ทุกตัวที่มี fix (`recommended`), advisory ที่แก้ได้ (`resolves`) และที่ยังไม่มี fix (`unresolved`)
เวอร์ชันที่แนะนำจะถูกเช็กกับ OSV อีกรอบ (ฐานในเครื่องเมื่อใช้ `--offline`) ถ้ายังโดน advisory อื่นจะขยับไปเวอร์ชันที่แก้ต่อ
สูงสุด 3 รอบ ผลอยู่ใน `verified` และ `recommended_advisories`
โฟลเดอร์รายงานมี `license-obligations.json`, `THIRD-PARTY-NOTICES.md` (จาก `license`) และ `component-risk.json` (จาก `component-risk`)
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

ภาพรวมแสดง component ที่ควรอัปเกรด (เรียง KEV และความรุนแรงก่อน) และ component ที่มีข้อผูกพันไลเซนส์ต้องตรวจ
(forbidden / restricted / reciprocal / ไม่ทราบไลเซนส์) รวมทุกขอบเขต หน้ารายละเอียดของแต่ละขอบเขตมีตาราง "แผนอัปเกรด"
จาก `upgrades` และ "ข้อผูกพันไลเซนส์" จาก `license_obligations` ในรายงาน JSON รายงานจากรุ่นก่อนหน้าที่ไม่มีสองส่วนนี้จะไม่แสดงตาราง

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

### แก้ dependency อัตโนมัติ (`reddog fix`)

```bash
reddog fix --report reddog-reports/<id>/reddog-report.json --path . --dry-run   # ดูก่อน
reddog fix --report reddog-reports/<id>/reddog-report.json --path . --only-verified
```

`fix` ใช้ `upgrades` ในรายงาน:

- **แก้ไฟล์ให้เลย:** `requirements*.txt` (`name==ver` รวม extras/marker), `pom.xml` (`<version>` หรือ property ที่อ้างถึง),
  `build.gradle(.kts)` (`"g:a:ver"` หรือตัวแปร `$var`)
- **บอกคำสั่งให้รัน:** ecosystem ที่ต้องให้ package manager สร้าง lockfile ใหม่ เช่น `npm install x@v`, `cargo update -p x --precise v`,
  `go get x@vX`, `poetry add`, `composer require` โดย reddog ไม่รันคำสั่งเหล่านี้เอง
- `--only-verified` ข้ามเวอร์ชันที่เช็กแล้วยังโดน advisory, `--json` ได้ผลเป็น JSON
- path ในรายงานต้องเป็น path สัมพัทธ์ภายใน `--path` เท่านั้น และชื่อแพ็กเกจในคำสั่งที่แนะนำต้องเป็นตัวอักษรที่ปลอดภัยต่อ shell

Workflow `.github/workflows/reddog-autofix.yml` รันทุกคืน (และกดรันเองได้): สแกน `deps`/`binaries` → `reddog fix --only-verified`
→ ถ้ามีไฟล์เปลี่ยน จะเปิด PR `reddog/autofix-<วันที่>` พร้อมรายการ advisory ที่แก้และคำสั่ง lockfile ที่ต้องรันเอง
**ไม่ merge เอง** และไม่เปิดซ้ำถ้ายังมี PR autofix ค้างอยู่ ต้องเปิด Settings → Actions → General →
"Allow GitHub Actions to create and approve pull requests" และ PR ที่เปิดด้วย `GITHUB_TOKEN` จะไม่ trigger CI;
ใส่ fine-grained token (contents + pull-requests write) เป็น secret `REDDOG_AUTOFIX_TOKEN` ถ้าต้องการให้ CI รันบน PR เหล่านั้น

## วัดความแม่นยำของ scanner

`reddog bench` เป็น regression gate ของ `sast` และ `secrets` บนชุดตัวอย่างสังเคราะห์ที่ระบุคำตอบไว้ใน [bench/example.toml](bench/example.toml)

### รันซ้ำให้ได้ผลเดิม

รันจาก root ของ repo ด้วยคำสั่งเดียวกับที่ CI ใช้บน Linux และ Windows (Git Bash) ตัว benchmark ใช้ค่าเริ่มต้นของ RedDog โดยข้ามการโหลด `reddog.toml` อัตโนมัติ หากระบุ `--config` ให้ใช้ไฟล์ที่ไม่มี `[[suppress]]`

```bash
mkdir -p target/bench-evidence
cargo run --locked -- bench \
  --json --min-recall 1 --min-precision 1 > target/bench-evidence/bench.json
echo "exit code: $?"
```

ตัด `--json` และ `> …` ออกเพื่อดูเป็นตาราง และใช้ `--manifest <file>` เพื่อรันชุดทดสอบอื่น `--locked` ใช้ dependency ตาม `Cargo.lock` ตัว benchmark สแกนแบบออฟไลน์ ใช้ scanner ในตัว และไม่ใช้ Docker (การ build ครั้งแรกอาจต้องดาวน์โหลด crate) เมื่อเทียบผลข้ามเครื่องควรบันทึก commit, สถานะ working tree และระบบปฏิบัติการไว้ด้วย

CI รันบน Ubuntu และ Windows แล้วเก็บ `bench.json` และ `exit-code.txt` เป็น artifact `reddog-bench-<os>-<attempt>`

### นับผลอย่างไร

- คิดคะแนนระดับ finding จากผลดิบของ engine รายการที่มีเครื่องหมายสถานะ (suppressed, baseline) หรือถูกระบุว่าซ้ำ (`duplicate_of`) ยังถูกนับ
- engine ยุบรายการที่ fingerprint เหมือนกันก่อนส่งให้ bench และ fingerprint ไม่รวมเลขบรรทัด ส่วนบรรทัดที่มี `reddog:ignore` ซึ่ง `sast` ข้าม จะไม่มี finding ให้นับ
- label หนึ่งจับคู่ finding ได้หนึ่งรายการ โดยจับคู่ให้ได้จำนวนมากที่สุดและไม่ขึ้นกับลำดับ finding ที่เหลือคือ FP และ label ที่เหลือคือ FN
- `recall = TP / (TP + FN)`, `precision = TP / (TP + FP)`, `F1 = 2TP / (2TP + FP + FN)` ค่ารวมคำนวณจากผลรวม TP / FP / FN ของทุก fixture ไม่ใช่ค่าเฉลี่ยของแต่ละชุด
- ตัวหารเป็นศูนย์ถือว่าค่านั้นไม่นิยาม: JSON เป็น `null` ตารางเป็น `N/A` และถ้าตั้งเกณฑ์กับค่าที่ไม่นิยามจะถือว่าไม่ผ่าน
- ใน JSON จำนวน FN รวมอยู่ที่ `aggregate.missed`

### Exit code ของ `bench`

| code | ความหมาย |
|---|---|
| 0 | ผลสมบูรณ์และผ่านเกณฑ์ที่ระบุ (ถ้าไม่ส่ง `--min-recall` / `--min-precision` จะไม่มีเกณฑ์คะแนน) |
| 1 | วัดผลไม่ได้ เช่น config หรือ manifest ผิด หรือ scanner ทำงานไม่ครบ ไม่มีคะแนนรวมให้ใช้ |
| 2 | ผลสมบูรณ์แต่ต่ำกว่าเกณฑ์ (เกณฑ์เป็นสัดส่วน 0–1) |

argument ที่ผิดรูปแบบ (flag ที่ไม่รู้จัก หรือเกณฑ์นอกช่วง 0–1) ถูกปฏิเสธตั้งแต่ตอนอ่าน command line และได้ exit code 2 เช่นกัน แยกจากการไม่ผ่านเกณฑ์ได้จาก stdout ที่ว่างและข้อความ error บน stderr

scanner ทุกตัวที่ fixture ระบุต้องรันหนึ่งครั้งและมีสถานะ `completed` ถ้าขาด ถูกข้าม สำเร็จบางส่วน ล้มเหลว หรือถูกปิดด้วย `skip` ใน config จะได้ exit code 1 ไม่นับเป็นผลที่สะอาด

### เขียน manifest

- ทุก fixture ต้องมีชื่อไม่ซ้ำ, `path` เป็นโฟลเดอร์แบบ relative ที่อยู่ใต้โฟลเดอร์ของ manifest และระบุ `scanners` อย่างน้อยหนึ่งตัว (รับเฉพาะ code scanner ในตัว)
- แต่ละ label ต้องมี `rule_id` หรือ `cve` ส่วน `severity`, `path` และ `line` (เริ่มที่ 1) ใช้จำกัดให้แคบลง และห้ามมี label ซ้ำกันทุกช่อง
- `path` ของ label คือ path เต็มนับจาก root ของ fixture เขียนด้วย `/` ต้องตรงกันทั้งหมด (`app.js` ไม่ตรงกับ `backup/app.js`) และห้ามออกนอก fixture
- ตัวอย่างที่ต้องสะอาดให้เขียน `expect = []` finding ใด ๆ ในชุดนั้นนับเป็น FP และชุดที่สะอาดจริงจะได้ recall / precision / F1 เป็น `N/A`
- เขียน label จากการอ่านโค้ดก่อนสแกน ไม่ปรับ label หรือ suppress ตามผลของ scanner

### ขอบเขตของผลวัด

คะแนนบอกเพียงว่า scanner ยังทำงานตรงกับชุดตัวอย่างนี้ ไม่ใช่อัตรา false positive ของทั้งโปรแกรม ไม่ใช่ความแม่นยำบนโค้ดจริงหรือชุดมาตรฐานสาธารณะ และไม่ใช่การรับรองระดับองค์กร ไม่ครอบคลุม dependency, host หรือ network scanner

### ชุดวัดคุณภาพการตรวจจับ (corpus)

[bench/corpus.toml](bench/corpus.toml) วัด `sast` และ `secrets` แยกตามภาษาและชนิดช่องโหว่ ภาษาละสองชุด คือ `<lang>-vulnerable` ซึ่งมีช่องโหว่ที่ระบุ label ไว้ และ `<lang>-safe` ซึ่งเป็นโค้ดทำงานเดียวกันที่เขียนอย่างปลอดภัย (`expect = []`) ครอบคลุม JS, Python, Java, Go, PHP และ C# ในกลุ่ม SQLi, command injection, path traversal, SSRF, XSS, eval, open redirect และ deserialization เท่าที่ภาษานั้นมี ส่วน secrets มีทั้ง token รูปแบบเฉพาะของผู้ให้บริการและตัวอย่างที่ต้องไม่แจ้ง (อ้าง env, placeholder, ไฟล์ example)

```bash
cargo run --locked -- bench --manifest bench/corpus.toml
```

ตารางแสดงผลรายชุดและผลแยกตาม `rule_id` (JSON อยู่ที่ `classes`) เพื่อไม่ให้กลุ่มที่ทำได้ดีบังกลุ่มที่อ่อน ผลบน commit นี้คือ TP 51 / FP 0 / FN 0 (ก่อนปรับ scanner: recall 80.4%, precision 48.2%) ชุดนี้ไม่ใช่ CI gate เพราะโค้ดสังเคราะห์สั้นและตรงไปตรงมากว่าโค้ดจริง คะแนนเต็มบนชุดนี้ไม่ได้แปลว่าจะได้ผลเท่ากันบนโค้ดจริง

ข้อจำกัดที่รู้แล้วของ taint analyzer ซึ่งเป็นการวิเคราะห์ทีละบรรทัดแบบ heuristic:

- ไม่ติดตามข้ามฟังก์ชันหรือข้ามไฟล์
- การตรวจ path แบบ `if (!p.startsWith(root))` (รวม `strings.HasPrefix` และ `str_starts_with`) นับเป็นตัวกันเมื่อ path ถูก canonicalize ก่อน (`GetFullPath`, `getCanonicalPath`, `normalize`, `realpath`, `abspath`, `filepath.Clean`/`Abs`, `path.resolve`) และ branch ที่ตรวจไม่ผ่านต้องออกจาก handler (`return`/`throw`/`abort` …) ภายใน 3 statement ถัดไป ไม่ได้ตรวจว่า root ลงท้ายด้วยตัวคั่น path หรือไม่
- ค่าที่ได้จากการ lookup ในตารางหรือผลลัพธ์ของ sink ถือว่าไม่ปนเปื้อนแล้ว

## เทียบกับ Black Duck

### ตรวจ SCA และ SBOM แบบออฟไลน์

```bash
cargo test --locked --test sca_bench
```

ชุดทดสอบใช้ lockfile, advisory และ SBOM อ้างอิงที่เก็บใน `bench/sca/` โดยใช้ชื่อแพ็กเกจและรหัส advisory สมมติทั้งหมด ตัวทดสอบรัน RedDog ผ่าน CLI แล้วตรวจสองผลแยกกัน

- **SCA** ต้องรายงาน advisory หนึ่งครั้งสำหรับเวอร์ชัน 1.1.0 ที่อยู่ในช่วงได้รับผลกระทบ รวมรหัส GHSA และ CVE ที่อ้างถึงรายการเดียวกัน เวอร์ชันก่อนเริ่มช่วง เวอร์ชันที่แก้แล้ว และอีกแพ็กเกจหนึ่งต้องไม่มี finding
- **SBOM** ต้องได้ PURL ครบทั้ง 4 รายการใน CycloneDX และ SPDX ไม่มีรายการเกิน และ `compare-sbom --candidate-report` ต้องเชื่อม CVE ของผลสแกนกับ PURL ที่ถูกต้อง

ทั้งสองเทสต์รันใน CI ผ่าน `cargo test --locked` ผลนี้วัดความสม่ำเสมอของ scanner และตัวเปรียบเทียบกับข้อมูลจำลอง การเทียบ Black Duck ใช้ SBOM ที่ export จากซอร์สและขอบเขตเดียวกัน

### จับคู่ fork กับ upstream จากหลักฐาน

```bash
reddog compare-sbom --reference blackduck.cdx.json --candidate reddog.cdx.json \
  --identity-map bench/sbom/stm32cuben6-v1.4.1-identities.json
```

ไฟล์ตัวอย่างใช้กับ SBOM ของ STM32CubeN6 v1.4.1 จาก commit `80a3a665fccaf9a429343a7ab96a97c1b8a6467a` และจับคู่ LevelX, NetX Duo, Mbed TLS และ MCUboot กับ fork ของ ST ที่ RedDog พบ แต่ละ mapping ต้องระบุ `reference_purl`, `candidate_purl`, `source` และ `note` โดย PURL ทั้งสองต้องมีจริงใน SBOM ฝั่งที่ระบุและยังไม่ตรงกับอีกฝั่งแบบ PURL ตรง คู่ซ้ำหรือ PURL ที่หายไปทำให้คำสั่งแจ้งข้อผิดพลาด

ผลแสดงคู่จากไฟล์ mapping ใน `identity_matches` และรายการอ้างอิงที่ยังขาดคู่ใน `unresolved_reference_purls` คะแนน `reference_coverage` วัด PURL ตรงตามเดิม ความสัมพันธ์ fork/upstream ใช้ประกอบการตรวจและไม่ถูกนำไปนับรวมผลเปรียบเทียบ CVE หรือไลเซนส์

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
| แนะนำเวอร์ชันที่ควรอัปเกรด | ✅ `upgrades` ในรายงาน: เวอร์ชันต่ำสุดที่แก้ advisory ทุกตัวที่มี fix ต่อ component | ✅ short/long-term fix | เลือก fix ที่ใกล้ที่สุดของแต่ละ advisory แล้วเช็กเวอร์ชันที่แนะนำกับ OSV ซ้ำ ขยับต่อถ้ายังมีช่องโหว่ (`verified`) |
| Operational risk | ⚠️ `component-risk`: ไม่มี release ใหม่ / เวอร์ชันเก่าและตามหลัง | ✅ | ใช้ข้อมูล release จาก deps.dev ไม่มีข้อมูล commit activity |
| Dependency จาก manifest | ⚠️ `pom.xml` / Gradle ที่ระบุเวอร์ชันแน่นอน (direct เท่านั้น) | ✅ resolve ผ่าน build tool | ไม่รัน Maven/Gradle จึงไม่ได้ transitive dependency |
| Container image | ✅ `image` (Debian / Ubuntu / Alpine + lockfile ใน image) | ✅ | RPM distro ยังไม่รองรับ — ใช้ `trivy-image` (third-party) |
| License compliance + policy | ✅ `license` + `[license]`, `license-obligations.json`, `THIRD-PARTY-NOTICES.md` | ✅ | ข้อผูกพันสรุปตามตระกูล license เป็น checklist ให้ตรวจ ไม่ใช่คำปรึกษากฎหมาย Black Duck มี obligation tracking บน UI |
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
- **`image`** — รองรับ dpkg (รวม distroless `status.d`) และ apk; layer แบบ gzip และ zstd; ยังไม่รองรับ RPM และ image ที่ต้อง login
  (ใช้ `docker save` + `--image-archive` แทน) advisory ของ Debian/Ubuntu ใน OSV รวมรายการที่ distro ยังไม่ออก fix จึงมี finding มาก;
  `--offline` เทียบเวอร์ชัน dpkg/apk ด้วยตัวเปรียบเทียบทั่วไป อาจคลาดเคลื่อนกับ epoch / `~`
- **`binaries`** — อ่านเฉพาะ metadata ที่ฝังในไฟล์ (Go ≥ 1.18, Rust ที่ build ด้วย cargo-auditable, JAR ที่มี pom.properties / MANIFEST, `.deps.json`)
  และข้ามไฟล์ที่ `.gitignore` ไว้ (เช่น `target/`, `dist/`) เว้นแต่ใช้ `--include-ignored`
- **`deps`** — ส่งเฉพาะ ecosystem ที่ OSV รองรับเมื่อออนไลน์ ใช้ inventory ทั้งหมดเมื่อใช้ฐาน OSV ในเครื่อง และต้องมีเวอร์ชันแน่นอน
- **`license`** — ใช้ LICENSE, SPDX header และข้อมูล license จาก inventory ในเครื่อง; ข้อผูกพันใน `license-obligations.json`
  สรุปตามตระกูล license (OR เลือกตัวที่ผูกพันน้อยที่สุด) เป็น checklist ไม่ใช่คำปรึกษากฎหมาย และ `THIRD-PARTY-NOTICES.md` ไม่รวมตัวบท license เต็ม
- **manifest (`pom.xml`, Gradle)** — อ่านเฉพาะ dependency ตรงที่ระบุเวอร์ชันแน่นอน ไม่รัน Maven/Gradle จึงไม่ได้ transitive dependency,
  เวอร์ชันจาก parent POM / BOM / version catalog (`libs.*`) และ Gradle plugin
- **upgrade plan** — เลือก fix ที่ใกล้ที่สุดของแต่ละ advisory แล้วเอาตัวสูงสุด เช็กเวอร์ชันนั้นกับ OSV ซ้ำได้สูงสุด 3 รอบ (ไม่เช็กเมื่อ `--offline` แต่ไม่มีฐาน OSV ในเครื่อง)
  ไม่ได้ตรวจ breaking change และไม่รับประกันว่าเวอร์ชันนั้นมีอยู่จริงใน registry
- **`component-risk`** — ต้องออนไลน์ (deps.dev) ครอบคลุม npm, PyPI, Go, Maven, crates.io, NuGet; วัดจากวันที่ release เท่านั้น
  ไม่ได้ดู commit activity หรือจำนวนผู้ดูแล และข้ามเมื่อใช้ `--offline`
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
