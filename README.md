<p align="center">
  <img src="./assets/reddog.png" alt="มาสคอต reddog หมาแดงยิ้มกวนสไตล์การ์ตูนย้อนยุค" width="200">
</p>

<h1 align="center">reddog</h1>

<p align="center">
  เครื่องมือ Vulnerability Assessment ระดับองค์กร เขียนด้วย Rust<br>
  สแกน <b>เครื่อง/เครือข่าย</b> และ <b>source code / supply chain</b> ได้ในไบนารีเดียว ใช้ได้ทั้งในเครื่องปิด, CI และ AI agent
</p>

<p align="center">
  <a href="#เริ่มต้นใน-1-นาที">เริ่มต้น</a> ·
  <a href="#สแกนอะไรได้บ้าง">สแกนอะไรได้</a> ·
  <a href="#ใช้งานตามงาน">ใช้งาน</a> ·
  <a href="#ใช้กับ-ai-agent-และ-ci">AI agent &amp; CI</a> ·
  <a href="docs/blackduck.md">เทียบ Black Duck</a> ·
  <a href="docs/benchmarks.md">Benchmark</a>
</p>

---

## ทำไมต้อง reddog

- **ครบในตัวเดียว** — ฝั่งเครื่อง: port, TLS, web, UDP, SSH audit / ฝั่งโค้ด: secrets (รวม git history), SAST + taint, IaC, CVE ของ dependency, license, SBOM, container image, binary
- **scanner หลักเป็น Rust ในตัว** — ใช้ได้ทันที และรัน third-party engine (Semgrep, Trivy, Gitleaks, nmap, Nuclei) เสริมเป็นค่าเริ่มต้นเมื่อมีไบนารีหรือ Docker image ที่ pin เวอร์ชัน ปิดได้ด้วย `--no-external`
- **บอกว่าต้องแก้อะไรก่อน และแก้อย่างไร** — เติม KEV/EPSS ให้ทุก CVE, จัด priority `now` / `soon` / `track`, ยุบรายการซ้ำข้าม scanner, ทำแผนอัปเกรดที่เช็กกับ OSV ซ้ำ และ `reddog fix` แก้ manifest ให้
- **ใช้ในเครื่องปิดได้จริง** — `--offline` คือไม่ออกเน็ตเลย อ่านฐานข้อมูลจาก Offline Intel Bundle แทน
- **พร้อมสำหรับ CI และ AI agent** — `--json` บน stdout, exit code คงที่, SARIF 2.1.0 และ guardrail ที่บังคับในโค้ด ไม่ได้พึ่ง prompt

## เริ่มต้นใน 1 นาที

```bash
cargo install --path . --locked          # หรือใช้สคริปต์ใน "ติดตั้ง"
reddog doctor                            # ดูว่า scanner แต่ละตัวพร้อมรันหรือไม่

reddog scan -m code -p ./my-service --fail-on high       # สแกน source code
reddog scan -m host -t 192.168.10.20 --authorized        # สแกนเครื่อง (ต้องได้รับอนุญาต)
reddog scan -m network --offline                         # อ่านการตั้งค่าเครือข่ายของเครื่องนี้
reddog scan                                              # ไม่ใส่ --mode บน terminal จะมีเมนูให้เลือก
```

ผลอยู่ที่ `reddog-reports/<scan-id>/` เป็น **JSON / SARIF 2.1.0 / HTML** ทุก finding มี severity, fingerprint คงที่, วิธีแก้ และ KEV/EPSS

## ติดตั้ง

```bash
# Linux / macOS (POSIX sh)
./install.sh                       # build release แล้วติดตั้งลง ~/.cargo/bin (หรือ ~/.local/bin)
./install.sh --offline             # build แบบออฟไลน์
./install.sh --prebuilt ./reddog   # เครื่องปิดที่ไม่มี Rust/Cargo
./uninstall.sh                     # ถอนการติดตั้ง (--purge ลบ cache ด้วย)
```

```powershell
# Windows (PowerShell)
.\install.ps1                                     # build release แล้วติดตั้งลง %USERPROFILE%\.cargo\bin
.\install.ps1 -Offline                            # ใช้ Cargo cache ในเครื่อง ไม่ออกเน็ต
.\install.ps1 -Prebuilt .\reddog.exe -AddToPath   # เครื่องปิดที่ไม่มี Rust/Cargo
.\uninstall.ps1                                   # ถอนการติดตั้ง (-Purge ลบ cache ด้วย)
```

## สแกนอะไรได้บ้าง

| mode | ครอบคลุม |
|---|---|
| `code` | Secrets (working tree + **git history**), **SAST + taint**, **IaC**, **CVE ของ dependency** (lockfile → OSV), **license**, **SBOM** CycloneDX / SPDX, **container image** (registry หรือไฟล์ `docker save`), **binary SCA** (Go, Rust, JAR/WAR, .NET), operational risk ของ component |
| `host` | TCP ports + บริการเสี่ยง, บริการที่ไม่มี auth (Redis / Docker API / Elasticsearch / …), TLS certificate + **SSLv3 / TLS 1.0 / 1.1 / cipher อ่อน** (raw handshake), UDP probe, HTTP security headers / cookies / CORS / ไฟล์อ่อนไหว, audit ภายในเครื่องผ่าน SSH |
| `network` | interface, IP และ routing table ของเครื่องที่รัน reddog บันทึกเป็น `network-inventory.json` |
| `all` | code + host + network ร่วมกัน ต้องมีเป้าหมายสำหรับส่วน host และ `--authorized` |

<details>
<summary><b>รายชื่อ scanner ทั้งหมด</b> (เลือกด้วย <code>--only</code>, ดูสถานะด้วย <code>reddog scanners</code>)</summary>

| scanner | mode | ทำอะไร | ค่าเริ่มต้น |
|---|---|---|---|
| `secrets` | code | ค้น secret ใน working tree | ✅ |
| `git-history` | code | ค้น secret ในประวัติ git (`git log` แบบปิด pager / fsmonitor / external diff) | ✅ |
| `sast` | code | rule pack (JS/TS, Python, Go, Java, PHP, C#, Rust) + taint data-flow ภายในไฟล์ (JS/TS, Python, Java, Go, PHP, C#) | ✅ |
| `iac` | code | Dockerfile, docker-compose, Kubernetes | ✅ |
| `deps` | code | inventory จาก lockfile และซอร์ส → OSV | ✅ (ออนไลน์ หรือฐาน OSV ในเครื่อง) |
| `license` | code | LICENSE/COPYING, SPDX header, license ใน lockfile เทียบกับ policy เขียน `license-obligations.json` และ `THIRD-PARTY-NOTICES.md` | ✅ |
| `sbom` | code | CycloneDX 1.6 / SPDX 2.3 พร้อม purl | ✅ |
| `image` | code | ดึง image แบบ anonymous (ตรวจ sha256 ทุก layer) หรืออ่าน `docker save` / OCI archive → dpkg / apk / rpm (`rpmdb.sqlite` และ Berkeley DB) + lockfile ใน image → OSV | ✅ เมื่อให้ `--image` / `--image-archive` |
| `binaries` | code | Go buildinfo, cargo-auditable, JAR/WAR/EAR (pom.properties, JAR ซ้อน), .NET `*.deps.json` → OSV | ✅ |
| `component-risk` | code | component ที่ไม่มี release ใหม่เกิน 2 ปี หรือเวอร์ชันที่ใช้เก่าเกิน 3 ปีและตามหลังรุ่นล่าสุด (ข้อมูลจาก deps.dev) เขียน `component-risk.json` | ✅ (ออนไลน์เท่านั้น ข้ามเมื่อ `--offline`) |
| `ports` | host | TCP port + บริการเสี่ยง + probe บริการไม่มี auth | ✅ |
| `udp` | host | DNS open resolver/version, NTP monlist/mode 6, SNMP `public`, SSDP, memcached | ✅ |
| `tls` | host | certificate + protocol/cipher เก่า | ✅ |
| `web` | host | HSTS / CSP, redirect HTTP→HTTPS และ downgrade, cookie, CORS, ไฟล์อ่อนไหว | ✅ |
| `ssh-audit` | host | audit ภายในเครื่อง Linux ผ่าน OpenSSH (key auth) | ✅ เมื่อให้ `--ssh` |
| `network-inventory` | network | อ่านข้อมูลเครือข่ายบน Windows, Linux และ macOS ด้วยคำสั่งของระบบ | ✅ |
| `semgrep` | code | `semgrep` / `semgrep/semgrep:1.187.0` | third-party (default) |
| `trivy-fs`, `trivy-image` | code | `trivy` / `aquasec/trivy:0.76.2` | third-party (default) |
| `gitleaks` | code | `gitleaks` / `zricethezav/gitleaks:v8.30.1` | third-party (default) |
| `nmap` | host | `nmap` / `instrumentisto/nmap:7.98` | third-party (default) |
| `nuclei` | host | `nuclei` / `projectdiscovery/nuclei:v3.11.1` | third-party (default) |

</details>

**Lockfile ที่รองรับ:** `Cargo.lock`, `package-lock.json` / `npm-shrinkwrap.json` (v1–v3), `yarn.lock` (v1 / berry), `pnpm-lock.yaml`,
`requirements*.txt` (`==`), `poetry.lock`, `Pipfile.lock`, `uv.lock`, `go.mod`, `composer.lock`, `Gemfile.lock`,
`gradle.lockfile`, `packages.lock.json` (NuGet) — manifest ที่มีแต่ช่วงเวอร์ชัน (`package.json`) จะไม่เดาเวอร์ชัน

**Manifest ที่ไม่มี lockfile:** `pom.xml`, `build.gradle`, `build.gradle.kts` อ่านเฉพาะเมื่อโฟลเดอร์เดียวกันไม่มี lockfile และเอาเฉพาะเวอร์ชันที่ระบุแน่นอน
(รวม `${property}` / `$var` ที่ resolve เป็นค่าคงที่ได้) ช่วงเวอร์ชัน, `1.+`, `-SNAPSHOT` และเวอร์ชันที่สืบทอดจาก parent/BOM จะถูกข้าม ไม่รวม transitive dependency

**หลักฐานอื่น:** `vendor/` และ `dist/` (FreeRTOS, mbed TLS, lwIP, cJSON, littlefs, ThreadX/FileX/LevelX/USBX, TraceRecorder, MQTT-C, jQuery,
CMSIS-Pack `*.pdsc`), Git submodule และเวอร์ชันที่ระบุแน่นอนใน `vcpkg.json` / `conanfile.txt`

## ใช้งานตามงาน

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

รองรับ Debian, Ubuntu, Alpine, Wolfi/Chainguard และ RHEL/UBI 8–9+, Rocky, AlmaLinux (`rpmdb.sqlite` และ Berkeley DB `Packages`) เทียบเวอร์ชันตามกฎของ
dpkg / rpm / apk จริง (epoch, `~`, `-r`) ชื่อ release ไม่ได้เขียนตายตัว distro รุ่นใหม่จึงใช้ได้ทันที

### เครื่องและเครือข่าย

```bash
reddog scan -m host -t 192.168.10.20 -t 10.0.5.0/28 --authorized
reddog scan -m host --ssh admin@192.168.10.20 --ssh-trivy --authorized   # credentialed audit
reddog scan -m all -p . -t app.corp.local --authorized --ports top
```

### อ่านผลและจัดลำดับ

```bash
reddog findings --report reddog-reports/<id>/reddog-report.json --min-severity high
reddog findings --report reddog-reports/<id>/reddog-report.json --priority now   # ต้องแก้รอบนี้
reddog diff --base old/reddog-report.json --head new/reddog-report.json         # new / fixed
```

สิ่งที่อยู่ใน `reddog-report.json` นอกจากรายการ finding:

- **triage** — `priority` (`now` / `soon` / `track`), `reasons` (CISA KEV, EPSS, secret หลุด) และ `duplicate_of` เมื่อ CVE เดียวกันถูกพบจากหลาย scanner
  (เช่น `deps` กับ `image`) รายการซ้ำยังถูกเก็บไว้เพื่อให้ fingerprint/baseline/suppression คงที่ แต่ไม่นับในรายการหลักและ top issues
  `findings` ซ่อนรายการซ้ำเป็นค่าเริ่มต้น ใช้ `--include-duplicates` เพื่อดูทั้งหมด
- **`upgrades`** (ตาราง "Upgrade plan" ใน HTML) — หนึ่งรายการต่อ component ที่มีช่องโหว่: เวอร์ชันต่ำสุดที่แก้ advisory ทุกตัวที่มี fix (`recommended`),
  advisory ที่แก้ได้ (`resolves`) และที่ยังไม่มี fix (`unresolved`) เวอร์ชันที่แนะนำถูกเช็กกับ OSV ซ้ำ (ฐานในเครื่องเมื่อ `--offline`)
  ถ้ายังโดน advisory อื่นจะขยับไปเวอร์ชันที่แก้ต่อ สูงสุด 3 รอบ ผลอยู่ใน `verified` และ `recommended_advisories`
- **`license_obligations`** — ข้อผูกพันไลเซนส์ต่อ component
- **`reachability`** (Go และ Rust) — เทียบฟังก์ชันที่มีช่องโหว่ตาม advisory (`vulnerable_symbols` จาก Go `imports[].symbols` / RustSec
  `affects.functions`) กับซอร์ส: `referenced` (เจอการเรียก พร้อม `file:line`) ขยับขึ้นเป็นอย่างน้อย `soon`, `imported` ใช้ package แต่ไม่เจอฟังก์ชัน,
  `not_imported` dependency ตรงที่โค้ดไม่ได้ import ลดเป็น `track` เว้นแต่ critical หรืออยู่ใน KEV — dependency ทางอ้อมไม่ถูกตัดสินว่า "ไม่ได้ใช้"
  เพราะไลบรารีอื่นอาจเรียกแทน

ไฟล์อื่นในโฟลเดอร์รายงาน: `license-obligations.json`, `THIRD-PARTY-NOTICES.md` (จาก `license`), `component-risk.json` (จาก `component-risk`), SBOM, SARIF, HTML

### แก้ dependency อัตโนมัติ (`reddog fix`)

```bash
reddog fix --report reddog-reports/<id>/reddog-report.json --path . --dry-run         # ดูก่อน
reddog fix --report reddog-reports/<id>/reddog-report.json --path . --only-verified
```

`fix` ใช้ `upgrades` ในรายงาน:

- **แก้ไฟล์ให้เลย:** `requirements*.txt` (`name==ver` รวม extras/marker), `pom.xml` (`<version>` หรือ property ที่อ้างถึง), `build.gradle(.kts)` (`"g:a:ver"` หรือตัวแปร `$var`)
- **บอกคำสั่งให้รัน:** ecosystem ที่ต้องให้ package manager สร้าง lockfile ใหม่ เช่น `npm install x@v`, `cargo update -p x --precise v`,
  `go get x@vX`, `poetry add`, `composer require` — reddog ไม่รันคำสั่งเหล่านี้เอง
- **OS package ใน container image:** ให้บรรทัด `RUN` สำหรับ Dockerfile (`dnf`/`microdnf`, `apk add --upgrade`, หรือ `apt-get upgrade`
  เพราะ advisory ของ Debian/Ubuntu อ้างชื่อ source package) แล้ว rebuild image หรือเปลี่ยน base image ที่ใหม่กว่า
- `--only-verified` ข้ามเวอร์ชันที่เช็กแล้วยังโดน advisory, `--json` ได้ผลเป็น JSON
- path ในรายงานต้องเป็น path สัมพัทธ์ภายใน `--path` เท่านั้น และชื่อแพ็กเกจในคำสั่งที่แนะนำต้องเป็นตัวอักษรที่ปลอดภัยต่อ shell

### Exit codes

| code | ความหมาย |
|---|---|
| 0 | สำเร็จ |
| 1 | error (input ผิด, config ผิด, …) |
| 2 | มี finding ที่ active ≥ `--fail-on` หรืออยู่ใน CISA KEV (`--fail-on-kev`) |
| 3 | มี scanner ล้มเหลว (เมื่อใช้ `--strict`) |

## หน้าเว็บ

**เปิดรายงานที่มีอยู่** — เปิด [web/index.html](web/index.html) แล้วเลือก `reddog-report.json` ได้หลายไฟล์ อ่านไฟล์บนเครื่องและใช้แบบออฟไลน์ได้
รายงานเก็บอยู่ในเบราว์เซอร์และล้างได้จากหน้าเว็บ ระบบใช้ผลล่าสุดต่อขอบเขตและโหมด ถ้ารายงานใช้ path สัมพัทธ์ เช่น `.` ให้ระบุชื่อโปรเจกต์ตอนนำเข้าเพื่อรวมประวัติ

- **ภาพรวม** — component ที่ควรอัปเกรด (เรียง KEV และความรุนแรงก่อน) และ component ที่มีข้อผูกพันไลเซนส์ต้องตรวจ (forbidden / restricted / reciprocal / ไม่ทราบไลเซนส์) รวมทุกขอบเขต
- **รายละเอียดขอบเขต** — ผล, สถานะเครื่องมือตรวจ, ผล CI gate ที่คำนวณตอนสแกน, ตาราง "แผนอัปเกรด" และ "ข้อผูกพันไลเซนส์"
  ค้นหาด้วย CVE หรือชื่อไฟล์ กรองตามความรุนแรงและสถานะ กดดูรายละเอียดและวิธีแก้ได้ รายงานจากรุ่นเก่าที่ไม่มีข้อมูลเหล่านี้ยังเปิดดูผลเดิมได้

**สแกนโค้ดจากหน้าเว็บ** — `reddog console --path . --authorized` แล้วเปิด URL ที่แสดงในเทอร์มินัล หน้าเว็บใช้ scanner โค้ดแบบออฟไลน์กับโฟลเดอร์ใน `--path`
บันทึกรายงานลง `reddog-reports/` หยุดด้วย Ctrl+C

## ข้อมูลภายนอกและโหมดออฟไลน์

| ดึงอะไร | จากไหน | ใช้ทำอะไร |
|---|---|---|
| advisory (JSON) | OSV.dev | จับคู่ CVE กับ package และเช็กเวอร์ชันที่แนะนำ |
| KEV feed (JSON, cache 24 ชม.) | CISA | finding ที่ CVE ถูกโจมตีจริงขึ้น `[KEV]` และอย่างน้อย high |
| EPSS (JSON) | FIRST | โอกาสถูกโจมตีใน 30 วัน ใช้จัดลำดับ |
| release metadata | deps.dev | `component-risk` |

- HTTPS ตรวจ certificate เต็ม (webpki roots + `REDDOG_CA_BUNDLE` สำหรับ CA องค์กร), รองรับ `HTTPS_PROXY` / `NO_PROXY` และชี้ mirror ภายในได้ด้วย `osv_url`, `osv_bulk_url`, `kev_url`, `epss_url`
- ถ้าเรียก OSV API ไม่ได้ (เช่น proxy องค์กรบล็อก) แต่มี bundle ใน intel dir `deps`/`image`/`binaries` และการเช็กแผนอัปเกรดจะใช้ bundle แทน
  พร้อมบอกใน `errors` ของ scanner แทนการล้มทั้งตัว feed ที่ดึงไม่ได้ตอน `intel sync` เป็นแค่คำเตือน แหล่งอื่นยัง sync ต่อ
- `--offline` / `offline = true` ไม่ออกเน็ตเลย:
  - อ่านฐานข้อมูลจาก `--intel-dir` / `intel_dir` / `REDDOG_INTEL_DIR` (`kev.json`, `epss.json` / `epss.csv`, `osv/`) ถ้าไม่มีฐาน OSV ในเครื่อง `deps` จะ skip
  - engine ภายนอกถูกบังคับโหมดออฟไลน์ (`trivy --offline-scan --skip-db-update --skip-java-db-update`, `nuclei -no-interactsh`, `nmap` ตัด `vulners`,
    `semgrep` รับเฉพาะ rule path บนเครื่อง) และ Docker ถูกสั่ง `--pull=never`
- engine ภายนอก**รันเป็นค่าเริ่มต้น** ใช้ไบนารีในเครื่องก่อน ไม่มีจึงใช้ Docker image ที่ pin เวอร์ชัน (`--cap-drop ALL`, mount แบบ read-only)
  ใช้ `--no-external` หรือ `external = false` เพื่อรันเฉพาะ scanner Rust ในตัว (`--with-external` บังคับเปิดเมื่อ config ปิดไว้)

**Offline Intel Bundle** — เตรียมจากเครื่องที่มีเน็ต แล้วนำไปใช้ในเครื่องปิด:

```bash
reddog intel sync --path . --out ./offline-intel
reddog intel sync --sbom reddog-reports/<id>/sbom-src-app.cdx.json --out ./offline-intel
# ทั้ง ecosystem จาก OSV export bucket — ใช้ได้แม้ api.osv.dev ถูกบล็อก และครอบคลุม image ที่ยังไม่เคยสแกน
reddog intel sync --out ./offline-intel --osv-ecosystem "Debian:12" --osv-ecosystem "Ubuntu:24.04:LTS" \
  --osv-ecosystem "Alpine:v3.21" --osv-ecosystem "Red Hat:enterprise_linux:9"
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
- `reddog findings --json`, `reddog diff`, `reddog fix --json`, `reddog doctor --json`, `reddog scanners --json`
- exit code คงที่ใช้ตัดสินใจต่อได้ และมี skill สำหรับ Claude Code ที่ [.claude/skills/reddog](.claude/skills/reddog/SKILL.md)

**Guardrail ที่บังคับในโค้ด** ไม่ได้พึ่งคำสั่งใน prompt:

- host scan ต้องมี `--authorized` ทุกครั้ง
- target ถูก validate (IP / CIDR / hostname เท่านั้น กัน option injection เข้า nmap / ssh) และจำกัดจำนวน host (`--max-hosts`)
- `allowed_networks` จำกัดขอบเขตเมื่อให้ agent รันเอง
- secret ในรายงานถูก mask เสมอ (`AKIA…[20 chars]`), gitleaks รันด้วย `--redact`
- container รันด้วย `--cap-drop ALL --security-opt no-new-privileges` และ mount source แบบ read-only

**GitHub Actions:**

```yaml
- run: cargo install --git <repo-url> reddog
- run: reddog scan -m code -p . --fail-on high --fail-on-kev -f sarif,html -o out
- uses: github/codeql-action/upload-sarif@<commit-sha>   # pin actions to a commit SHA
  if: always()
  with: { sarif_file: out }
```

**PR แก้ช่องโหว่อัตโนมัติทุกคืน** — [`.github/workflows/reddog-autofix.yml`](.github/workflows/reddog-autofix.yml) (กดรันเองได้):
สแกน `deps`/`binaries` → `reddog fix --only-verified` → ถ้ามีไฟล์เปลี่ยน เปิด PR `reddog/autofix-<วันที่>` พร้อม advisory ที่แก้และคำสั่ง lockfile ที่ต้องรันเอง
**ไม่ merge เอง** และไม่เปิดซ้ำถ้ายังมี PR autofix ค้างอยู่ ตั้งค่าที่ต้องทำ:

1. Settings → Actions → General → เปิด "Allow GitHub Actions to create and approve pull requests"
2. (ไม่บังคับ) PR ที่เปิดด้วย `GITHUB_TOKEN` จะไม่ trigger CI — ใส่ fine-grained token (contents + pull-requests write) เป็น secret `REDDOG_AUTOFIX_TOKEN` ถ้าต้องการให้ CI รัน

## เทียบกับ Black Duck

| | reddog | Black Duck |
|---|---|---|
| SCA + KEV/EPSS + แผนอัปเกรดที่ verify | ✅ | ✅ |
| License obligations / NOTICE, SBOM, policy, CI gate | ✅ | ✅ |
| Secrets, IaC, สแกนเครื่อง/เครือข่าย, AI agent guardrail | ✅ | ❌ / จำกัด |
| Snippet scanning, signature binary C/C++, Hub + RBAC | ❌ | ✅ |
| ค่าใช้จ่าย | ฟรี | License เชิงพาณิชย์ |

ตารางเต็ม, วิธีเทียบ SBOM กับรายงานที่ export จาก Black Duck (`compare-sbom`) และชุดทดสอบ อยู่ที่ [docs/blackduck.md](docs/blackduck.md)

## วัดความแม่นยำ

[`scripts/real-images.sh`](scripts/real-images.sh) สแกน image จริงที่ pin ด้วย digest (UBI 8/9, Rocky 9, Ubuntu 22.04, Debian 12, Alpine 3.19)
กับ OSV export และตรวจ reachability บน [tests/fixtures/reachability](tests/fixtures/reachability) — รันใน workflow `real-images` ทุกสัปดาห์
และใน PR ที่แตะโค้ด image / intel / reachability

`reddog bench` เป็น regression gate ของ `sast` และ `secrets` บนชุดตัวอย่างที่ระบุคำตอบไว้ (ใช้ใน CI) และมี corpus แยกตามภาษา/ชนิดช่องโหว่
วิธีรัน วิธีนับคะแนน และขอบเขตของผลวัดอยู่ที่ [docs/benchmarks.md](docs/benchmarks.md)

## ข้อจำกัด

- **`sast`** — rule แบบบรรทัด (regex) + taint ภายในไฟล์ด้วย heuristic lexer (ไม่ใช่ parser เต็ม) ตามตัวแปรใน scope ของฟังก์ชัน
  ไม่ตามข้ามฟังก์ชัน / ข้ามไฟล์ และไม่เข้าใจ alias; ข้ามบรรทัดด้วย comment `reddog:ignore`
- **`image`** — รองรับ dpkg (รวม distroless `status.d`), apk และ rpm แบบ `rpmdb.sqlite`; layer แบบ gzip และ zstd;
  ยังไม่รองรับ rpmdb แบบ NDB (SUSE — ใช้ `trivy-image`) และ distro ที่ OSV ไม่มีข้อมูล (CentOS, Fedora, Amazon Linux)
  และ image ที่ต้อง login (ใช้ `docker save` + `--image-archive` แทน) advisory ของ Debian/Ubuntu ใน OSV รวมรายการที่ distro ยังไม่ออก fix จึงมี finding มาก; OSV export ของ Ubuntu ใหญ่ราว 1 GB ควรระบุ release ใน `--osv-ecosystem`

- **reachability** — ค้นซอร์สแบบข้อความ ไม่ใช่ call graph: ไม่ตามการเรียกผ่าน interface/trait, reflection หรือโค้ดของ dependency อื่น
  `referenced` เป็นหลักฐานที่หนักแน่นกว่าการไม่พบ ใช้กับ Go และ Rust เท่านั้น
- **`binaries`** — อ่านเฉพาะ metadata ที่ฝังในไฟล์ (Go ≥ 1.18, Rust ที่ build ด้วย cargo-auditable, JAR ที่มี pom.properties / MANIFEST, `.deps.json`)
  และข้ามไฟล์ที่ `.gitignore` ไว้ (เช่น `target/`, `dist/`) เว้นแต่ใช้ `--include-ignored`
- **`deps`** — ส่งเฉพาะ ecosystem ที่ OSV รองรับเมื่อออนไลน์ ใช้ inventory ทั้งหมดเมื่อใช้ฐาน OSV ในเครื่อง และต้องมีเวอร์ชันแน่นอน
- **`license`** — ใช้ LICENSE, SPDX header และข้อมูล license จาก inventory ในเครื่อง; ข้อผูกพันสรุปตามตระกูล license (OR เลือกตัวที่ผูกพันน้อยที่สุด)
  เป็น checklist ไม่ใช่คำปรึกษากฎหมาย และ `THIRD-PARTY-NOTICES.md` ไม่รวมตัวบท license เต็ม
- **manifest (`pom.xml`, Gradle)** — อ่านเฉพาะ dependency ตรงที่ระบุเวอร์ชันแน่นอน ไม่รัน Maven/Gradle จึงไม่ได้ transitive dependency,
  เวอร์ชันจาก parent POM / BOM / version catalog (`libs.*`) และ Gradle plugin
- **upgrade plan / `fix`** — เลือก fix ที่ใกล้ที่สุดของแต่ละ advisory แล้วเอาตัวสูงสุด เช็กกับ OSV ซ้ำได้สูงสุด 3 รอบ (ไม่เช็กเมื่อ `--offline` แต่ไม่มีฐาน OSV ในเครื่อง)
  ไม่ได้ตรวจ breaking change และไม่รับประกันว่าเวอร์ชันนั้นมีอยู่จริงใน registry
- **`component-risk`** — ต้องออนไลน์ (deps.dev) ครอบคลุม npm, PyPI, Go, Maven, crates.io, NuGet; วัดจากวันที่ release เท่านั้น
  ไม่ได้ดู commit activity หรือจำนวนผู้ดูแล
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
| `src/intel/` | HTTPS client, OSV, deps.dev, registry, CVSS v3, KEV/EPSS (ดึงข้อมูลเท่านั้น) |
| `src/report/` | JSON / SARIF / HTML และแผนอัปเกรด (`upgrade.rs`) |
| `src/fix.rs` | `reddog fix` |
| `src/runner.rs` | รัน engine ภายนอกแบบ native หรือ Docker พร้อม timeout |
| `web/` | หน้าเว็บ portfolio (ไฟล์ static) |

กติกาสำหรับผู้พัฒนาและ AI agent อยู่ใน [CLAUDE.md](CLAUDE.md)
