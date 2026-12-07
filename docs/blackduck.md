# เทียบกับ Black Duck

## ตารางเทียบความสามารถ

ข้อมูลฝั่ง Black Duck อ้างอิงจากความสามารถที่เปิดเผยทั่วไป ควรตรวจกับเวอร์ชัน/สัญญาที่ใช้จริง

| ความสามารถ | reddog | Black Duck | หมายเหตุ |
|---|---|---|---|
| CVE ของ dependency | ✅ `deps` + OSV | ✅ | Black Duck มีฐาน BDSA ของตัวเอง; OSV รวม GHSA / PyPA / RustSec / Go / NVD alias |
| จัดลำดับตามการโจมตีจริง | ✅ KEV + EPSS, `--fail-on-kev` | ✅ | |
| แนะนำเวอร์ชันที่ควรอัปเกรด | ✅ `upgrades` ในรายงาน: เวอร์ชันต่ำสุดที่แก้ advisory ทุกตัวที่มี fix ต่อ component | ✅ short/long-term fix | เลือก fix ที่ใกล้ที่สุดของแต่ละ advisory แล้วเช็กเวอร์ชันที่แนะนำกับ OSV ซ้ำ ขยับต่อถ้ายังมีช่องโหว่ (`verified`) |
| Reachability | ⚠️ Go / Rust: ฟังก์ชันที่มีช่องโหว่ตาม advisory เทียบกับซอร์ส (`referenced` / `imported` / `not_imported`) | ⚠️ (ขึ้นกับรุ่น) | ค้นแบบข้อความ ไม่ใช่ call graph |
| Operational risk | ⚠️ `component-risk`: ไม่มี release ใหม่ / เวอร์ชันเก่าและตามหลัง | ✅ | ใช้ข้อมูล release จาก deps.dev ไม่มีข้อมูล commit activity |
| Dependency จาก manifest | ⚠️ `pom.xml` / Gradle ที่ระบุเวอร์ชันแน่นอน (direct เท่านั้น) | ✅ resolve ผ่าน build tool | ไม่รัน Maven/Gradle จึงไม่ได้ transitive dependency |
| Container image | ✅ `image` (Debian / Ubuntu / Alpine / Wolfi / RHEL-UBI 8–9 / Rocky / Alma + lockfile ใน image) | ✅ | rpmdb แบบ NDB (SUSE) ยังไม่รองรับ — ใช้ `trivy-image` (third-party) |
| License compliance + policy | ✅ `license` + `[license]`, `license-obligations.json`, `THIRD-PARTY-NOTICES.md` | ✅ | ข้อผูกพันสรุปตามตระกูล license เป็น checklist ให้ตรวจ ไม่ใช่คำปรึกษากฎหมาย Black Duck มี obligation tracking บน UI |
| SBOM CycloneDX / SPDX | ✅ ส่งออกและอ่านได้ทั้งสองแบบ | ✅ | `compare-sbom` ใช้ SBOM ที่ Black Duck export เป็นฝั่งอ้างอิงได้ |
| Policy, ข้อยกเว้นมีวันหมดอายุ, baseline | ✅ `reddog.toml`, `--baseline` | ✅ | Black Duck มี approval workflow บน UI |
| CI gate | ✅ exit code, SARIF และ gate ที่บันทึกในรายงาน | ✅ | หน้าเว็บแสดงขอบเขตที่ไม่ผ่าน gate พร้อมเกณฑ์ที่ใช้ |
| SAST | ⚠️ rule pack + taint ภายในไฟล์ (Semgrep third-party) | ➕ Coverity (ขายแยก) | ยังไม่ตาม flow ข้ามฟังก์ชัน / ข้ามไฟล์ |
| Secrets (รวม git history) | ✅ | ⚠️ จำกัด | |
| IaC / Dockerfile / k8s | ✅ | ⚠️ จำกัด | |
| สแกนเครื่อง / network / TLS / web | ✅ host mode + `network` (interface/route ของเครื่องที่รัน) | ❌ | นอกขอบเขต Black Duck |
| AI ช่วยคัด false positive | ✅ `reddog ai-review` (Claude) ตัดสินจากโค้ดรอบ finding ของ `sast` / `secrets` / `iac` | ✅ Polaris AI False Positive Detection | ต้องสั่งเอง ส่ง snippet ที่ mask ค่า secret แล้วไป Claude API; ผลเป็นคำแนะนำ ลด priority ได้แต่ไม่ลบหรือ suppress เอง |
| AI model ใน supply chain | ✅ `ai-models`: ไฟล์โมเดล (pickle ที่ import `os` / `subprocess` / `eval`), `from_pretrained` ที่ `trust_remote_code=True` หรือไม่ pin `revision`, CycloneDX `machine-learning-model` | ✅ Hugging Face models เป็น component | ทำงานออฟไลน์ ไม่ดึงข้อมูลไลเซนส์/การ์ดโมเดลจาก Hub |
| AI agent (`--json` CLI) + guardrail | ✅ | ❌ | |
| ไม่ต้องรันโค้ด scanner ของบุคคลที่สาม | ✅ ค่าเริ่มต้น | ❌ agent ของผู้ขาย | |
| Snippet scanning | ❌ | ✅ | ต้องใช้ knowledge base ขนาดใหญ่ |
| Binary analysis | ⚠️ metadata ที่ฝังในไฟล์ (Go, cargo-auditable, JAR, .NET) | ✅ | ไม่มี signature matching สำหรับ C/C++ |
| Dashboard กลาง / RBAC | ⚠️ หน้าเว็บ portfolio จากไฟล์รายงาน (ไม่ต้องติดตั้ง แต่ไม่มี RBAC หรือเซิร์ฟเวอร์กลาง) | ✅ Hub + RBAC | |
| เทียบ SBOM / ไลเซนส์ / advisory กับรายงาน Black Duck | ✅ `compare-sbom --candidate-report` ต่อ PURL | ➖ ใช้ UI/รายงานแยก | ใช้ SBOM และรายงาน JSON จาก Black Duck เป็นฝั่งอ้างอิง |
| ค่าใช้จ่าย | ฟรี | License เชิงพาณิชย์ | |

## ตรวจ SCA และ SBOM แบบออฟไลน์

```bash
cargo test --locked --test sca_bench
```

ชุดทดสอบใช้ lockfile, advisory และ SBOM อ้างอิงที่เก็บใน `bench/sca/` โดยใช้ชื่อแพ็กเกจและรหัส advisory สมมติทั้งหมด ตัวทดสอบรัน RedDog ผ่าน CLI แล้วตรวจสองผลแยกกัน

- **SCA** ต้องรายงาน advisory หนึ่งครั้งสำหรับเวอร์ชัน 1.1.0 ที่อยู่ในช่วงได้รับผลกระทบ รวมรหัส GHSA และ CVE ที่อ้างถึงรายการเดียวกัน เวอร์ชันก่อนเริ่มช่วง เวอร์ชันที่แก้แล้ว และอีกแพ็กเกจหนึ่งต้องไม่มี finding
- **SBOM** ต้องได้ PURL ครบทั้ง 4 รายการใน CycloneDX และ SPDX ไม่มีรายการเกิน และ `compare-sbom --candidate-report` ต้องเชื่อม CVE ของผลสแกนกับ PURL ที่ถูกต้อง

ทั้งสองเทสต์รันใน CI ผ่าน `cargo test --locked` ผลนี้วัดความสม่ำเสมอของ scanner และตัวเปรียบเทียบกับข้อมูลจำลอง การเทียบ Black Duck ใช้ SBOM ที่ export จากซอร์สและขอบเขตเดียวกัน

## จับคู่ fork กับ upstream จากหลักฐาน

```bash
reddog compare-sbom --reference blackduck.cdx.json --candidate reddog.cdx.json \
  --identity-map bench/sbom/stm32cuben6-v1.4.1-identities.json
```

ไฟล์ตัวอย่างใช้กับ SBOM ของ STM32CubeN6 v1.4.1 จาก commit `80a3a665fccaf9a429343a7ab96a97c1b8a6467a` และจับคู่ LevelX, NetX Duo, Mbed TLS และ MCUboot กับ fork ของ ST ที่ RedDog พบ แต่ละ mapping ต้องระบุ `reference_purl`, `candidate_purl`, `source` และ `note` โดย PURL ทั้งสองต้องมีจริงใน SBOM ฝั่งที่ระบุและยังไม่ตรงกับอีกฝั่งแบบ PURL ตรง คู่ซ้ำหรือ PURL ที่หายไปทำให้คำสั่งแจ้งข้อผิดพลาด

ผลแสดงคู่จากไฟล์ mapping ใน `identity_matches` และรายการอ้างอิงที่ยังขาดคู่ใน `unresolved_reference_purls` คะแนน `reference_coverage` วัด PURL ตรงตามเดิม ความสัมพันธ์ fork/upstream ใช้ประกอบการตรวจและไม่ถูกนำไปนับรวมผลเปรียบเทียบ CVE หรือไลเซนส์

## รันชุดทดสอบจากประกาศสาธารณะ

```powershell
powershell -NoProfile -File ./scripts/compare-public-advisories.ps1 -Reddog ./target/debug/reddog.exe
```

สคริปต์ดาวน์โหลด JAR รุ่นที่ระบุของ Log4j, Jetty และ Commons FileUpload จาก Maven Central ตรวจ SHA-256 แล้วให้ reddog อ่าน metadata ในไฟล์และเทียบ CVE ที่ประกาศไว้ ผลแต่ละเวอร์ชันและแหล่งอ้างอิงอยู่ใน `comparison.json` การทดสอบนี้ใช้ OSV ออนไลน์และวัดเฉพาะ CVE ที่ระบุในชุดทดสอบ

## วัดความครอบคลุมของ SBOM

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

กลับไป [README](../README.md)
