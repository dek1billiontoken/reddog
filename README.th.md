<p align="center">
  <img src="./assets/reddog.png" alt="reddog mascot: a grinning red cartoon dog in a retro style" width="200">
</p>

<h1 align="center">reddog</h1>

<p align="center">
  <a href="README.md">English</a> · <b>ภาษาไทย</b>
</p>

<p align="center">
  <b>เครื่องมือสแกนและประเมินช่องโหว่ระดับองค์กรในไบนารี Rust ไฟล์เดียว</b><br>
  สแกนได้ทั้ง <b>โฮสต์ เครือข่าย ซอร์สโค้ด คอนเทนเนอร์ และ Supply Chain</b> — ทำงานได้ทั้งแบบ Air-gapped, ใน CI หรือผ่าน AI Agent<br>
  ใช้งานคู่กับ <a href="https://github.com/dek1billiontoken/redguard">redguard</a> (ตัวป้องกันรันไทม์) และ <a href="https://github.com/dek1billiontoken/ast">ast</a> (สนามทดสอบ)
</p>

<p align="center">
  <a href="#เริ่มต้นใช้งานด่วน">เริ่มต้นใช้งาน</a> ·
  <a href="#การติดตั้ง">ติดตั้ง</a> ·
  <a href="#ตารางคำสั่งทั้งหมด">คำสั่งทั้งหมด</a> ·
  <a href="#สแกนอะไรได้บ้าง">สแกนอะไรได้บ้าง</a> ·
  <a href="#ระบบป้องกันตัวเองและความปลอดภัย">ความปลอดภัย</a> ·
  <a href="#ใช้งานกับ-ai-agent-และ-ci">AI Agent &amp; CI</a>
</p>

---

## จุดเด่นของ reddog

- **ไบนารีเดียวจบ ไม่ต้องลง Runtime เสริม:** เขียนด้วย Safe Rust 100% (`#![forbid(unsafe_code)]`) พร้อม TLS ในตัว (`rustls`/`ring`), SAST, Taint Analysis, Secret Scanner, IaC และ SBOM
- **ทำงานแบบ Offline / Air-gapped ได้เต็มรูปแบบ:** ซิงก์ฐานข้อมูล KEV, EPSS และ OSV ล่วงหน้าด้วย `reddog intel sync` แล้วสแกนแบบไม่ต้องต่อเน็ตด้วย `--offline`
- **คัดกรองผลลัพธ์ให้พร้อมลงมือแก้:** ตัดรายการซ้ำ ตรวจว่าแพ็กเกจถูก import ใช้จริงหรือไม่ (Reachability) จัดลำดับด้วย CISA KEV + EPSS สร้างแผนอัปเกรด (`reddog fix`) และส่งออก JSON, SARIF, HTML, SBOM และ [OpenVEX](https://openvex.dev)
- **ให้ AI ช่วยคัด False Positive แบบปลอดภัย:** คำสั่ง `reddog ai-review` ใช้โมเดลในเครื่อง (Ollama / llama.cpp) เป็นค่าเริ่มต้น ส่งเฉพาะ snippet ที่ปิดบัง secret แล้ว และไม่รันเองระหว่าง `scan`

---

## เริ่มต้นใช้งานด่วน

```bash
# สแกนซอร์สโค้ดและ dependencies แบบ offline
reddog scan --mode code --path . --offline

# สแกนทั้งเครื่องและซอร์สโค้ดพร้อมกัน และให้ CI fail เมื่อเจอระดับ HIGH ขึ้นไป
reddog scan --mode all --target 10.0.0.10 --path . --fail-on high

# สแกนซ้ำจากไฟล์ SBOM (CycloneDX/SPDX) โดยไม่ต้องใช้ซอร์สโค้ด
reddog rescan --sbom sbom.cdx.json

# เปิดหน้าเว็บสแกนบนเครื่อง หรือหน้าเว็บดูรายงาน JSON
reddog console    # หน้าเว็บสแกนซอร์สโค้ดบน loopback
reddog web        # หน้าเว็บดูรายงานที่ http://127.0.0.1:3000

# ตรวจความถูกต้องของไบนารี reddog เอง (Self-FIM)
reddog self-check --config reddog.toml --json
```

---

## การติดตั้ง

### Linux / macOS
```bash
curl -fsSL https://raw.githubusercontent.com/dek1billiontoken/reddog/main/install.sh | sh
# เลือกเวอร์ชันที่ต้องการ:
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
# หรือผ่าน Scoop:
scoop bucket add reddog https://github.com/dek1billiontoken/reddog
scoop install reddog
```

### คอมไพล์จากซอร์สโค้ด
```bash
cargo install --git https://github.com/dek1billiontoken/reddog --locked
```

---

## สแกนอะไรได้บ้าง

| หมวดหมู่ | ความสามารถ |
| --- | --- |
| **ซอร์สโค้ด (SAST & Taint)** | ตรวจ Injection, XSS, Unsafe Deserialization, Weak Crypto, Path Traversal และ Taint Flow |
| **Secrets & Git History** | ตรวจคีย์ลับและ Token ทั้งในไฟล์ปัจจุบันและประวัติ Git (ปิดบังค่าในรายงานอัตโนมัติ) |
| **Supply Chain & SBOM** | ตรวจ Lock files, Manifests, Container Images (`--image`, `--image-archive`), แพ็กเกจ OS, CycloneDX/SPDX SBOM, License Policy และ OSV/KEV/EPSS + Reachability |
| **IaC & CI Workflows** | ตรวจการตั้งค่าเสี่ยงใน Terraform, Dockerfile, Kubernetes และ GitHub Actions |
| **โฮสต์และเครือข่าย** | สแกนพอร์ต TCP/UDP, ตรวจ TLS/ใบรับรอง, SSH Audit, HTTP/CSP Headers, สแกนผ่าน SSH (`--ssh`) และรองรับตัวเสริมอย่าง `nmap`/`nuclei` |
| **AI Models** | ตรวจความเสี่ยงของไฟล์โมเดลและ AI Supply Chain |

---

## ตารางคำสั่งทั้งหมด

| คำสั่ง | หน้าที่ |
| --- | --- |
| `reddog scan` | สแกนโฮสต์ เครือข่าย ซอร์สโค้ด คอนเทนเนอร์ หรือทั้งหมด (`--mode all`) |
| `reddog rescan` | สแกนซ้ำไฟล์ SBOM กับข้อมูลช่องโหว่ล่าสุด |
| `reddog findings` | ค้นหาและกรองผลลัพธ์จาก `reddog-report.json` |
| `reddog fix` | แก้เวอร์ชันแพ็กเกจใน manifest ตามแผนอัปเกรดและแสดงคำสั่งอัปเดต lockfile |
| `reddog ai-review` | ให้ AI ช่วยคัด false positive (`local` Ollama/llama.cpp เป็นค่าเริ่มต้น, `hf`, หรือ `claude`) |
| `reddog notify` | ส่งสรุปช่องโหว่ใหม่เข้า Slack, Teams หรือ Webhook (`REDDOG_WEBHOOK_URL`) |
| `reddog vex` | ส่งออกผลช่องโหว่แพ็กเกจเป็นเอกสาร OpenVEX |
| `reddog trend` / `diff` / `compare-sbom` | ดูแนวโน้ม MTTR เทียบผลระหว่างรอบ หรือเทียบความครอบคลุมของ SBOM |
| `reddog intel` | ซิงก์และตรวจสถานะฐานข้อมูลช่องโหว่แบบ offline (KEV, EPSS, OSV) |
| `reddog self-check` | ตรวจ SHA-256 และสิทธิ์ของไบนารี `reddog` และไฟล์ policy (`REDDOG_SELF_SHA256`) |
| `reddog console` / `web` | เปิดหน้าเว็บสแกนหรือดูรายงานบน loopback |
| `reddog doctor` / `scanners` / `bench` | ตรวจความพร้อมของเครื่องมือ ดูรายชื่อ scanner หรือวัดความแม่นยำกับชุดทดสอบ |

---

## ระบบป้องกันตัวเองและความปลอดภัย

- **Memory Safety:** บังคับ `#![forbid(unsafe_code)]` ทั้งโปรเจกต์และใช้ Pure-Rust TLS (`tokio-rustls` + `ring`)
- **Binary & Policy Verification (`self-check`):** ตรวจ SHA-256 ของไบนารีตัวเองและไฟล์ `reddog.toml` พร้อมตรวจสิทธิ์ไฟล์ไม่ให้เป็น group/world-writable และ `install.sh` ตรวจ `sha256sum` ก่อนติดตั้งทุกครั้ง
- **Supply-Chain Policy:** มี `deny.toml` (`cargo-deny`) ป้องกัน registry/git แปลกปลอมและ wildcard dependencies
- **ความเป็นส่วนตัวของโค้ด:** `notify` ไม่ส่งซอร์สโค้ดและปิดบัง secret เสมอ ส่วน `ai-review` ใช้โมเดล local บน loopback เป็นค่าเริ่มต้น

---

## ใช้งานกับ AI Agent และ CI

### ติดตั้ง Skill ให้ AI Agent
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

| รหัส | ความหมาย |
| --- | --- |
| `0` | สแกนผ่าน ไม่เกินเกณฑ์ |
| `1` | เกิดข้อผิดพลาดในการรันหรือการตั้งค่า |
| `2` | พบช่องโหว่ถึงเกณฑ์ `--fail-on` / `--fail-on-kev` (หรือ `self-check` ไม่ผ่าน) |
| `3` | มี scanner ล้มเหลวภายใต้โหมด `--strict` |

สัญญาอนุญาต: [MIT](LICENSE)
