<p align="center">
  <img src="./assets/reddog.png" alt="มาสคอต reddog: หมาการ์ตูนสีแดงยิ้มกว้างสไตล์เรโทร" width="200">
</p>

<h1 align="center">reddog</h1>

<p align="center">
  <a href="README.md">English</a> · <b>ภาษาไทย</b>
</p>

<p align="center">
  เครื่องมือ Vulnerability Assessment ระดับองค์กรในไบนารี Rust ตัวเดียว<br>
  สแกน <b>เครื่องและเครือข่าย</b> และ <b>ซอร์สโค้ด / supply chain</b> ได้ทั้งบนเครื่องที่ไม่ต่ออินเทอร์เน็ต ใน CI หรือสั่งผ่าน AI agent
</p>

---

ไฟล์นี้สรุปการใช้งานหลักเป็นภาษาไทย รายละเอียดครบทุกคำสั่ง ตาราง scanner ข้อจำกัด และการพัฒนา ดูที่ [README.md](README.md)

## วิดีโอแนะนำ

[![คลิปแนะนำ reddog (2:33 นาที บรรยายและซับไทย) กดเพื่อดูวิดีโอเต็ม](docs/media/reddog-tutorial.gif)](docs/media/reddog-tutorial.mp4)

กดภาพเพื่อเปิดวิดีโอเต็ม ในคลิปมีโหมดทั้งสาม, flow การสแกน (engine → scanners → intel → triage → reports → gate), รายงาน HTML, `ai-models`, `ai-review`, `fix` และการใช้ใน CI กับโหมด offline

## ใช้ผ่าน AI agent

**พิมพ์ข้อความเดียว ได้รายงานความปลอดภัยที่จัดลำดับแล้ว** reddog มาเป็น agent skill ใช้กับ Claude Code, Codex, Cursor และ agent อื่นที่อ่าน `SKILL.md` ได้

**ขั้นที่ 1 ติดตั้ง skill** (ต้องมี Node.js ตัวติดตั้งจะถามว่าใช้กับ agent ไหน):

```sh
npx skills add dek1billiontoken/reddog --skill reddog
```

**ขั้นที่ 2 สั่งเป็นภาษาธรรมดา**

| คุณพิมพ์ | agent จะรัน |
| --- | --- |
| "สแกนช่องโหว่ repo นี้หน่อย" | `reddog scan -m code -p .` แล้วสรุปว่าต้องแก้อะไรก่อน พร้อม file:line และวิธีแก้ |
| "`nginx:1.25` ปลอดภัยพอจะ deploy ไหม" | `reddog scan -m code --image nginx:1.25` พร้อมแผนอัปเกรด |
| "ตรวจเซิร์ฟเวอร์ 10.0.0.5 ของผมหน่อย" | `reddog scan -m host -t 10.0.0.5 --authorized` (หลังคุณยืนยันว่ามีสิทธิ์เท่านั้น) |
| "แก้ CVE ของ dependency ให้หน่อย" | `reddog fix --dry-run` ก่อน แก้ไฟล์จริงเมื่อคุณสั่งเท่านั้น |
| "อันไหนเป็น false positive บ้าง ไม่เอา API นะ" | `reddog ai-review --provider local` ใช้โมเดลบนเครื่องคุณ |

ครั้งแรกที่ใช้ skill จะติดตั้ง reddog ให้เอง: ใช้ไบนารี release ที่ตรวจ checksum แล้วถ้ามีสำหรับแพลตฟอร์มนั้น ไม่งั้นใช้ `cargo install --git` จะถามก่อนติดตั้ง Rust ไม่ขยายขอบเขตการสแกนเกินที่คุณระบุ และไม่ส่งโค้ดออกไปไหนเว้นแต่คุณสั่ง `ai-review`

## จุดเด่น

- **เครื่องมือเดียวครบสองฝั่ง** ฝั่งเครื่อง: พอร์ต, TLS, เว็บ, UDP, SSH audit ฝั่งโค้ด: secrets (รวมประวัติ git), SAST แบบ taint tracking, IaC, CVE ของ dependency (รวม Gradle catalog, Dart, Swift, Elixir, Conan), license conflict matrix + copyright notices, SBOM + continuous SBOM rescan, container image, ไบนารี (รวม C/C++ ELF/PE/Mach-O fingerprinting)
- **scanner ที่เขียนด้วย Rust ใช้ได้ทันที** ส่วน Semgrep, Trivy, Gitleaks, nmap, Nuclei จะรันเสริมเมื่อมีไบนารีหรือ Docker image ปิดได้ด้วย `--no-external`
- **บอกว่าต้องแก้อะไรก่อนและแก้ยังไง** ทุก CVE มี KEV/EPSS, ลำดับ `now` / `soon` / `track` และรวมรายการซ้ำข้าม scanner แผนอัปเกรดตรวจซ้ำกับ OSV และ `reddog fix` แก้ manifest ให้
- **offline ได้จริง** `--offline` ไม่ส่ง request ออกนอกเครื่องเลย อ่านข้อมูลจาก Offline Intel Bundle
- **เหมาะกับ CI และ agent** `--json` ออก stdout, exit code คงที่, SARIF 2.1.0

## เริ่มต้นใช้งาน

```bash
cargo install --path . --locked          # หรือใช้สคริปต์ติดตั้งด้านล่าง
reddog doctor                            # ดูว่า scanner ไหนพร้อมใช้

reddog scan -m code -p ./my-service --fail-on high --distribution saas  # ซอร์สโค้ด + ตรวจ license conflict
reddog rescan --sbom app.cdx.json --distribution saas --fail-on high    # รีสแกน SBOM เดิมโดยไม่ต้องมีซอร์สโค้ด
reddog scan -m host -t 192.168.10.20 --authorized        # เครื่องที่คุณได้รับอนุญาตให้ทดสอบ
reddog scan -m network --offline                         # ค่าเครือข่ายของเครื่องนี้
reddog scan                                              # ไม่ใส่ --mode บน terminal จะเปิดเมนู
```

รายงานอยู่ที่ `reddog-reports/<scan-id>/` เป็น **JSON, SARIF 2.1.0 และ HTML**

## ติดตั้ง

```bash
# Linux / macOS: ดึง release ล่าสุด ตรวจ SHA-256 แล้วติดตั้งลง ~/.local/bin
curl -fsSL https://raw.githubusercontent.com/dek1billiontoken/reddog/main/install.sh | sh
# ตัวเลือก: --version v0.1.1  --dir DIR  --from-source [--offline]  --prebuilt ./reddog  --uninstall [--purge]
curl -fsSL https://raw.githubusercontent.com/dek1billiontoken/reddog/main/install.sh | sh -s -- --version v0.1.1
```

```bash
# Homebrew (macOS / Linux) อัปเดตด้วย brew upgrade
brew tap dek1billiontoken/reddog https://github.com/dek1billiontoken/reddog
brew install reddog
```

```powershell
# Scoop (Windows) อัปเดตด้วย scoop update reddog
scoop bucket add reddog https://github.com/dek1billiontoken/reddog
scoop install reddog
```

```bash
# Docker (linux/amd64, linux/arm64)
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/src" ghcr.io/dek1billiontoken/reddog scan -m code -p /src --no-external -o /src/reddog-reports
```

```powershell
# Windows: ติดตั้งลง %LOCALAPPDATA%\Programs\reddog\bin และเพิ่มใน PATH ของผู้ใช้
irm https://raw.githubusercontent.com/dek1billiontoken/reddog/main/install.ps1 | iex
# จาก checkout: .\install.ps1 -Version v0.1.1 | -FromSource [-Offline] | -Prebuilt .\reddog.exe | -Uninstall [-Purge]
```

ไบนารีสำเร็จรูปสำหรับ Linux, macOS และ Windows อยู่ที่หน้า [Releases](https://github.com/dek1billiontoken/reddog/releases)

## หน้าเว็บสแกน

```bash
reddog console --path . --authorized                 # สแกนโค้ด
reddog console --path . --authorized -t 10.0.0.5     # อนุญาตให้สแกนเครื่องนี้จากหน้าเว็บด้วย
```

เปิด URL ที่พิมพ์ออกมา แล้วกดเลือกโหมด ตัวสแกน และตัวเลือกต่างๆ ได้เหมือน CLI หน้าเว็บแสดงคำสั่ง `reddog scan` ที่เทียบเท่าให้ด้วย รายงานที่บันทึกไว้เปิดดู เทียบ (diff) ดูแนวโน้ม/MTTR และดาวน์โหลด OpenVEX ได้ หน้าเว็บสแกนได้เฉพาะ `--path` และ `--target` ที่ให้ไว้ตอนเปิดเท่านั้น

## GitHub Action

```yaml
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  reddog:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dek1billiontoken/reddog@v0.5.0
        with:
          fail-on: high
```

ผลขึ้นที่ **Security → Code scanning** และสรุปจำนวนตามความรุนแรงในหน้า job summary

## ให้ AI ช่วยคัด false positive

```bash
reddog ai-review --report reddog-reports/<id>/reddog-report.json --path . --provider local
```

- `local`: โมเดลบนเครื่อง (ค่าเริ่มต้น Ollama `qwen2.5-coder:7b`) ไม่ต้องมี key ไม่มีโค้ดออกนอกเครื่อง
- `hf`: endpoint ที่เข้ากันได้กับ OpenAI เช่น Hugging Face router หรือ gateway อื่น
- `claude` และ `both` (Claude + HF ต้องเห็นตรงกัน)

ผล AI เป็นคำแนะนำเท่านั้น ไม่ลบ finding ใดๆ โมเดล local/HF ที่ตอบเดี่ยวๆ ลดลำดับความสำคัญไม่ได้
