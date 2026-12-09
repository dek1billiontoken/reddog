# วัดความแม่นยำของ scanner (`reddog bench`)

`reddog bench` เป็น regression gate ของ `sast` และ `secrets` บนชุดตัวอย่างสังเคราะห์ที่ระบุคำตอบไว้ใน [bench/example.toml](../bench/example.toml)

## รันซ้ำให้ได้ผลเดิม

รันจาก root ของ repo ด้วยคำสั่งเดียวกับที่ CI ใช้บน Linux และ Windows (Git Bash) ตัว benchmark ใช้ค่าเริ่มต้นของ RedDog โดยข้ามการโหลด `reddog.toml` อัตโนมัติ หากระบุ `--config` ให้ใช้ไฟล์ที่ไม่มี `[[suppress]]`

```bash
mkdir -p target/bench-evidence
cargo run --locked -- bench \
  --json --min-recall 1 --min-precision 1 > target/bench-evidence/bench.json
echo "exit code: $?"
```

ตัด `--json` และ `> …` ออกเพื่อดูเป็นตาราง และใช้ `--manifest <file>` เพื่อรันชุดทดสอบอื่น `--locked` ใช้ dependency ตาม `Cargo.lock` ตัว benchmark สแกนแบบออฟไลน์ ใช้ scanner ในตัว และไม่ใช้ Docker (การ build ครั้งแรกอาจต้องดาวน์โหลด crate) เมื่อเทียบผลข้ามเครื่องควรบันทึก commit, สถานะ working tree และระบบปฏิบัติการไว้ด้วย

CI รันบน Ubuntu และ Windows แล้วเก็บ `bench.json` และ `exit-code.txt` เป็น artifact `reddog-bench-<os>-<attempt>`

## นับผลอย่างไร

- คิดคะแนนระดับ finding จากผลดิบของ engine รายการที่มีเครื่องหมายสถานะ (suppressed, baseline) หรือถูกระบุว่าซ้ำ (`duplicate_of`) ยังถูกนับ
- engine ยุบรายการที่ fingerprint เหมือนกันก่อนส่งให้ bench และ fingerprint ไม่รวมเลขบรรทัด ส่วนบรรทัดที่มี `reddog:ignore` ซึ่ง `sast` ข้าม จะไม่มี finding ให้นับ
- label หนึ่งจับคู่ finding ได้หนึ่งรายการ โดยจับคู่ให้ได้จำนวนมากที่สุดและไม่ขึ้นกับลำดับ finding ที่เหลือคือ FP และ label ที่เหลือคือ FN
- `recall = TP / (TP + FN)`, `precision = TP / (TP + FP)`, `F1 = 2TP / (2TP + FP + FN)` ค่ารวมคำนวณจากผลรวม TP / FP / FN ของทุก fixture ไม่ใช่ค่าเฉลี่ยของแต่ละชุด
- ตัวหารเป็นศูนย์ถือว่าค่านั้นไม่นิยาม: JSON เป็น `null` ตารางเป็น `N/A` และถ้าตั้งเกณฑ์กับค่าที่ไม่นิยามจะถือว่าไม่ผ่าน
- ใน JSON จำนวน FN รวมอยู่ที่ `aggregate.missed`

## Exit code ของ `bench`

| code | ความหมาย |
|---|---|
| 0 | ผลสมบูรณ์และผ่านเกณฑ์ที่ระบุ (ถ้าไม่ส่ง `--min-recall` / `--min-precision` จะไม่มีเกณฑ์คะแนน) |
| 1 | วัดผลไม่ได้ เช่น config หรือ manifest ผิด หรือ scanner ทำงานไม่ครบ ไม่มีคะแนนรวมให้ใช้ |
| 2 | ผลสมบูรณ์แต่ต่ำกว่าเกณฑ์ (เกณฑ์เป็นสัดส่วน 0–1) |

argument ที่ผิดรูปแบบ (flag ที่ไม่รู้จัก หรือเกณฑ์นอกช่วง 0–1) ถูกปฏิเสธตั้งแต่ตอนอ่าน command line และได้ exit code 2 เช่นกัน แยกจากการไม่ผ่านเกณฑ์ได้จาก stdout ที่ว่างและข้อความ error บน stderr

scanner ทุกตัวที่ fixture ระบุต้องรันหนึ่งครั้งและมีสถานะ `completed` ถ้าขาด ถูกข้าม สำเร็จบางส่วน ล้มเหลว หรือถูกปิดด้วย `skip` ใน config จะได้ exit code 1 ไม่นับเป็นผลที่สะอาด

## เขียน manifest

- ทุก fixture ต้องมีชื่อไม่ซ้ำ, `path` เป็นโฟลเดอร์แบบ relative ที่อยู่ใต้โฟลเดอร์ของ manifest และระบุ `scanners` อย่างน้อยหนึ่งตัว (รับเฉพาะ code scanner ในตัว)
- แต่ละ label ต้องมี `rule_id` หรือ `cve` ส่วน `severity`, `path` และ `line` (เริ่มที่ 1) ใช้จำกัดให้แคบลง และห้ามมี label ซ้ำกันทุกช่อง
- `path` ของ label คือ path เต็มนับจาก root ของ fixture เขียนด้วย `/` ต้องตรงกันทั้งหมด (`app.js` ไม่ตรงกับ `backup/app.js`) และห้ามออกนอก fixture
- ตัวอย่างที่ต้องสะอาดให้เขียน `expect = []` finding ใด ๆ ในชุดนั้นนับเป็น FP และชุดที่สะอาดจริงจะได้ recall / precision / F1 เป็น `N/A`
- เขียน label จากการอ่านโค้ดก่อนสแกน ไม่ปรับ label หรือ suppress ตามผลของ scanner

## ขอบเขตของผลวัด

คะแนนบอกเพียงว่า scanner ยังทำงานตรงกับชุดตัวอย่างนี้ ไม่ใช่อัตรา false positive ของทั้งโปรแกรม ไม่ใช่ความแม่นยำบนโค้ดจริงหรือชุดมาตรฐานสาธารณะ และไม่ใช่การรับรองระดับองค์กร ไม่ครอบคลุม dependency, host หรือ network scanner

## ชุดวัดคุณภาพการตรวจจับ (corpus)

[bench/corpus.toml](../bench/corpus.toml) วัด `sast` และ `secrets` แยกตามภาษาและชนิดช่องโหว่ ภาษาละสองชุด คือ `<lang>-vulnerable` ซึ่งมีช่องโหว่ที่ระบุ label ไว้ และ `<lang>-safe` ซึ่งเป็นโค้ดทำงานเดียวกันที่เขียนอย่างปลอดภัย (`expect = []`) ครอบคลุม JS, Python, Java, Go, PHP และ C# ในกลุ่ม SQLi, command injection, path traversal, SSRF, XSS, eval, open redirect และ deserialization เท่าที่ภาษานั้นมี ส่วน secrets มีทั้ง token รูปแบบเฉพาะของผู้ให้บริการและตัวอย่างที่ต้องไม่แจ้ง (อ้าง env, placeholder, ไฟล์ example)

```bash
cargo run --locked -- bench --manifest bench/corpus.toml
```

ตารางแสดงผลรายชุดและผลแยกตาม `rule_id` (JSON อยู่ที่ `classes`) เพื่อไม่ให้กลุ่มที่ทำได้ดีบังกลุ่มที่อ่อน ผลบน commit นี้คือ TP 51 / FP 0 / FN 0 (ก่อนปรับ scanner: recall 80.4%, precision 48.2%) ชุดนี้ไม่ใช่ CI gate เพราะโค้ดสังเคราะห์สั้นและตรงไปตรงมากว่าโค้ดจริง คะแนนเต็มบนชุดนี้ไม่ได้แปลว่าจะได้ผลเท่ากันบนโค้ดจริง

ข้อจำกัดที่รู้แล้วของ taint analyzer ซึ่งเป็นการวิเคราะห์ทีละบรรทัดแบบ heuristic:

- ไม่ติดตามข้ามฟังก์ชันหรือข้ามไฟล์
- การตรวจ path แบบ `if (!p.startsWith(root))` (รวม `strings.HasPrefix` และ `str_starts_with`) นับเป็นตัวกันเมื่อ path ถูก canonicalize ก่อน (`GetFullPath`, `getCanonicalPath`, `normalize`, `realpath`, `abspath`, `filepath.Clean`/`Abs`, `path.resolve`) และ branch ที่ตรวจไม่ผ่านต้องออกจาก handler (`return`/`throw`/`abort` …) ภายใน 3 statement ถัดไป ไม่ได้ตรวจว่า root ลงท้ายด้วยตัวคั่น path หรือไม่
- ค่าที่ได้จากการ lookup ในตารางหรือผลลัพธ์ของ sink ถือว่าไม่ปนเปื้อนแล้ว

กลับไป [README](../README.md)

## Independent Benchmark: OWASP BenchmarkJava v1.2 (2,740 test cases)

Measured with `reddog scan --mode code --offline` (Native Rust SAST + Taint engine only) against the official [OWASP BenchmarkJava v1.2](https://github.com/OWASP-Benchmark/BenchmarkJava) `expectedresults-1.2.csv` on 2026-12-09.

### Progress: Baseline vs. v0.5.1 vs. v0.6.0 (All 11 OWASP Categories Active)

| Metric | Initial Baseline | v0.5.1 | v0.6.0 | Delta (vs. v0.5.1) |
| --- | ---: | ---: | ---: | ---: |
| True Positives (TP) | 125 | 672 | **1,090** | +418 |
| False Positives (FP) | 49 | 156 | **42** | -114 |
| True Positive Rate (TPR / Recall) | 8.8% | 47.5% | **77.0%** | +29.5% |
| False Positive Rate (FPR) | 3.7% | 11.8% | **3.2%** | -8.6% |
| Precision | 71.8% | 81.2% | **96.3%** | +15.1% |
| F1 Score | 0.157 | 0.599 | **0.856** | +0.257 |
| **OWASP Score (Youden's J = TPR − FPR)** | **5.1%** | **35.7%** | **73.9%** | **+38.2%** |

### Breakdown by OWASP Category (v0.6.0)

| Category | CWE | TP | FN | FP | TN | TPR | FPR | Youden (TPR − FPR) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `securecookie` | 614 | 36 | 0 | 0 | 31 | 100.0% | 0.0% | **100.0%** |
| `weakrand` | 330 | 218 | 0 | 0 | 275 | 100.0% | 0.0% | **100.0%** |
| `xpathi` | 643 | 14 | 1 | 0 | 20 | 93.3% | 0.0% | **93.3%** |
| `cmdi` | 78 | 103 | 23 | 0 | 125 | 81.7% | 0.0% | **81.7%** |
| `sqli` | 89 | 215 | 57 | 0 | 232 | 79.0% | 0.0% | **79.0%** |
| `pathtraver` | 22 | 104 | 29 | 0 | 135 | 78.2% | 0.0% | **78.2%** |
| `ldapi` | 90 | 19 | 8 | 0 | 32 | 70.4% | 0.0% | **70.4%** |
| `hash` | 328 | 89 | 40 | 0 | 107 | 69.0% | 0.0% | **69.0%** |
| `xss` | 79 | 192 | 54 | 42 | 167 | 78.0% | 20.1% | **58.0%** |
| `crypto` | 327 | 72 | 58 | 0 | 116 | 55.4% | 0.0% | **55.4%** |
| `trustbound` | 501 | 28 | 55 | 0 | 43 | 33.7% | 0.0% | **33.7%** |
| **Overall** | — | **1,090** | **325** | **42** | **1,283** | **77.0%** | **3.2%** | **73.9%** |
