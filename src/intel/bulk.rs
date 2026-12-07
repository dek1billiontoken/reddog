//! Whole-ecosystem OSV exports (`<bucket>/<Ecosystem>/all.zip`), for
//! offline bundles and for networks where the OSV API is blocked but the
//! public export bucket is not. Advisories are filtered to the requested
//! release and re-serialized one per line into `osv-bulk/<name>.jsonl`.

use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use super::http::HttpClient;
use super::osv::Vuln;
use super::version::eco_key;

pub const DEFAULT_OSV_BULK_URL: &str = "https://osv-vulnerabilities.storage.googleapis.com";
/// The Ubuntu export is close to 1 GB compressed.
const MAX_ZIP_BYTES: usize = 2 * 1024 * 1024 * 1024;
const MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;
pub const BULK_DIR: &str = "osv-bulk";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BulkEntry {
    pub ecosystem: String,
    pub advisories: usize,
}

/// Validates a requested ecosystem (`Alpine`, `Ubuntu:24.04:LTS`,
/// `Red Hat:enterprise_linux:9`); it becomes part of a URL and a file name.
pub fn validate_spec(spec: &str) -> Result<&str> {
    let spec = spec.trim();
    if spec.is_empty()
        || spec.len() > 100
        || !spec
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | ':' | '_' | '-'))
        || spec.starts_with(['.', ':', '-'])
    {
        bail!("invalid OSV ecosystem {spec:?}");
    }
    Ok(spec)
}

/// Top-level export name: the part before the first `:`.
fn export_name(spec: &str) -> &str {
    spec.split(':').next().unwrap_or(spec).trim()
}

fn file_name(spec: &str) -> String {
    let s: String = spec
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{s}.jsonl")
}

pub fn bulk_path(intel_dir: &Path, spec: &str) -> PathBuf {
    intel_dir.join(BULK_DIR).join(file_name(spec))
}

/// Whether an advisory's ecosystem falls under the requested one: equal,
/// or a sub-ecosystem (`Red Hat:enterprise_linux:9::appstream` under
/// `Red Hat:enterprise_linux:9`, `Alpine:v3.20` under `Alpine`).
fn covers(spec_key: &str, eco: &str) -> bool {
    let k = eco_key(eco);
    k == spec_key
        || k.strip_prefix(spec_key)
            .is_some_and(|rest| rest.starts_with(':'))
        // OSV lists Ubuntu 26.04 under both `26.04` and `26.04:LTS`.
        || k.strip_suffix(":lts") == Some(spec_key)
        || spec_key.strip_suffix(":lts") == Some(k.as_str())
}

/// Keeps only the affected entries under `spec`, compacted to what reddog
/// reads; None when nothing is left. Ubuntu records carry per-package
/// binary lists of over a megabyte in `database_specific`.
pub fn filter_vuln(mut v: Vuln, spec: &str) -> Option<Vuln> {
    let key = eco_key(spec);
    v.affected.retain(|a| {
        a.package
            .as_ref()
            .is_some_and(|p| covers(&key, &p.ecosystem))
    });
    if v.affected.is_empty() {
        return None;
    }
    for a in &mut v.affected {
        a.database_specific = a.database_specific.take().and_then(|d| {
            let kept: serde_json::Map<String, serde_json::Value> = ["severity", "informational"]
                .iter()
                .filter_map(|k| {
                    d.get(*k)
                        .filter(|x| !x.is_null())
                        .map(|x| (k.to_string(), x.clone()))
                })
                .collect();
            (!kept.is_empty()).then_some(serde_json::Value::Object(kept))
        });
        // Only the vulnerable-symbol lists feed reachability.
        a.ecosystem_specific = a.ecosystem_specific.take().and_then(|d| {
            let kept: serde_json::Map<String, serde_json::Value> = ["imports", "affects"]
                .iter()
                .filter_map(|k| {
                    d.get(*k)
                        .filter(|x| !x.is_null())
                        .map(|x| (k.to_string(), x.clone()))
                })
                .collect();
            (!kept.is_empty()).then_some(serde_json::Value::Object(kept))
        });
        // Explicit version lists duplicate ordered ranges.
        if a.ranges
            .iter()
            .any(|r| matches!(r.kind.as_str(), "ECOSYSTEM" | "SEMVER"))
        {
            a.versions.clear();
        }
    }
    if v.details.chars().count() > 1000 {
        v.details = v.details.chars().take(1000).collect();
    }
    v.references.truncate(8);
    Some(v)
}

/// Whether a bulk file (`osv-bulk/<name>.jsonl`) can hold advisories for
/// any of `ecosystems`, judged by the export name it was written from.
pub fn file_may_cover(path: &Path, ecosystems: &[&str]) -> bool {
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return true;
    };
    ecosystems.iter().any(|e| {
        let top = file_name(export_name(e));
        let top = top.trim_end_matches(".jsonl");
        stem == top || stem.starts_with(&format!("{top}_"))
    })
}

/// Downloads one export and writes the filtered advisories. Returns the
/// number of advisories kept.
pub async fn sync_one(
    http: &HttpClient,
    base: &str,
    spec: &str,
    intel_dir: &Path,
) -> Result<BulkEntry> {
    let spec = validate_spec(spec)?;
    let url = format!(
        "{}/{}/all.zip",
        base.trim_end_matches('/'),
        export_name(spec).replace(' ', "%20")
    );
    let resp = http
        .get_with(&url, &[], MAX_ZIP_BYTES)
        .await
        .with_context(|| format!("downloading {url}"))?
        .ok()?;
    let mut lines = String::new();
    let mut kept = 0usize;
    for_each_entry(&resp.body, |name, data| {
        if !name.ends_with(".json") {
            return Ok(());
        }
        let Ok(v) = serde_json::from_slice::<Vuln>(data) else {
            return Ok(());
        };
        if let Some(v) = filter_vuln(v, spec) {
            lines.push_str(&serde_json::to_string(&v)?);
            lines.push('\n');
            kept += 1;
        }
        Ok(())
    })
    .with_context(|| format!("reading {url}"))?;
    let path = bulk_path(intel_dir, spec);
    std::fs::create_dir_all(path.parent().context("bulk path")?)?;
    // Replace atomically so a failed run never leaves half a file.
    let tmp = path.with_extension("jsonl.tmp");
    std::fs::write(&tmp, lines).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, &path).with_context(|| format!("writing {}", path.display()))?;
    Ok(BulkEntry {
        ecosystem: spec.to_string(),
        advisories: kept,
    })
}

// ------------------------------------------------------------- zip

fn le16(b: &[u8], o: usize) -> Option<u64> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?) as u64)
}
fn le32(b: &[u8], o: usize) -> Option<u64> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?) as u64)
}
fn le64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// Calls `f(name, contents)` for every stored or deflated file of a zip
/// archive (ZIP64 included), reading from the central directory.
pub fn for_each_entry(zip: &[u8], mut f: impl FnMut(&str, &[u8]) -> Result<()>) -> Result<usize> {
    let tail_start = zip.len().saturating_sub(65_557);
    let eocd = (tail_start..zip.len().saturating_sub(21))
        .rev()
        .find(|&i| le32(zip, i) == Some(0x0605_4b50))
        .context("not a zip archive")?;
    let mut count = le16(zip, eocd + 10).context("short eocd")?;
    let mut cd = le32(zip, eocd + 16).context("short eocd")?;
    if (count == 0xffff || cd == 0xffff_ffff) && eocd >= 20 {
        let loc = eocd - 20;
        if le32(zip, loc) == Some(0x0706_4b50) {
            let rec = le64(zip, loc + 8).context("short zip64 locator")? as usize;
            if le32(zip, rec) != Some(0x0606_4b50) {
                bail!("bad zip64 end record");
            }
            count = le64(zip, rec + 32).context("short zip64 record")?;
            cd = le64(zip, rec + 48).context("short zip64 record")?;
        }
    }
    let mut pos = usize::try_from(cd)?;
    let mut done = 0usize;
    for _ in 0..count {
        if le32(zip, pos) != Some(0x0201_4b50) {
            bail!("bad zip central directory");
        }
        let method = le16(zip, pos + 10).context("short entry")?;
        let mut csize = le32(zip, pos + 20).context("short entry")?;
        let mut usize_ = le32(zip, pos + 24).context("short entry")?;
        let nlen = le16(zip, pos + 28).context("short entry")? as usize;
        let elen = le16(zip, pos + 30).context("short entry")? as usize;
        let clen = le16(zip, pos + 32).context("short entry")? as usize;
        let mut local = le32(zip, pos + 42).context("short entry")?;
        let name = zip.get(pos + 46..pos + 46 + nlen).context("short entry")?;
        let name = String::from_utf8_lossy(name).into_owned();
        // ZIP64 extra field: the 0xffffffff values follow in this order.
        let extra = zip
            .get(pos + 46 + nlen..pos + 46 + nlen + elen)
            .context("short entry")?;
        let mut e = 0;
        while e + 4 <= extra.len() {
            let id = le16(extra, e).unwrap_or(0);
            let len = le16(extra, e + 2).unwrap_or(0) as usize;
            if id == 1 {
                let mut o = e + 4;
                for field in [&mut usize_, &mut csize, &mut local] {
                    if *field == 0xffff_ffff {
                        *field = le64(extra, o).context("short zip64 extra")?;
                        o += 8;
                    }
                }
            }
            e += 4 + len;
        }
        pos += 46 + nlen + elen + clen;

        let lh = usize::try_from(local)?;
        if le32(zip, lh) != Some(0x0403_4b50) {
            bail!("bad zip local header for {name}");
        }
        let start = lh
            + 30
            + le16(zip, lh + 26).context("short local header")? as usize
            + le16(zip, lh + 28).context("short local header")? as usize;
        let data = zip
            .get(start..start + usize::try_from(csize)?)
            .with_context(|| format!("truncated zip entry {name}"))?;
        if usize_ > MAX_ENTRY_BYTES {
            bail!("zip entry {name} too large");
        }
        match method {
            0 => f(&name, data)?,
            8 => {
                let mut out = Vec::with_capacity(usize_ as usize);
                flate2::read::DeflateDecoder::new(data)
                    .take(MAX_ENTRY_BYTES + 1)
                    .read_to_end(&mut out)
                    .with_context(|| format!("inflating {name}"))?;
                if out.len() as u64 > MAX_ENTRY_BYTES {
                    bail!("zip entry {name} too large");
                }
                f(&name, &out)?;
            }
            _ => continue,
        }
        done += 1;
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// Minimal zip writer (deflate, optional forced ZIP64 records).
    fn zip(files: &[(&str, &[u8])], zip64: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, data) in files {
            let mut enc =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(data).unwrap();
            let comp = enc.finish().unwrap();
            let off = out.len() as u32;
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&[20, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&comp);
            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&[20, 0, 20, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            cd.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&[0; 12]);
            cd.extend_from_slice(&off.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_off = out.len() as u64;
        out.extend_from_slice(&cd);
        if zip64 {
            let rec = out.len() as u64;
            out.extend_from_slice(&0x0606_4b50u32.to_le_bytes());
            out.extend_from_slice(&44u64.to_le_bytes());
            out.extend_from_slice(&[45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            out.extend_from_slice(&(files.len() as u64).to_le_bytes());
            out.extend_from_slice(&(files.len() as u64).to_le_bytes());
            out.extend_from_slice(&(cd.len() as u64).to_le_bytes());
            out.extend_from_slice(&cd_off.to_le_bytes());
            out.extend_from_slice(&0x0706_4b50u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&rec.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes());
        }
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        let n = if zip64 { 0xffff } else { files.len() as u16 };
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        let o = if zip64 { 0xffff_ffff } else { cd_off as u32 };
        out.extend_from_slice(&o.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn reads_plain_and_zip64_archives() {
        for z64 in [false, true] {
            let z = zip(&[("a.json", b"{\"id\":\"A\"}"), ("b.json", b"hello")], z64);
            let mut seen = Vec::new();
            let n = for_each_entry(&z, |name, data| {
                seen.push((name.to_string(), data.to_vec()));
                Ok(())
            })
            .unwrap();
            assert_eq!(n, 2);
            assert_eq!(seen[1], ("b.json".into(), b"hello".to_vec()));
        }
        assert!(for_each_entry(b"garbage", |_, _| Ok(())).is_err());
        let z = zip(&[("a.json", b"x")], false);
        for cut in 1..z.len() {
            let _ = for_each_entry(&z[..cut], |_, _| Ok(()));
        }
    }

    #[test]
    fn filters_to_requested_release() {
        let v: Vuln = serde_json::from_str(
            r#"{"id":"RHSA-1","affected":[
              {"package":{"name":"openssl","ecosystem":"Red Hat:enterprise_linux:9::baseos"}},
              {"package":{"name":"openssl","ecosystem":"Red Hat:enterprise_linux:8::baseos"}},
              {"package":{"name":"openssl","ecosystem":"Red Hat:enterprise_linux:90::baseos"}}]}"#,
        )
        .unwrap();
        let kept = filter_vuln(v.clone(), "Red Hat:enterprise_linux:9").unwrap();
        assert_eq!(kept.affected.len(), 1);
        assert_eq!(filter_vuln(v.clone(), "Red Hat").unwrap().affected.len(), 3);
        assert!(filter_vuln(v, "Red Hat:enterprise_linux:7").is_none());
        let u: Vuln = serde_json::from_str(
            r#"{"id":"USN-1","affected":[{"package":{"name":"x","ecosystem":"Ubuntu:26.04"}}]}"#,
        )
        .unwrap();
        assert!(filter_vuln(u, "Ubuntu:26.04:LTS").is_some());
    }

    #[test]
    fn compacts_to_fields_reddog_reads() {
        let v: Vuln = serde_json::from_str(
            r#"{"id":"USN-1","details":"d","affected":[{"package":{"name":"linux","ecosystem":"Ubuntu:22.04:LTS"},
              "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"5.15.0-100"}]}],
              "versions":["5.15.0-1","5.15.0-2"],
              "database_specific":{"severity":"high","binaries":[{"x":"y"}]},
              "ecosystem_specific":{"binaries":[{"a":"b"}],"imports":[{"path":"p"}]}}]}"#,
        )
        .unwrap();
        let c = filter_vuln(v, "Ubuntu:22.04:LTS").unwrap();
        let a = &c.affected[0];
        assert!(a.versions.is_empty());
        assert_eq!(
            a.database_specific
                .as_ref()
                .unwrap()
                .as_object()
                .unwrap()
                .len(),
            1
        );
        let es = a.ecosystem_specific.as_ref().unwrap();
        assert!(es.get("binaries").is_none() && es.get("imports").is_some());
    }

    #[test]
    fn spec_validation() {
        assert!(validate_spec("Red Hat:enterprise_linux:9").is_ok());
        assert!(validate_spec("../etc").is_err());
        assert!(validate_spec("Alpine/../x").is_err());
        assert!(validate_spec("a?b").is_err());
        assert_eq!(
            file_name("Red Hat:enterprise_linux:9"),
            "Red_Hat_enterprise_linux_9.jsonl"
        );
    }
}
