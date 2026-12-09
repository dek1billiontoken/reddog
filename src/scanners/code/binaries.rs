//! Native artifact analysis for Go, Rust, JVM and .NET binaries.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;

use flate2::read::{DeflateDecoder, ZlibDecoder};
use serde_json::Value;

use super::{
    inventory::{self, Package},
    walk,
};

const MAX_FILE: u64 = 256 * 1024 * 1024;
const MAX_SECTION: usize = 64 * 1024 * 1024;
const MAX_ZIP_TOTAL: usize = 256 * 1024 * 1024;
const MAX_NESTED: usize = 4;
const GO_MAGIC: &[u8] = b"\xff Go buildinf:";
/// Go's `buildInfoHeaderSize`: magic (14) + pointer size + flags, padded to
/// 32 bytes; inline (Go 1.18+) strings start right after it.
const GO_HEADER: usize = 32;

#[derive(Debug, Default)]
pub struct BinaryInventory {
    pub packages: Vec<Package>,
    pub notes: Vec<String>,
}

/// Collect packages embedded in native binaries and JVM/.NET artifacts.
pub fn collect(roots: &[PathBuf], include_ignored: bool) -> BinaryInventory {
    let mut packages = BTreeSet::new();
    let mut notes = BTreeSet::new();
    for root in roots {
        for path in walk::files(root, include_ignored) {
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            if meta.len() > MAX_FILE {
                if candidate(&path, &[]) {
                    notes.insert(format!(
                        "{}: skipped binary artifact over 256 MiB",
                        walk::display(root, &path)
                    ));
                }
                continue;
            }
            // Decide from the name, or the first 4 bytes for extensionless
            // files, before reading the whole file.
            let named = candidate(&path, &[]);
            if !named {
                if path.extension().is_some() {
                    continue;
                }
                let mut magic = [0u8; 4];
                let sniffed = std::fs::File::open(&path)
                    .and_then(|mut f| f.read_exact(&mut magic))
                    .is_ok();
                if !sniffed || !binary_magic(&magic) {
                    continue;
                }
            }
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let source = walk::display(root, &path);
            let parsed = parse_artifact(&bytes, &source);
            packages.extend(parsed);
        }
    }
    BinaryInventory {
        packages: packages.into_iter().collect(),
        notes: notes.into_iter().collect(),
    }
}

fn candidate(path: &Path, bytes: &[u8]) -> bool {
    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    [
        ".jar",
        ".war",
        ".ear",
        ".deps.json",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
    ]
    .iter()
    .any(|ext| name.ends_with(ext))
        || (path.extension().is_none() && binary_magic(bytes))
}

fn binary_magic(b: &[u8]) -> bool {
    b.starts_with(b"MZ")
        || b.starts_with(b"\x7fELF")
        || b.starts_with(&[0xfe, 0xed, 0xfa, 0xce])
        || b.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
        || b.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        || b.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
}

fn parse_artifact(bytes: &[u8], source: &str) -> Vec<Package> {
    let mut out = Vec::new();
    out.extend(parse_go(bytes, source));
    out.extend(parse_auditable(bytes, source));
    if binary_magic(bytes) {
        out.extend(parse_native_strings(bytes, source));
    }
    if source.to_ascii_lowercase().ends_with(".deps.json") {
        out.extend(parse_deps_json(bytes, source));
    }
    if bytes.starts_with(b"PK\x03\x04") {
        out.extend(parse_jar(bytes, source, 0, &mut 0));
    }
    out
}

/// Extract Go modules from the inline-string buildinfo format used since Go 1.18.
/// Older pointer-based layouts are skipped because their addresses require loader mapping.
pub fn parse_go(bytes: &[u8], source: &str) -> Vec<Package> {
    let Some(pos) = find(bytes, GO_MAGIC) else {
        return Vec::new();
    };
    let Some(h) = bytes.get(pos + GO_MAGIC.len()..pos + GO_MAGIC.len() + 2) else {
        return Vec::new();
    };
    let flags = h[1];
    if flags & 0x2 == 0 {
        return Vec::new();
    }
    let mut i = pos + GO_HEADER;
    let Some(version) = read_go_string(bytes, &mut i) else {
        return Vec::new();
    };
    let Some(modinfo) = read_go_string(bytes, &mut i) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(modinfo);
    let mut entries: Vec<(String, String)> = Vec::new();
    // `debug.BuildInfo` text: "dep\t<path>\t<version>\t<sum>", and a module
    // replacement is the *next* line: "=>\t<path>\t<version>\t<sum>".
    for line in text.lines().map(|s| s.trim_matches(['\u{0}', ' ', '\r'])) {
        let mut fields = line.split('\t');
        match fields.next().unwrap_or("") {
            "mod" | "dep" => {
                if let (Some(name), Some(ver)) = (fields.next(), fields.next()) {
                    entries.push((name.to_string(), ver.to_string()));
                }
            }
            "=>" => {
                if let (Some(last), Some(name), Some(ver)) =
                    (entries.last_mut(), fields.next(), fields.next())
                {
                    // Local-path replacements carry no version; keep the original.
                    if !ver.is_empty() {
                        *last = (name.to_string(), ver.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for (name, ver) in entries {
        if !ver.is_empty() && ver != "(devel)" {
            out.push(inventory::pkg("Go", &name, &ver, source));
        }
    }
    let version = String::from_utf8_lossy(version);
    // e.g. "go1.22.1" or "go1.22.1 X:boringcrypto".
    if let Some(ver) = version
        .split_whitespace()
        .next()
        .and_then(|v| v.strip_prefix("go"))
    {
        out.push(inventory::pkg("Go", "stdlib", ver, source));
    }
    out
}

fn read_go_string<'a>(b: &'a [u8], i: &mut usize) -> Option<&'a [u8]> {
    let (len, n) = read_uvarint(b.get(*i..)?)?;
    *i = i.checked_add(n)?;
    let end = i.checked_add(usize::try_from(len).ok()?)?;
    let value = b.get(*i..end)?;
    *i = end;
    Some(value)
}

fn read_uvarint(b: &[u8]) -> Option<(u64, usize)> {
    let mut n = 0u64;
    for (i, byte) in b.iter().copied().take(10).enumerate() {
        if i == 9 && byte > 1 {
            return None;
        }
        n |= u64::from(byte & 0x7f).checked_shl((i * 7) as u32)?;
        if byte < 0x80 {
            return Some((n, i + 1));
        }
    }
    None
}

/// Parse cargo-auditable's zlib compressed `.dep-v0` payload.
pub fn parse_auditable(bytes: &[u8], source: &str) -> Vec<Package> {
    let mut out = Vec::new();
    // cargo-auditable writes exactly one `.dep-v0`; only the first match is
    // read, so crafted headers listing it thousands of times cost nothing.
    if let Some(section) = section(bytes, b".dep-v0") {
        let Ok(json) = inflate_limited(section, MAX_SECTION) else {
            return out;
        };
        let Ok(doc) = serde_json::from_slice::<Value>(&json) else {
            return out;
        };
        let Some(list) = doc.get("packages").and_then(Value::as_array) else {
            return out;
        };
        for p in list {
            if p.get("kind").and_then(Value::as_str) != Some("registry") {
                continue;
            }
            let Some(name) = p.get("name").and_then(Value::as_str) else {
                continue;
            };
            let Some(version) = p.get("version").and_then(Value::as_str) else {
                continue;
            };
            let registry = p.get("source").and_then(Value::as_str).unwrap_or("");
            if registry.contains("crates.io") || registry.contains("index.crates.io") {
                out.push(inventory::pkg("crates.io", name, version, source));
            }
        }
    }
    out
}

fn inflate_limited(input: &[u8], cap: usize) -> std::io::Result<Vec<u8>> {
    let mut decoder = ZlibDecoder::new(input);
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = decoder.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > cap {
            return Err(std::io::Error::other("decompressed section exceeds limit"));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

fn section<'a>(bytes: &'a [u8], wanted: &[u8]) -> Option<&'a [u8]> {
    if bytes.starts_with(b"\x7fELF") {
        return elf_section(bytes, wanted);
    }
    if bytes.starts_with(b"MZ") {
        return pe_section(bytes, wanted);
    }
    macho_section(bytes, wanted)
}

fn slice(bytes: &[u8], off: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(off).ok()?;
    let len = usize::try_from(size).ok()?;
    bytes.get(start..start.checked_add(len)?)
}
fn u16at(b: &[u8], o: usize, le: bool) -> Option<u16> {
    let a: [u8; 2] = b.get(o..o + 2)?.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(a)
    } else {
        u16::from_be_bytes(a)
    })
}
fn u32at(b: &[u8], o: usize, le: bool) -> Option<u32> {
    let a: [u8; 4] = b.get(o..o + 4)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(a)
    } else {
        u32::from_be_bytes(a)
    })
}
fn u64at(b: &[u8], o: usize, le: bool) -> Option<u64> {
    let a: [u8; 8] = b.get(o..o + 8)?.try_into().ok()?;
    Some(if le {
        u64::from_le_bytes(a)
    } else {
        u64::from_be_bytes(a)
    })
}
fn cstr(b: &[u8]) -> &[u8] {
    &b[..b.iter().position(|x| *x == 0).unwrap_or(b.len())]
}

fn elf_section<'a>(b: &'a [u8], wanted: &[u8]) -> Option<&'a [u8]> {
    if b.len() < 64 {
        return None;
    }
    let class = b[4];
    let le = match b[5] {
        1 => true,
        2 => false,
        _ => return None,
    };
    let (off, ent, num, stridx) = if class == 2 {
        (
            u64at(b, 40, le).unwrap_or(u64::MAX),
            u16at(b, 58, le).unwrap_or(0),
            u16at(b, 60, le).unwrap_or(0),
            u16at(b, 62, le).unwrap_or(0),
        )
    } else if class == 1 {
        (
            u64::from(u32at(b, 32, le).unwrap_or(u32::MAX)),
            u16at(b, 46, le).unwrap_or(0),
            u16at(b, 48, le).unwrap_or(0),
            u16at(b, 50, le).unwrap_or(0),
        )
    } else {
        return None;
    };
    if num == 0 || ent == 0 || num > 4096 || stridx >= num {
        return None;
    }
    let get = |idx: u16| -> Option<(u32, u64, u64)> {
        let base = usize::try_from(off)
            .ok()?
            .checked_add(usize::from(idx).checked_mul(usize::from(ent))?)?;
        let end = base.checked_add(usize::from(ent))?;
        let x = b.get(base..end)?;
        let name = u32at(x, 0, le)?;
        let (so, sz) = if class == 2 {
            (u64at(x, 24, le)?, u64at(x, 32, le)?)
        } else {
            (u64::from(u32at(x, 16, le)?), u64::from(u32at(x, 20, le)?))
        };
        Some((name, so, sz))
    };
    let (_, no, ns) = get(stridx)?;
    let names = slice(b, no, ns)?;
    for idx in 0..num {
        let Some((name, so, sz)) = get(idx) else {
            break;
        };
        let Some(n) = usize::try_from(name).ok().and_then(|i| names.get(i..)) else {
            continue;
        };
        if cstr(n) == wanted
            && sz <= MAX_SECTION as u64
            && let Some(s) = slice(b, so, sz)
        {
            return Some(s);
        }
    }
    None
}

fn pe_section<'a>(b: &'a [u8], wanted: &[u8]) -> Option<&'a [u8]> {
    let peoff = u32at(b, 0x3c, true)? as usize;
    if b.get(peoff..peoff + 4) != Some(b"PE\0\0") {
        return None;
    }
    let nsec = u16at(b, peoff + 6, true)?;
    let opt = u16at(b, peoff + 20, true).unwrap_or(0) as usize;
    if nsec > 4096 {
        return None;
    }
    let base = peoff.saturating_add(24).saturating_add(opt);
    for i in 0..nsec {
        let p = base + usize::from(i) * 40;
        let Some(s) = b.get(p..p + 40) else { break };
        if cstr(&s[..8]) == wanted {
            let size = u32at(s, 16, true).unwrap_or(0);
            let off = u32at(s, 20, true).unwrap_or(u32::MAX);
            if size as usize <= MAX_SECTION
                && let Some(x) = slice(b, u64::from(off), u64::from(size))
            {
                return Some(x);
            }
        }
    }
    None
}

fn macho_section<'a>(b: &'a [u8], wanted: &[u8]) -> Option<&'a [u8]> {
    if b.len() < 28 {
        return None;
    }
    let (le, is64) = match b.get(..4) {
        Some([0xce, 0xfa, 0xed, 0xfe]) => (true, false),
        Some([0xcf, 0xfa, 0xed, 0xfe]) => (true, true),
        Some([0xfe, 0xed, 0xfa, 0xce]) => (false, false),
        Some([0xfe, 0xed, 0xfa, 0xcf]) => (false, true),
        _ => return None,
    };
    let header = if is64 { 32 } else { 28 };
    let n = u32at(b, 16, le).unwrap_or(u32::MAX);
    if n > 4096 {
        return None;
    }
    let mut pos = header;
    for _ in 0..n {
        let Some(cmd) = u32at(b, pos, le) else { break };
        let Some(sz) = u32at(b, pos + 4, le).map(|x| x as usize) else {
            break;
        };
        if sz < 8 || pos.checked_add(sz).is_none_or(|e| e > b.len()) {
            break;
        }
        if cmd == if is64 { 0x19 } else { 1 } {
            let seg = if is64 { 72 } else { 56 };
            let sect = if is64 { 80 } else { 68 };
            let count = u32at(b, pos + if is64 { 64 } else { 48 }, le).unwrap_or(0);
            if count > 4096 {
                break;
            }
            for j in 0..count {
                let p = pos + seg + j as usize * sect;
                if p + sect > pos + sz {
                    break;
                }
                let name = cstr(&b[p..p + 16]);
                let segment = cstr(&b[p + 16..p + 32]);
                let target = wanted == b".dep-v0" && name == b".dep-v0" && segment == b"__DATA";
                if target {
                    let (size, off) = if is64 {
                        (
                            u64at(b, p + 40, le).unwrap_or(0),
                            u32at(b, p + 48, le).unwrap_or(u32::MAX),
                        )
                    } else {
                        (
                            u64::from(u32at(b, p + 36, le).unwrap_or(0)),
                            u32at(b, p + 40, le).unwrap_or(u32::MAX),
                        )
                    };
                    if size <= MAX_SECTION as u64
                        && let Some(s) = slice(b, u64::from(off), size)
                    {
                        return Some(s);
                    }
                }
            }
        }
        pos += sz;
    }
    None
}

/// Parse a .NET runtime deps manifest.
pub fn parse_deps_json(bytes: &[u8], source: &str) -> Vec<Package> {
    let Ok(doc) = serde_json::from_slice::<Value>(bytes) else {
        return Vec::new();
    };
    doc.get("libraries")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(key, meta)| {
            if meta.get("type").and_then(Value::as_str) != Some("package") {
                return None;
            }
            let (name, version) = key.rsplit_once('/')?;
            if name.is_empty() || version.is_empty() {
                return None;
            }
            Some(inventory::pkg("NuGet", name, version, source))
        })
        .collect()
}

fn parse_jar(bytes: &[u8], source: &str, depth: usize, total: &mut usize) -> Vec<Package> {
    if depth > MAX_NESTED || *total >= MAX_ZIP_TOTAL {
        return Vec::new();
    }
    let entries = zip_entries(
        bytes,
        MAX_ZIP_TOTAL.saturating_sub(*total),
        wanted_jar_entry,
    );
    let mut out = Vec::new();
    let mut manifest = None;
    let mut nested = Vec::new();
    for (name, data) in entries {
        *total = total.saturating_add(data.len());
        if *total > MAX_ZIP_TOTAL {
            break;
        }
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("meta-inf/maven/") && lower.ends_with("/pom.properties") {
            if let Ok(s) = std::str::from_utf8(&data) {
                let props = properties(s);
                if let (Some(g), Some(a), Some(v)) = (
                    props.get("groupId"),
                    props.get("artifactId"),
                    props.get("version"),
                ) {
                    out.push(inventory::pkg("Maven", &format!("{g}:{a}"), v, source));
                }
            }
        } else if lower == "meta-inf/manifest.mf" {
            manifest = String::from_utf8(data).ok();
        } else if (lower.starts_with("boot-inf/lib/") || lower.starts_with("web-inf/lib/"))
            && lower.ends_with(".jar")
        {
            nested.push((name, data));
        }
    }
    if out.is_empty()
        && let Some(m) = manifest
    {
        let p = manifest_props(&m);
        if let (Some(n), Some(v)) = (p.0, p.1) {
            let mut package = inventory::pkg("Maven", &n, &v, source);
            package.purl_qualifiers = Some("confidence=low".to_string());
            out.push(package);
        }
    }
    for (name, data) in nested {
        if depth < MAX_NESTED {
            let nested_source = format!("{source}!/{name}");
            out.extend(parse_jar(&data, &nested_source, depth + 1, total));
        }
    }
    out
}

/// JAR entries that carry component identity; class files are never inflated.
fn wanted_jar_entry(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    (lower.starts_with("meta-inf/maven/") && lower.ends_with("/pom.properties"))
        || lower == "meta-inf/manifest.mf"
        || ((lower.starts_with("boot-inf/lib/") || lower.starts_with("web-inf/lib/"))
            && lower.ends_with(".jar"))
}

fn zip_entries(
    b: &[u8],
    decompressed_cap: usize,
    wanted: impl Fn(&str) -> bool,
) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let start = b.len().saturating_sub(65557);
    let Some(eocd_rel) = b
        .get(start..)
        .and_then(|x| x.windows(4).rposition(|w| w == b"PK\x05\x06"))
    else {
        return out;
    };
    let e = start + eocd_rel;
    let count = u16at(b, e + 10, true).unwrap_or(0);
    let mut pos = u32at(b, e + 16, true).unwrap_or(u32::MAX) as usize;
    if count > 8192 {
        return out;
    }
    // One budget for the whole archive: a zip bomb cannot reset it per entry,
    // and entries that point at the same local header are inflated once.
    let mut remaining = decompressed_cap;
    let mut seen_offsets = std::collections::HashSet::new();
    for _ in 0..count {
        if b.get(pos..pos + 4) != Some(b"PK\x01\x02") {
            break;
        }
        let method = u16at(b, pos + 10, true).unwrap_or(99);
        let csize = u32at(b, pos + 20, true).unwrap_or(u32::MAX) as usize;
        let n = u16at(b, pos + 28, true).unwrap_or(0) as usize;
        let x = u16at(b, pos + 30, true).unwrap_or(0) as usize;
        let c = u16at(b, pos + 32, true).unwrap_or(0) as usize;
        let lo = u32at(b, pos + 42, true).unwrap_or(u32::MAX) as usize;
        let Some(name) = b
            .get(pos + 46..pos + 46 + n)
            .and_then(|s| std::str::from_utf8(s).ok())
            .map(str::to_string)
        else {
            break;
        };
        let next = pos.saturating_add(46 + n + x + c);
        if !wanted(&name) || !seen_offsets.insert(lo) {
            pos = next;
            continue;
        }
        let Some(lh) = b.get(lo..lo + 30) else { break };
        if lh.get(..4) != Some(b"PK\x03\x04") {
            break;
        }
        let ln = u16at(lh, 26, true).unwrap_or(0) as usize;
        let lx = u16at(lh, 28, true).unwrap_or(0) as usize;
        let data_start = lo + 30 + ln + lx;
        let Some(comp) = b.get(data_start..data_start.saturating_add(csize)) else {
            break;
        };
        let data = match method {
            0 => Some(comp.to_vec()),
            8 => {
                let d = DeflateDecoder::new(comp);
                let mut v = Vec::new();
                // A corrupt entry is skipped; only the budget ends the walk.
                d.take(remaining as u64 + 1)
                    .read_to_end(&mut v)
                    .ok()
                    .map(|_| v)
            }
            _ => None,
        };
        if let Some(data) = data {
            // Over budget: stop rather than keep inflating later entries.
            if data.len() > remaining {
                break;
            }
            remaining -= data.len();
            out.push((name, data));
        }
        pos = next;
    }
    out
}
fn properties(s: &str) -> std::collections::HashMap<String, String> {
    s.lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.is_empty() || l.starts_with('#') || l.starts_with('!') {
                return None;
            }
            let (k, v) = l.split_once('=').or_else(|| l.split_once(':'))?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}
fn manifest_props(s: &str) -> (Option<String>, Option<String>) {
    let mut title = None;
    let mut version = None;
    let mut bundle = None;
    for l in s.lines() {
        let line = l.trim();
        if let Some(v) = line.strip_prefix("Implementation-Title:") {
            title = Some(v.trim().to_string())
        } else if let Some(v) = line.strip_prefix("Implementation-Version:") {
            version = Some(v.trim().to_string())
        } else if let Some(v) = line.strip_prefix("Bundle-SymbolicName:") {
            bundle = Some(v.split(';').next().unwrap_or("").trim().to_string())
        } else if let Some(v) = line.strip_prefix("Bundle-Version:") {
            version = Some(v.trim().to_string())
        }
    }
    (bundle.or(title), version)
}
fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

struct NativeSig {
    name: &'static str,
    re: Regex,
    license: fn(&str) -> &'static str,
}

fn native_sigs() -> &'static [NativeSig] {
    static SIGS: OnceLock<Vec<NativeSig>> = OnceLock::new();
    SIGS.get_or_init(|| {
        vec![
            NativeSig {
                name: "openssl",
                re: Regex::new(r"\bOpenSSL ([0-9]+\.[0-9]+\.[0-9]+[a-z]?)(?:\s|$)").unwrap(),
                license: |v| {
                    if v.starts_with("3.") || v.starts_with("4.") {
                        "Apache-2.0"
                    } else {
                        "OpenSSL"
                    }
                },
            },
            NativeSig {
                name: "zlib",
                re: Regex::new(
                    r"\b(?:in|de)flate ([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?) Copyright 1995-",
                )
                .unwrap(),
                license: |_| "Zlib",
            },
            NativeSig {
                name: "curl",
                re: Regex::new(r"\blibcurl/([0-9]+\.[0-9]+\.[0-9]+)\b").unwrap(),
                license: |_| "curl",
            },
            NativeSig {
                name: "libpng",
                re: Regex::new(r"\blibpng version ([0-9]+\.[0-9]+\.[0-9]+)\b").unwrap(),
                license: |_| "libpng-2.0",
            },
            NativeSig {
                name: "libxml2",
                re: Regex::new(r"\blibxml2[- ]([0-9]+\.[0-9]+\.[0-9]+)\b").unwrap(),
                license: |_| "MIT",
            },
            NativeSig {
                name: "busybox",
                re: Regex::new(r"\bBusyBox v([0-9]+\.[0-9]+\.[0-9]+)\b").unwrap(),
                license: |_| "GPL-2.0-only",
            },
            NativeSig {
                name: "expat",
                re: Regex::new(r"\bexpat_([0-9]+\.[0-9]+\.[0-9]+)\b").unwrap(),
                license: |_| "MIT",
            },
            NativeSig {
                name: "pcre2",
                re: Regex::new(r"\bPCRE2 ([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b").unwrap(),
                license: |_| "BSD-3-Clause",
            },
            NativeSig {
                name: "nghttp2",
                re: Regex::new(r"\bnghttp2/([0-9]+\.[0-9]+\.[0-9]+)\b").unwrap(),
                license: |_| "MIT",
            },
            NativeSig {
                name: "openssh",
                re: Regex::new(r"\bOpenSSH_([0-9]+\.[0-9]+p[0-9]+)\b").unwrap(),
                license: |_| "ISC",
            },
            NativeSig {
                name: "libjpeg-turbo",
                re: Regex::new(r"\blibjpeg-turbo version ([0-9]+\.[0-9]+\.[0-9]+)\b").unwrap(),
                license: |_| "IJG",
            },
            NativeSig {
                name: "mbedtls",
                re: Regex::new(r"\b[Mm]bed TLS ([0-9]+\.[0-9]+\.[0-9]+)\b").unwrap(),
                license: |_| "Apache-2.0 OR GPL-2.0-or-later",
            },
            NativeSig {
                name: "libssh2",
                re: Regex::new(r"\blibssh2/([0-9]+\.[0-9]+\.[0-9]+)\b").unwrap(),
                license: |_| "BSD-3-Clause",
            },
            NativeSig {
                name: "c-ares",
                re: Regex::new(r"\bc-ares ([0-9]+\.[0-9]+\.[0-9]+)\b").unwrap(),
                license: |_| "MIT",
            },
            NativeSig {
                name: "sqlite",
                re: Regex::new(r"\bSQLite ([0-9]+\.[0-9]+\.[0-9]+)\b").unwrap(),
                license: |_| "blessing",
            },
        ]
    })
}

fn sqlite_source_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(3\.[0-9]+\.[0-9]+) [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\b")
            .unwrap()
    })
}

/// Iterate contiguous printable ASCII runs of length >= `min_len` without
/// allocating.
fn ascii_strings(bytes: &[u8], min_len: usize) -> impl Iterator<Item = &str> {
    let mut i = 0usize;
    std::iter::from_fn(move || {
        while i < bytes.len() {
            while i < bytes.len() && !(0x20..=0x7e).contains(&bytes[i]) {
                i += 1;
            }
            let start = i;
            while i < bytes.len() && (0x20..=0x7e).contains(&bytes[i]) {
                i += 1;
            }
            if i - start >= min_len
                && let Ok(s) = std::str::from_utf8(&bytes[start..i])
            {
                return Some(s);
            }
        }
        None
    })
}

/// Fingerprint statically or dynamically embedded C/C++ libraries inside
/// native ELF, PE, and Mach-O binaries (including stripped binaries) via
/// high-confidence version banners in read-only string tables.
pub(crate) fn parse_native_strings(bytes: &[u8], source: &str) -> Vec<Package> {
    let sigs = native_sigs();
    let sqlite_re = sqlite_source_id_re();
    let mut found: BTreeSet<(&'static str, String, &'static str)> = BTreeSet::new();
    let mut has_sqlite_marker = false;
    let mut sqlite_candidate: Option<String> = None;

    for s in ascii_strings(bytes, 8) {
        if !has_sqlite_marker
            && (s.contains("SQLite format 3")
                || s.contains("sqlite3_")
                || s.contains("sqlite_master"))
        {
            has_sqlite_marker = true;
        }
        if sqlite_candidate.is_none()
            && let Some(c) = sqlite_re.captures(s)
        {
            sqlite_candidate = Some(c[1].to_string());
        }
        for sig in sigs {
            if let Some(c) = sig.re.captures(s) {
                let ver = c[1].to_string();
                let lic = (sig.license)(&ver);
                found.insert((sig.name, ver, lic));
            }
        }
    }

    if has_sqlite_marker
        && let Some(ver) = sqlite_candidate
        && !found.iter().any(|(n, _, _)| *n == "sqlite")
    {
        found.insert(("sqlite", ver, "blessing"));
    }

    found
        .into_iter()
        .map(|(name, version, lic)| Package {
            ecosystem: "generic",
            name: name.to_string(),
            version,
            source: source.to_string(),
            license: Some(lic.to_string()),
            purl_qualifiers: Some("evidence=binary-strings".to_string()),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    fn go_str(out: &mut Vec<u8>, s: &[u8]) {
        let n = s.len() as u64;
        let mut v = n;
        while v >= 0x80 {
            out.push((v as u8) | 0x80);
            v >>= 7
        }
        out.push(v as u8);
        out.extend_from_slice(s)
    }
    #[test]
    fn parses_go_inline() {
        let mut b = GO_MAGIC.to_vec();
        b.extend_from_slice(&[8, 2]);
        b.resize(GO_HEADER, 0);
        go_str(&mut b, b"go1.23.4");
        go_str(
            &mut b,
            b"\npath\texample/app\nmod\texample/app\tv1.0.0\t\n dep\texample/lib\tv2.1.0\t\n",
        );
        let p = parse_go(&b, "app");
        assert!(
            p.iter()
                .any(|x| x.name == "stdlib" && x.version == "1.23.4")
        );
        assert!(
            p.iter()
                .any(|x| x.name == "example/app" && x.version == "v1.0.0")
        );
        assert!(p.iter().any(|x| x.name == "example/lib"));
    }
    #[test]
    fn go_replacement_uses_replacement_identity() {
        let mut b = GO_MAGIC.to_vec();
        b.extend_from_slice(&[8, 2]);
        b.resize(GO_HEADER, 0);
        go_str(&mut b, b"go1.24.0");
        go_str(
            &mut b,
            b"dep\told.example/lib\tv1.0.0\th1:sum\n=>\tnew.example/lib\tv2.0.0\th1:sum\n\
dep\tlocal.example/x\tv0.1.0\th1:sum\n=>\t../x\t\t\nmod\texample/app\t(devel)\t\n",
        );
        let p = parse_go(&b, "app");
        assert!(
            p.iter()
                .any(|x| x.name == "new.example/lib" && x.version == "v2.0.0")
        );
        assert!(!p.iter().any(|x| x.name == "old.example/lib"));
        // Local-path replacement keeps the required module; (devel) is skipped.
        assert!(
            p.iter()
                .any(|x| x.name == "local.example/x" && x.version == "v0.1.0")
        );
        assert!(!p.iter().any(|x| x.version == "(devel)"));
    }
    #[test]
    fn truncated_go_is_safe() {
        assert!(parse_go(GO_MAGIC, "x").is_empty());
        assert!(parse_go(b"\x7fELF\0", "x").is_empty());
    }
    #[test]
    fn deps_json_packages() {
        let b=br#"{"libraries":{"Newtonsoft.Json/13.0.1":{"type":"package"},"App/1.0.0":{"type":"project"}}}"#;
        let p = parse_deps_json(b, "app.deps.json");
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].ecosystem, "NuGet");
    }
    #[test]
    fn auditable_elf_section() {
        let json=br#"{"packages":[{"name":"serde","version":"1.0.0","source":"registry+https://github.com/rust-lang/crates.io-index","kind":"registry"}]}"#;
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(json).unwrap();
        let z = z.finish().unwrap();
        let elf = minimal_elf(&z);
        let p = parse_auditable(&elf, "x");
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].name, "serde");
    }
    fn minimal_elf(data: &[u8]) -> Vec<u8> {
        let names = b"\0.shstrtab\0.dep-v0\0";
        let shoff = 64;
        let namesoff = shoff + 3 * 64;
        let dataoff = namesoff + names.len();
        let mut b = vec![0u8; dataoff + data.len()];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        b[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        b[58..60].copy_from_slice(&64u16.to_le_bytes());
        b[60..62].copy_from_slice(&3u16.to_le_bytes());
        b[62..64].copy_from_slice(&1u16.to_le_bytes());
        let n = shoff + 64;
        b[n..n + 4].copy_from_slice(&1u32.to_le_bytes());
        b[n + 24..n + 32].copy_from_slice(&(namesoff as u64).to_le_bytes());
        b[n + 32..n + 40].copy_from_slice(&(names.len() as u64).to_le_bytes());
        let d = shoff + 128;
        b[d..d + 4].copy_from_slice(&11u32.to_le_bytes());
        b[d + 24..d + 32].copy_from_slice(&(dataoff as u64).to_le_bytes());
        b[d + 32..d + 40].copy_from_slice(&(data.len() as u64).to_le_bytes());
        b[namesoff..namesoff + names.len()].copy_from_slice(names);
        b[dataoff..].copy_from_slice(data);
        b
    }
    #[test]
    fn zip_stored_deflated_nested() {
        let nested = zip_fixture(&[(
            "META-INF/maven/a/b/pom.properties",
            b"groupId=a\nartifactId=b\nversion=1.2\n",
            0,
        )]);
        let outer = zip_fixture(&[
            (
                "META-INF/maven/c/d/pom.properties",
                b"groupId=c\nartifactId=d\nversion=2.0\n",
                8,
            ),
            ("BOOT-INF/lib/n.jar", &nested, 0),
            ("com/example/App.class", b"\xca\xfe\xba\xbe", 8),
        ]);
        let entries = zip_entries(&outer, MAX_ZIP_TOTAL, wanted_jar_entry);
        // Class files are skipped without being inflated.
        assert_eq!(
            entries.len(),
            2,
            "entries: {:?}",
            entries.iter().map(|e| &e.0).collect::<Vec<_>>()
        );
        let mut total = 0;
        let p = parse_jar(&outer, "x.jar", 0, &mut total);
        assert!(p.iter().any(|x| x.name == "c:d"));
        assert!(
            p.iter()
                .any(|x| x.name == "a:b" && x.source.contains("!/BOOT-INF/lib/n.jar"))
        );
    }
    #[test]
    fn zip_budget_is_shared_across_entries() {
        let big = vec![b'a'; 600];
        let z = zip_fixture(&[
            ("META-INF/maven/a/b/pom.properties", &big, 8),
            ("META-INF/maven/c/d/pom.properties", &big, 8),
        ]);
        // Each entry fits the cap alone, but not both together.
        assert_eq!(zip_entries(&z, 1000, wanted_jar_entry).len(), 1);
        assert_eq!(zip_entries(&z, 1200, wanted_jar_entry).len(), 2);
    }
    fn zip_fixture(entries: &[(&str, &[u8], u16)]) -> Vec<u8> {
        let mut b = Vec::new();
        let mut central = Vec::new();
        for (name, data, method) in entries {
            let start = b.len() as u32;
            let compressed = if *method == 8 {
                let mut d =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                d.write_all(data).unwrap();
                d.finish().unwrap()
            } else {
                data.to_vec()
            };
            b.extend_from_slice(b"PK\x03\x04");
            b.extend_from_slice(&20u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&method.to_le_bytes());
            b.extend_from_slice(&[0; 8]);
            b.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            b.extend_from_slice(&(data.len() as u32).to_le_bytes());
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(name.as_bytes());
            b.extend_from_slice(&compressed);
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&[20, 0, 20, 0, 0, 0]);
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&[0; 8]);
            central.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0; 12]);
            central.extend_from_slice(&start.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let co = b.len() as u32;
        b.extend_from_slice(&central);
        let cs = central.len() as u32;
        b.extend_from_slice(b"PK\x05\x06");
        b.extend_from_slice(&[0; 4]);
        b.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        b.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        b.extend_from_slice(&cs.to_le_bytes());
        b.extend_from_slice(&co.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b
    }

    #[test]
    fn native_binary_strings_detects_stripped_c_libraries() {
        let mut elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        elf.extend_from_slice(b"\0OpenSSL 3.0.13 30 Jan 2024\0");
        elf.extend_from_slice(b"\0inflate 1.2.13 Copyright 1995-2022 Mark Adler\0");
        elf.extend_from_slice(b"\0libcurl/8.5.0\0");
        elf.extend_from_slice(b"\0BusyBox v1.36.1 (2024-01-01)\0");
        elf.extend_from_slice(b"\0SQLite format 3\0");
        elf.extend_from_slice(b"\x003.45.1 2024-01-30 16:01:20 e876e51a\0");
        elf.extend_from_slice(b"\0libpng version 1.6.43 - February 23, 2024\0");
        elf.extend_from_slice(b"\0expat_2.6.2\0");

        let pkgs = parse_artifact(&elf, "firmware/app.bin");
        let names: Vec<(&str, &str, Option<&str>)> = pkgs
            .iter()
            .map(|p| (p.name.as_str(), p.version.as_str(), p.license.as_deref()))
            .collect();
        assert!(
            names.contains(&("openssl", "3.0.13", Some("Apache-2.0"))),
            "{names:?}"
        );
        assert!(
            names.contains(&("zlib", "1.2.13", Some("Zlib"))),
            "{names:?}"
        );
        assert!(
            names.contains(&("curl", "8.5.0", Some("curl"))),
            "{names:?}"
        );
        assert!(
            names.contains(&("busybox", "1.36.1", Some("GPL-2.0-only"))),
            "{names:?}"
        );
        assert!(
            names.contains(&("sqlite", "3.45.1", Some("blessing"))),
            "{names:?}"
        );
        assert!(
            names.contains(&("libpng", "1.6.43", Some("libpng-2.0"))),
            "{names:?}"
        );
        assert!(
            names.contains(&("expat", "2.6.2", Some("MIT"))),
            "{names:?}"
        );
        assert!(
            pkgs.iter()
                .all(|p| p.purl_qualifiers.as_deref() == Some("evidence=binary-strings"))
        );
    }

    #[test]
    fn native_binary_strings_distinguishes_openssl_1x_license_and_ignores_plain_text() {
        let mut pe = b"MZ\x90\x00\x00".to_vec();
        pe.extend_from_slice(b"\0OpenSSL 1.1.1w  11 Sep 2023\0");
        let pkgs = parse_artifact(&pe, "tool.exe");
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "openssl");
        assert_eq!(pkgs[0].version, "1.1.1w");
        assert_eq!(pkgs[0].license.as_deref(), Some("OpenSSL"));

        // Plain text without ELF/PE/Mach-O magic is not fingerprinted as a native binary.
        let plain = b"OpenSSL 3.0.13 30 Jan 2024\nlibcurl/8.5.0\n";
        assert!(parse_artifact(plain, "notes.txt").is_empty());
    }
}
