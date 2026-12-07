//! In-memory container filesystem and package inventory parsing.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use anyhow::{Result, anyhow, bail};
use flate2::read::GzDecoder;
use serde::Deserialize;

use super::inventory::Package;

pub const MAX_ARCHIVE_BYTES: usize = 1024 * 1024 * 1024;
pub const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
/// rpmdb.sqlite holds full rpm headers (file lists), tens of MB on UBI.
pub const MAX_RPMDB_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_FILES: usize = 200_000;
pub const MAX_LAYERS: usize = 256;
/// Total decompressed bytes across all layers of one image; also bounds work
/// when an archive manifest references the same blob many times.
pub const MAX_TOTAL_DECOMPRESSED: usize = 4 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageOs {
    pub id: String,
    pub version: String,
    pub ecosystem: Option<&'static str>,
}

#[derive(Debug, Clone, Default)]
pub struct ImageInventory {
    pub image: String,
    pub os: Option<ImageOs>,
    pub packages: Vec<Package>,
    pub warnings: Vec<String>,
}

/// One regular file (or whiteout marker) from a tar stream.
pub struct TarEntry {
    pub path: String,
    pub data: Vec<u8>,
}

/// Files the inventory reads. Everything else in a layer is skipped without
/// being copied, so memory stays proportional to package metadata rather
/// than image size.
fn relevant(path: &str) -> bool {
    matches!(
        path,
        "etc/os-release"
            | "usr/lib/os-release"
            | "var/lib/dpkg/status"
            | "lib/apk/db/installed"
            | "var/lib/rpm/Packages"
            | "var/lib/rpm/Packages.db"
            | "var/lib/rpm/rpmdb.sqlite"
            | "usr/lib/sysimage/rpm/Packages.db"
            | "usr/lib/sysimage/rpm/rpmdb.sqlite"
    ) || (path.starts_with("var/lib/dpkg/status.d/") && !path.ends_with(".md5sums"))
        || (is_lockfile(path) && !path.split('/').any(|c| c == "node_modules"))
}

fn is_whiteout(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .is_some_and(|n| n.starts_with(".wh."))
}

/// Parses an ordered sequence of uncompressed, gzip- or zstd-compressed tar layers.
pub fn inventory_layers<L: AsRef<[u8]>>(image: &str, layers: &[L]) -> Result<ImageInventory> {
    if layers.len() > MAX_LAYERS {
        bail!("image has too many layers");
    }
    let mut fs = BTreeMap::<String, Vec<u8>>::new();
    let mut warnings = Vec::new();
    let mut total = 0usize;
    for layer in layers {
        let layer = layer.as_ref();
        if layer.len() > MAX_ARCHIVE_BYTES {
            bail!("image layer exceeds size limit");
        }
        let bytes = decompress(layer)?;
        total = total.saturating_add(bytes.len());
        if total > MAX_TOTAL_DECOMPRESSED {
            bail!("image layers exceed {MAX_TOTAL_DECOMPRESSED} decompressed bytes");
        }
        let (entries, oversized) = read_tar(&bytes, relevant, |p: &str| {
            if p.ends_with("rpmdb.sqlite") || p == "var/lib/rpm/Packages" {
                MAX_RPMDB_BYTES
            } else {
                MAX_FILE_BYTES
            }
        })?;
        warnings.extend(
            oversized
                .into_iter()
                .map(|p| format!("{p}: larger than the size limit, not inventoried")),
        );
        // Whiteouts hide lower layers only, whatever their position in this
        // layer's tar stream, so apply them before this layer's own files.
        let (whiteouts, files): (Vec<_>, Vec<_>) =
            entries.into_iter().partition(|e| is_whiteout(&e.path));
        for wh in whiteouts {
            let (parent, name) = wh.path.rsplit_once('/').unwrap_or(("", &wh.path));
            let dir = if parent.is_empty() {
                String::new()
            } else {
                format!("{parent}/")
            };
            if name == ".wh..wh..opq" {
                fs.retain(|k, _| !k.starts_with(&dir));
            } else if let Some(target) = name.strip_prefix(".wh.") {
                let victim = format!("{dir}{target}");
                let prefix = format!("{victim}/");
                fs.retain(|k, _| k != &victim && !k.starts_with(&prefix));
            }
        }
        for f in files {
            fs.insert(f.path, f.data);
        }
    }
    let mut inv = inventory_fs(image, fs)?;
    inv.warnings.splice(0..0, warnings);
    Ok(inv)
}

fn decompress(input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if input.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        // A layer may hold several concatenated zstd frames.
        let mut rest = input;
        while !rest.is_empty() {
            let dec = ruzstd::decoding::StreamingDecoder::new(&mut rest)
                .map_err(|e| anyhow::anyhow!("zstd layer: {e}"))?;
            let budget = (MAX_ARCHIVE_BYTES + 1).saturating_sub(out.len()) as u64;
            dec.take(budget).read_to_end(&mut out)?;
            if out.len() > MAX_ARCHIVE_BYTES {
                bail!("decompressed layer exceeds size limit");
            }
        }
        return Ok(out);
    }
    if !input.starts_with(&[0x1f, 0x8b]) {
        return Ok(input.to_vec());
    }
    let dec = GzDecoder::new(input);
    dec.take(MAX_ARCHIVE_BYTES as u64 + 1)
        .read_to_end(&mut out)?;
    if out.len() > MAX_ARCHIVE_BYTES {
        bail!("decompressed layer exceeds size limit");
    }
    Ok(out)
}

/// Minimal ustar reader with GNU long names and PAX path records. Returns
/// regular files accepted by `keep` (plus every whiteout marker) and the
/// paths of kept files skipped for exceeding `max_file`.
pub fn read_tar(
    data: &[u8],
    keep: impl Fn(&str) -> bool,
    max_file: impl Fn(&str) -> usize,
) -> Result<(Vec<TarEntry>, Vec<String>)> {
    if data.len() > MAX_ARCHIVE_BYTES {
        bail!("tar exceeds size limit");
    }
    let mut out = Vec::new();
    let mut oversized = Vec::new();
    let mut headers = 0usize;
    let mut pos = 0usize;
    let mut longname = None;
    let mut pax_path = None;
    while pos + 512 <= data.len() {
        let h = &data[pos..pos + 512];
        if h.iter().all(|b| *b == 0) {
            break;
        }
        headers += 1;
        if headers > MAX_FILES {
            bail!("tar has too many entries");
        }
        let stored = parse_octal(&h[148..156])? as u32;
        let sum: u32 = h
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    *b as u32
                }
            })
            .sum();
        if stored != sum {
            bail!("invalid tar header checksum");
        }
        let size = parse_octal(&h[124..136])? as usize;
        let kind = h[156];
        let base = c_string(&h[..100]);
        let prefix = c_string(&h[345..500]);
        let mut name = if prefix.is_empty() {
            base
        } else {
            format!("{prefix}/{base}")
        };
        pos += 512;
        let end = pos
            .checked_add(size)
            .ok_or_else(|| anyhow!("tar size overflow"))?;
        if end > data.len() {
            bail!("truncated tar entry");
        }
        let body = &data[pos..end];
        match kind {
            b'L' => {
                longname = Some(
                    String::from_utf8_lossy(body)
                        .trim_end_matches('\0')
                        .to_string(),
                );
            }
            b'x' => pax_path = parse_pax_path(body).or(pax_path),
            b'g' => {}
            _ => {
                if let Some(n) = longname.take() {
                    name = n;
                }
                if let Some(n) = pax_path.take() {
                    name = n;
                }
                let regular = kind == 0 || kind == b'0' || kind == b'7';
                if regular
                    && let Some(normal) = normalize_path(&name)
                    && normal.len() <= 4096
                    && (is_whiteout(&normal) || keep(&normal))
                {
                    if size > max_file(&normal) {
                        oversized.push(normal);
                    } else {
                        out.push(TarEntry {
                            path: normal,
                            data: body.to_vec(),
                        });
                    }
                }
            }
        }
        pos = end
            .checked_add((512 - (size % 512)) % 512)
            .ok_or_else(|| anyhow!("tar offset overflow"))?;
    }
    Ok((out, oversized))
}
fn c_string(v: &[u8]) -> String {
    let n = v.iter().position(|b| *b == 0).unwrap_or(v.len());
    String::from_utf8_lossy(&v[..n]).into_owned()
}
fn parse_octal(v: &[u8]) -> Result<u64> {
    let s = String::from_utf8_lossy(v)
        .trim_matches(|c: char| c == '\0' || c == ' ')
        .to_string();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(&s, 8).map_err(Into::into)
}
fn parse_pax_path(body: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(body).ok()?;
    let mut offset = 0;
    while offset < s.len() {
        let end = s[offset..].find(' ')? + offset;
        let len = s[offset..end].parse::<usize>().ok()?;
        let rec_end = offset.checked_add(len)?;
        if rec_end > s.len() || end + 1 > rec_end {
            return None;
        }
        let rec = &s[end + 1..rec_end];
        if let Some(v) = rec.strip_prefix("path=") {
            return Some(v.trim_end_matches('\n').to_string());
        }
        offset = rec_end;
    }
    None
}
fn normalize_path(path: &str) -> Option<String> {
    if path.contains('\0') || path.starts_with('/') || path.starts_with('\\') {
        return None;
    }
    let replaced = path.replace('\\', "/");
    let mut parts = Vec::new();
    for p in replaced.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(p),
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn inventory_fs(image: &str, fs: BTreeMap<String, Vec<u8>>) -> Result<ImageInventory> {
    let mut warnings = Vec::new();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let release = fs
        .get("etc/os-release")
        .or_else(|| fs.get("usr/lib/os-release"));
    let os = release.and_then(|b| parse_os_release(&text(b)));
    let mut packages = Vec::new();
    match &os {
        Some(ImageOs {
            ecosystem: Some(eco),
            ..
        }) => {
            if eco.starts_with("Debian:") || eco.starts_with("Ubuntu:") {
                if let Some(b) = fs.get("var/lib/dpkg/status") {
                    packages.extend(parse_dpkg_status(&text(b), eco));
                }
                // Distroless images keep one stanza file per package instead.
                for (path, b) in fs
                    .iter()
                    .filter(|(p, _)| p.starts_with("var/lib/dpkg/status.d/"))
                {
                    packages.extend(parse_dpkg_stanzas(&text(b), eco, path, false));
                }
            }
            if crate::intel::version::scheme(eco) == crate::intel::version::Scheme::Apk
                && let Some(b) = fs.get("lib/apk/db/installed")
            {
                packages.extend(parse_apk_installed(&text(b), eco));
            }
            if crate::intel::version::scheme(eco) == crate::intel::version::Scheme::Rpm {
                packages.extend(rpm_packages(&fs, eco, &mut warnings));
            }
        }
        Some(os) => warnings.push(format!(
            "OS {} {} has no supported OSV ecosystem; OS packages not matched",
            os.id, os.version
        )),
        None => warnings.push("no os-release found; OS packages not inventoried".into()),
    }
    for (name, bytes) in &fs {
        if is_lockfile(name)
            && let Some(found) = super::inventory::parse_lockfile(
                name.rsplit('/').next().unwrap_or(name),
                name,
                &text(bytes),
            )
        {
            packages.extend(found.into_iter().filter(|p| !p.version.is_empty()));
        }
    }
    // Package evidence must name the image: the same library in two images
    // is two findings (fingerprints are keyed on the evidence path).
    for p in &mut packages {
        p.source = format!("{image}:{}", p.source);
    }
    packages.sort();
    packages.dedup();
    Ok(ImageInventory {
        image: image.to_string(),
        os,
        packages,
        warnings,
    })
}

pub fn parse_os_release(text: &str) -> Option<ImageOs> {
    let mut vals = BTreeMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let val = v.trim().trim_matches('"').trim_matches('\'');
            vals.insert(k.trim(), val);
        }
    }
    let id = vals.get("ID")?.to_ascii_lowercase();
    let version = vals.get("VERSION_ID").copied().unwrap_or("").to_string();
    let eco = os_ecosystem(&id, &version);
    Some(ImageOs {
        id,
        version,
        ecosystem: eco,
    })
}

/// OSV ecosystem for an os-release `ID` / `VERSION_ID`, derived from the
/// version instead of a fixed list so new releases work on day one.
pub fn os_ecosystem(id: &str, version: &str) -> Option<&'static str> {
    let num = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
    let mut parts = version.split('.');
    let major = parts.next().filter(|m| num(m));
    let minor = parts.next().filter(|m| num(m));
    let eco = match id {
        "debian" => format!("Debian:{}", major?),
        // OSV marks LTS releases (April of even years) with a suffix.
        "ubuntu" => {
            let (y, m) = (major?, minor?);
            let lts = m == "04" && y.parse::<u32>().ok()? % 2 == 0;
            format!("Ubuntu:{y}.{m}{}", if lts { ":LTS" } else { "" })
        }
        "alpine" => format!("Alpine:v{}.{}", major?, minor?),
        "rhel" => format!("Red Hat:enterprise_linux:{}", major?),
        "rocky" => format!("Rocky Linux:{}", major?),
        "almalinux" => format!("AlmaLinux:{}", major?),
        "wolfi" => "Wolfi".into(),
        "chainguard" => "Chainguard".into(),
        _ => return None,
    };
    Some(crate::intel::osv::intern_ecosystem(&eco))
}

const RPM_SQLITE: [&str; 2] = [
    "var/lib/rpm/rpmdb.sqlite",
    "usr/lib/sysimage/rpm/rpmdb.sqlite",
];

/// Installed RPMs from `rpmdb.sqlite` or a Berkeley DB `Packages` file
/// (RHEL 7/8). NDB (`Packages.db`, SUSE) is reported, not parsed.
fn rpm_packages(
    fs: &BTreeMap<String, Vec<u8>>,
    eco: &'static str,
    warnings: &mut Vec<String>,
) -> Vec<Package> {
    let sqlite = RPM_SQLITE.iter().find_map(|p| fs.get(*p).map(|b| (*p, b)));
    let bdb = fs
        .get("var/lib/rpm/Packages")
        .map(|b| ("var/lib/rpm/Packages", b));
    let (path, parsed) = match (sqlite, bdb) {
        (Some((p, b)), _) => (p, super::rpmdb::parse_sqlite(b)),
        (None, Some((p, b))) => (p, super::rpmdb::parse_bdb(b)),
        (None, None) => {
            if fs.keys().any(|p| p.contains("/rpm/Packages.db")) {
                warnings.push(
                    "rpm database is NDB (Packages.db, SUSE); RPM packages not inventoried, \
                     use trivy-image"
                        .into(),
                );
            }
            return Vec::new();
        }
    };
    match parsed {
        Ok(rpms) => {
            let mut seen = std::collections::HashSet::new();
            rpms.into_iter()
                // Multilib installs list a package once per arch.
                .filter(|r| seen.insert((r.name.clone(), r.evr())))
                .map(|r| {
                    let mut p = pkg(eco, &r.name, &r.evr(), path);
                    p.license = r.license.clone();
                    if !r.arch.is_empty() {
                        p.purl_qualifiers = Some(format!("arch={}", r.arch));
                    }
                    p
                })
                .collect()
        }
        Err(e) => {
            warnings.push(format!("{path}: {e:#}"));
            Vec::new()
        }
    }
}

pub fn parse_dpkg_status(text: &str, ecosystem: &'static str) -> Vec<Package> {
    parse_dpkg_stanzas(text, ecosystem, "var/lib/dpkg/status", true)
}

/// OSV's Debian/Ubuntu advisories are keyed by *source* package, so the
/// `Source:` name is used with the installed binary version.
fn parse_dpkg_stanzas(
    text: &str,
    ecosystem: &'static str,
    evidence: &str,
    require_status: bool,
) -> Vec<Package> {
    text.replace("\r\n", "\n")
        .split("\n\n")
        .filter_map(|stanza| {
            let fields = parse_fields(stanza);
            match fields.get("Status") {
                Some(s) if !s.ends_with(" installed") => return None,
                None if require_status => return None,
                _ => {}
            }
            let binary = fields.get("Package")?;
            let version = fields.get("Version")?;
            let source = fields
                .get("Source")
                .and_then(|s| s.split_whitespace().next())
                .unwrap_or(binary);
            Some(pkg(ecosystem, source, version, evidence))
        })
        .collect()
}

/// Alpine secdb (and OSV) key advisories by origin package (`o:`), not the
/// split subpackage name (`P:`).
pub fn parse_apk_installed(text: &str, ecosystem: &'static str) -> Vec<Package> {
    text.split("\n\n")
        .filter_map(|s| {
            let f = parse_fields(s);
            let name = f.get("o").or_else(|| f.get("P"))?;
            Some(pkg(ecosystem, name, f.get("V")?, "lib/apk/db/installed"))
        })
        .collect()
}

fn parse_fields(text: &str) -> BTreeMap<&str, &str> {
    text.lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k, v.trim()))
        })
        .collect()
}
fn pkg(ecosystem: &'static str, name: &str, version: &str, source: &str) -> Package {
    Package {
        ecosystem,
        name: name.to_string(),
        version: version.to_string(),
        source: source.to_string(),
        license: None,
        purl_qualifiers: None,
    }
}
fn is_lockfile(name: &str) -> bool {
    let n = name.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    matches!(
        n.as_str(),
        "cargo.lock"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "poetry.lock"
            | "pipfile.lock"
            | "uv.lock"
            | "go.mod"
            | "composer.lock"
            | "gemfile.lock"
            | "gradle.lockfile"
            | "packages.lock.json"
    ) || (n.starts_with("requirements") && n.ends_with(".txt"))
}

/// Reads a docker-save or OCI-layout archive. All archive contents remain in memory.
pub fn inventory_archive(path: &Path) -> Result<ImageInventory> {
    let file_size = std::fs::metadata(path)?.len();
    if file_size > MAX_ARCHIVE_BYTES as u64 {
        bail!("image archive exceeds size limit");
    }
    let bytes = std::fs::read(path)?;
    if bytes.len() > MAX_ARCHIVE_BYTES {
        bail!("image archive exceeds size limit")
    }
    let (entries, _) = read_tar(&decompress(&bytes)?, |_| true, |_: &str| MAX_ARCHIVE_BYTES)?;
    let fs: BTreeMap<String, Vec<u8>> = entries.into_iter().map(|e| (e.path, e.data)).collect();
    if let Some(manifest) = fs.get("manifest.json") {
        #[derive(Deserialize)]
        struct SaveEntry {
            #[serde(rename = "RepoTags", default)]
            tags: Vec<String>,
            #[serde(rename = "Layers", default)]
            layers: Vec<String>,
        }
        let entries: Vec<SaveEntry> = serde_json::from_slice(manifest)?;
        let ent = entries
            .first()
            .ok_or_else(|| anyhow!("docker archive manifest is empty"))?;
        if ent.layers.len() > MAX_LAYERS {
            bail!("image has too many layers");
        }
        let mut layers: Vec<&[u8]> = Vec::with_capacity(ent.layers.len());
        for p in &ent.layers {
            let key = normalize_path(p).ok_or_else(|| anyhow!("unsafe layer path"))?;
            let b = fs
                .get(&key)
                .ok_or_else(|| anyhow!("archive layer missing"))?;
            layers.push(b);
        }
        return inventory_layers(
            ent.tags
                .first()
                .map(String::as_str)
                .unwrap_or("local-image"),
            &layers,
        );
    }
    if let Some(index) = fs.get("index.json") {
        let index: serde_json::Value = serde_json::from_slice(index)?;
        let manifests = index
            .get("manifests")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| anyhow!("OCI index has no manifests"))?;
        let descriptor = manifests
            .iter()
            .find(|d| {
                d.pointer("/platform/os")
                    .and_then(serde_json::Value::as_str)
                    == Some("linux")
                    && d.pointer("/platform/architecture")
                        .and_then(serde_json::Value::as_str)
                        == Some("amd64")
            })
            .ok_or_else(|| anyhow!("OCI index is empty"))?;
        let digest = descriptor
            .get("digest")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow!("OCI manifest descriptor has no digest"))?;
        let manifest = fs
            .get(&oci_blob_path(digest)?)
            .ok_or_else(|| anyhow!("OCI image manifest blob is missing"))?;
        let manifest: serde_json::Value = serde_json::from_slice(manifest)?;
        let layers = manifest
            .get("layers")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| anyhow!("OCI image manifest has no layers"))?;
        if layers.len() > MAX_LAYERS {
            bail!("image has too many layers");
        }
        let mut layer_bytes: Vec<&[u8]> = Vec::with_capacity(layers.len());
        for layer in layers {
            let digest = layer
                .get("digest")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow!("OCI layer descriptor has no digest"))?;
            layer_bytes.push(
                fs.get(&oci_blob_path(digest)?)
                    .ok_or_else(|| anyhow!("OCI image layer blob is missing"))?,
            );
        }
        return inventory_layers(
            path.file_name()
                .and_then(|x| x.to_str())
                .unwrap_or("local-image"),
            &layer_bytes,
        );
    }
    inventory_fs(
        path.file_name()
            .and_then(|x| x.to_str())
            .unwrap_or("local-image"),
        fs,
    )
}

fn oci_blob_path(digest: &str) -> Result<String> {
    let (algorithm, encoded) = digest
        .split_once(':')
        .ok_or_else(|| anyhow!("invalid OCI digest"))?;
    if algorithm != "sha256"
        || encoded.len() != 64
        || !encoded.bytes().all(|b| b.is_ascii_hexdigit())
    {
        bail!("only sha256 OCI blobs are supported");
    }
    Ok(format!("blobs/sha256/{encoded}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in entries {
            let mut h = [0u8; 512];
            h[..name.len()].copy_from_slice(name.as_bytes());
            h[100..108].copy_from_slice(b"0000644\0");
            h[108..116].copy_from_slice(b"0000000\0");
            h[116..124].copy_from_slice(b"0000000\0");
            let sz = format!("{:011o}\0", data.len());
            h[124..136].copy_from_slice(sz.as_bytes());
            h[136..148].copy_from_slice(b"00000000000\0");
            h[148..156].fill(b' ');
            h[156] = b'0';
            h[257..263].copy_from_slice(b"ustar\0");
            let sum: u32 = h.iter().map(|b| *b as u32).sum();
            let chk = format!("{:06o}\0 ", sum);
            h[148..156].copy_from_slice(chk.as_bytes());
            out.extend_from_slice(&h);
            out.extend_from_slice(data);
            out.resize(out.len() + (512 - data.len() % 512) % 512, 0);
        }
        out.resize(out.len() + 1024, 0);
        out
    }
    fn names(p: &[Package]) -> Vec<String> {
        p.iter()
            .map(|p| format!("{}@{}", p.name, p.version))
            .collect()
    }
    #[test]
    fn whiteouts_remove_and_opaque_clear() {
        let base = tar(&[("etc/os-release", b"ID=debian\nVERSION_ID=12\n")]);
        let remove = tar(&[("etc/.wh.os-release", b"")]);
        assert!(
            inventory_layers("x", &[base.clone(), remove])
                .unwrap()
                .os
                .is_none()
        );
        let lower = tar(&[("usr/lib/os-release", b"ID=debian\nVERSION_ID=12\n")]);
        let opaque = tar(&[("usr/lib/.wh..wh..opq", b"")]);
        assert!(
            inventory_layers("x", &[lower, opaque])
                .unwrap()
                .os
                .is_none()
        );
    }
    #[test]
    fn gzip_layer_is_decompressed() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;

        let uncompressed = tar(&[("etc/os-release", b"ID=alpine\nVERSION_ID=3.20\n")]);
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&uncompressed).unwrap();
        let compressed = encoder.finish().unwrap();
        assert_eq!(
            inventory_layers("x", &[compressed])
                .unwrap()
                .os
                .unwrap()
                .ecosystem,
            Some("Alpine:v3.20")
        );
    }
    #[test]
    fn os_release_mapping() {
        assert_eq!(
            parse_os_release("ID=debian\nVERSION_ID=12\n")
                .unwrap()
                .ecosystem,
            Some("Debian:12")
        );
        assert_eq!(
            parse_os_release("ID=ubuntu\nVERSION_ID=22.04\n")
                .unwrap()
                .ecosystem,
            Some("Ubuntu:22.04:LTS"),
            "OSV names LTS releases with a suffix"
        );
        assert_eq!(os_ecosystem("ubuntu", "25.10"), Some("Ubuntu:25.10"));
        assert_eq!(os_ecosystem("alpine", "3.24.1"), Some("Alpine:v3.24"));
        assert_eq!(os_ecosystem("debian", "14"), Some("Debian:14"));
        assert_eq!(
            os_ecosystem("rhel", "9.9"),
            Some("Red Hat:enterprise_linux:9")
        );
        assert_eq!(os_ecosystem("rocky", "9.2"), Some("Rocky Linux:9"));
        assert_eq!(os_ecosystem("almalinux", "8.10"), Some("AlmaLinux:8"));
        assert_eq!(os_ecosystem("wolfi", ""), Some("Wolfi"));
        assert_eq!(os_ecosystem("debian", "../x"), None);
        assert_eq!(os_ecosystem("fedora", "40"), None);
        assert_eq!(
            parse_os_release("ID=alpine\nVERSION_ID=3.20.2\n")
                .unwrap()
                .ecosystem,
            Some("Alpine:v3.20")
        );
        assert_eq!(
            parse_os_release("ID=fedora\nVERSION_ID=42\n")
                .unwrap()
                .ecosystem,
            None
        );
    }
    #[test]
    fn dpkg_and_apk_installed_only() {
        let d = "Package: bin\nStatus: install ok installed\nVersion: 1.2-3\nSource: srcpkg (1.2)\n\nPackage: no\nStatus: deinstall ok config-files\nVersion: 2\n";
        assert_eq!(
            names(&parse_dpkg_status(d, "Debian:12")),
            vec!["srcpkg@1.2-3"]
        );
        let a = "P:busybox\nV:1.36-r1\n\nP:apk-tools\nV:2.14-r0\n";
        assert_eq!(
            names(&parse_apk_installed(a, "Alpine:v3.20")),
            vec!["busybox@1.36-r1", "apk-tools@2.14-r0"]
        );
    }
    #[test]
    fn opaque_whiteout_keeps_same_layer_files_and_lockfiles_are_read() {
        let lower = tar(&[
            (
                "etc/os-release",
                b"ID=alpine
VERSION_ID=3.20.1
",
            ),
            ("app/old/Cargo.lock", b"x"),
        ]);
        // The opaque marker comes *after* the new file in the tar stream.
        let lock = b"[[package]]
name = \"serde\"
version = \"1.0.200\"
source = \"registry+https://github.com/rust-lang/crates.io-index\"
";
        let upper = tar(&[("app/Cargo.lock", lock), ("app/.wh..wh..opq", b"")]);
        let inv = inventory_layers("img:1", &[lower, upper]).unwrap();
        let pkgs = names(&inv.packages);
        assert!(pkgs.contains(&"serde@1.0.200".to_string()), "{pkgs:?}");
        let serde = inv.packages.iter().find(|p| p.name == "serde").unwrap();
        assert_eq!(serde.source, "img:1:app/Cargo.lock");
    }

    #[test]
    fn distroless_status_d_apk_origin_and_large_files() {
        let fs_layer = tar(&[
            (
                "etc/os-release",
                b"ID=debian
VERSION_ID=12
",
            ),
            (
                "var/lib/dpkg/status.d/libssl3",
                b"Package: libssl3
Version: 3.0.15-1~deb12u1
Source: openssl
",
            ),
            (
                "var/lib/dpkg/status.d/libssl3.md5sums",
                b"abc  file
",
            ),
            ("usr/bin/big", &vec![0u8; MAX_FILE_BYTES + 1]),
        ]);
        let inv = inventory_layers("distroless", &[fs_layer]).unwrap();
        assert_eq!(names(&inv.packages), ["openssl@3.0.15-1~deb12u1"]);
        // Irrelevant large files are skipped without failing the image.
        assert!(inv.warnings.is_empty(), "{:?}", inv.warnings);

        let apk = "P:libcrypto3
V:3.3.2-r0
o:openssl

P:busybox
V:1.36.1-r29
";
        assert_eq!(
            names(&parse_apk_installed(apk, "Alpine:v3.20")),
            ["openssl@3.3.2-r0", "busybox@1.36.1-r29"]
        );
        assert!(
            decompress(&[0x28, 0xb5, 0x2f, 0xfd, 0])
                .unwrap_err()
                .to_string()
                .contains("zstd")
        );
        use ruzstd::encoding::{CompressionLevel, compress_to_vec};
        let mut two = compress_to_vec(&b"hello "[..], CompressionLevel::Fastest);
        two.extend(compress_to_vec(&b"world"[..], CompressionLevel::Fastest));
        assert_eq!(decompress(&two).unwrap(), b"hello world");
    }

    #[test]
    fn os_package_purl_and_osv_support() {
        let p = pkg("Debian:12", "openssl", "3.0.15-1", "x");
        assert!(p.is_osv_supported());
        assert_eq!(p.purl(), "pkg:deb/debian/openssl@3.0.15-1?distro=debian-12");
        let a = pkg("Alpine:v3.20", "openssl", "3.3.2-r0", "x");
        assert_eq!(
            a.purl(),
            "pkg:apk/alpine/openssl@3.3.2-r0?distro=alpine-3.20"
        );
    }

    #[test]
    fn tar_path_escape_is_dropped() {
        assert!(normalize_path("../../etc/passwd").is_none());
        assert_eq!(normalize_path("a/../b"), Some("b".into()));
    }
}
