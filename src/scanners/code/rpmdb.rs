//! Installed RPM packages from `rpmdb.sqlite` (RHEL/UBI 9+, Rocky, Alma,
//! Fedora, Azure Linux), read without SQLite or rpm: a minimal read-only
//! walker of the SQLite table b-tree finds the `Packages` table, and each
//! row's blob is an rpm header whose NAME/VERSION/RELEASE/EPOCH/ARCH/LICENSE
//! tags are decoded. Input comes from untrusted images, so every offset is
//! bounds-checked and page walks are capped.

use std::collections::HashSet;

use anyhow::{Context, Result, bail};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmPackage {
    pub name: String,
    pub epoch: Option<u32>,
    pub version: String,
    pub release: String,
    pub arch: String,
    pub license: Option<String>,
    pub source_rpm: Option<String>,
}

impl RpmPackage {
    /// `[epoch:]version-release`, the form OSV RPM advisories use.
    pub fn evr(&self) -> String {
        match self.epoch {
            Some(e) if e > 0 => format!("{e}:{}-{}", self.version, self.release),
            _ => format!("{}-{}", self.version, self.release),
        }
    }
}

const MAX_PAGES_VISITED: usize = 1_000_000;
const MAX_PAYLOAD: usize = 64 * 1024 * 1024;

struct Db<'a> {
    data: &'a [u8],
    page_size: usize,
    usable: usize,
}

fn be16(b: &[u8], o: usize) -> Option<usize> {
    Some(u16::from_be_bytes(b.get(o..o + 2)?.try_into().ok()?) as usize)
}
fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn varint(b: &[u8], mut o: usize) -> Option<(u64, usize)> {
    let mut v: u64 = 0;
    for i in 0..9 {
        let byte = *b.get(o)?;
        o += 1;
        if i == 8 {
            return Some(((v << 8) | byte as u64, o));
        }
        v = (v << 7) | (byte & 0x7f) as u64;
        if byte & 0x80 == 0 {
            return Some((v, o));
        }
    }
    None
}

impl<'a> Db<'a> {
    fn open(data: &'a [u8]) -> Result<Self> {
        if data.len() < 100 || &data[..16] != b"SQLite format 3\0" {
            bail!("not a SQLite database");
        }
        let raw = be16(data, 16).unwrap_or(0);
        let page_size = if raw == 1 { 65536 } else { raw };
        if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
            bail!("invalid SQLite page size");
        }
        let reserved = data[20] as usize;
        let usable = page_size.saturating_sub(reserved);
        if usable < 480 {
            bail!("invalid SQLite reserved space");
        }
        Ok(Db {
            data,
            page_size,
            usable,
        })
    }

    fn page(&self, n: u32) -> Option<&'a [u8]> {
        let n = n as usize;
        if n == 0 {
            return None;
        }
        self.data.get((n - 1) * self.page_size..n * self.page_size)
    }

    /// Every row payload of the table rooted at `root`.
    fn table_rows(&self, root: u32) -> Result<Vec<Vec<u8>>> {
        let mut rows = Vec::new();
        let mut stack = vec![root];
        let mut seen = HashSet::new();
        while let Some(pg) = stack.pop() {
            if !seen.insert(pg) || seen.len() > MAX_PAGES_VISITED {
                bail!("SQLite b-tree loop or too many pages");
            }
            let page = self.page(pg).context("SQLite page out of range")?;
            let hdr = if pg == 1 { 100 } else { 0 };
            let kind = *page.get(hdr).context("short page")?;
            let ncells = be16(page, hdr + 3).context("short page")?;
            let (cell_ptrs, interior) = match kind {
                0x0d => (hdr + 8, false),
                0x05 => (hdr + 12, true),
                _ => bail!("unexpected SQLite page type {kind:#x}"),
            };
            if interior {
                stack.push(be32(page, hdr + 8).context("short page")?);
            }
            for c in 0..ncells {
                let off = be16(page, cell_ptrs + 2 * c).context("bad cell pointer")?;
                if interior {
                    stack.push(be32(page, off).context("bad cell")?);
                } else {
                    rows.push(self.leaf_payload(page, off)?);
                }
            }
        }
        Ok(rows)
    }

    fn leaf_payload(&self, page: &[u8], off: usize) -> Result<Vec<u8>> {
        let (size, o) = varint(page, off).context("bad cell")?;
        let (_rowid, o) = varint(page, o).context("bad cell")?;
        let size = size as usize;
        if size > MAX_PAYLOAD {
            bail!("SQLite row too large");
        }
        let u = self.usable;
        let x = u - 35;
        let local = if size <= x {
            size
        } else {
            let m = ((u - 12) * 32 / 255) - 23;
            let k = m + ((size - m) % (u - 4));
            if k <= x { k } else { m }
        };
        let mut out = Vec::with_capacity(size);
        out.extend_from_slice(page.get(o..o + local).context("cell overflows page")?);
        if local < size {
            let mut next = be32(page, o + local).context("missing overflow pointer")?;
            let mut hops = 0usize;
            while out.len() < size {
                hops += 1;
                if hops > MAX_PAGES_VISITED {
                    bail!("SQLite overflow chain too long");
                }
                let p = self.page(next).context("overflow page out of range")?;
                let take = (size - out.len()).min(u - 4);
                out.extend_from_slice(p.get(4..4 + take).context("short overflow page")?);
                next = be32(p, 0).unwrap_or(0);
            }
        }
        Ok(out)
    }
}

/// Decoded record columns: blobs/text as bytes, ints as i64.
#[derive(Debug)]
enum Col<'a> {
    Null,
    Int(i64),
    Bytes(&'a [u8]),
}

fn record(payload: &[u8]) -> Option<Vec<Col<'_>>> {
    let (hlen, mut o) = varint(payload, 0)?;
    let hlen = hlen as usize;
    let mut types = Vec::new();
    while o < hlen {
        let (t, n) = varint(payload, o)?;
        types.push(t);
        o = n;
    }
    let mut body = hlen;
    let mut cols = Vec::with_capacity(types.len());
    for t in types {
        let (len, col) = match t {
            0 => (0, Col::Null),
            1..=6 => {
                let n = [0, 1, 2, 3, 4, 6, 8][t as usize];
                let b = payload.get(body..body + n)?;
                let mut v: i64 = if b[0] & 0x80 != 0 { -1 } else { 0 };
                for &x in b {
                    v = (v << 8) | x as i64;
                }
                (n, Col::Int(v))
            }
            7 => (8, Col::Null),
            8 => (0, Col::Int(0)),
            9 => (0, Col::Int(1)),
            n if n >= 12 => {
                let len = ((n - 12) / 2) as usize;
                (len, Col::Bytes(payload.get(body..body + len)?))
            }
            _ => return None,
        };
        body += len;
        cols.push(col);
    }
    Some(cols)
}

fn packages_root(db: &Db) -> Result<u32> {
    for row in db.table_rows(1)? {
        let Some(cols) = record(&row) else { continue };
        // sqlite_master: type, name, tbl_name, rootpage, sql
        if let (Some(Col::Bytes(b"table")), Some(Col::Bytes(b"Packages")), Some(Col::Int(root))) =
            (cols.first(), cols.get(1), cols.get(3))
        {
            return u32::try_from(*root).context("bad root page");
        }
    }
    bail!("no Packages table in rpmdb.sqlite")
}

const TAG_NAME: i32 = 1000;
const TAG_VERSION: i32 = 1001;
const TAG_RELEASE: i32 = 1002;
const TAG_EPOCH: i32 = 1003;
const TAG_LICENSE: i32 = 1014;
const TAG_ARCH: i32 = 1022;
const TAG_SOURCERPM: i32 = 1044;

/// Decodes the tags we need from an rpm header blob (as stored in rpmdb:
/// index count, data length, index entries, data store; no magic).
pub fn parse_header(blob: &[u8]) -> Option<RpmPackage> {
    let il = be32(blob, 0)? as usize;
    let dl = be32(blob, 4)? as usize;
    let store = 8usize.checked_add(il.checked_mul(16)?)?;
    let data = blob.get(store..store.checked_add(dl)?)?;
    let mut name = None;
    let mut version = None;
    let mut release = None;
    let mut epoch = None;
    let mut arch = None;
    let mut license = None;
    let mut srpm = None;
    for i in 0..il {
        let e = 8 + i * 16;
        let tag = be32(blob, e)? as i32;
        let ty = be32(blob, e + 4)?;
        let off = be32(blob, e + 8)? as usize;
        let string = || -> Option<String> {
            if !matches!(ty, 6 | 8 | 9) {
                return None;
            }
            let s = data.get(off..)?;
            let end = s.iter().position(|&c| c == 0)?;
            Some(String::from_utf8_lossy(&s[..end]).into_owned())
        };
        match tag {
            TAG_NAME => name = string(),
            TAG_VERSION => version = string(),
            TAG_RELEASE => release = string(),
            TAG_ARCH => arch = string(),
            TAG_LICENSE => license = string(),
            TAG_SOURCERPM => srpm = string(),
            TAG_EPOCH if ty == 4 => epoch = be32(data, off),
            _ => {}
        }
    }
    Some(RpmPackage {
        name: name?,
        epoch,
        version: version?,
        release: release?,
        arch: arch.unwrap_or_default(),
        license: license.filter(|l| !l.is_empty()),
        source_rpm: srpm.filter(|s| !s.is_empty() && s != "(none)"),
    })
}

/// Installed packages from an `rpmdb.sqlite` file. GPG public keys, which
/// rpm stores as pseudo-packages, are skipped.
pub fn parse_sqlite(data: &[u8]) -> Result<Vec<RpmPackage>> {
    let db = Db::open(data)?;
    let root = packages_root(&db)?;
    let mut out = Vec::new();
    for row in db.table_rows(root)? {
        let Some(cols) = record(&row) else { continue };
        if let Some(Col::Bytes(blob)) = cols.get(1)
            && let Some(p) = parse_header(blob)
            && p.name != "gpg-pubkey"
        {
            out.push(p);
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name).then(a.arch.cmp(&b.arch)));
    Ok(out)
}

/// Installed packages from a Berkeley DB hash `Packages` file (RHEL/CentOS
/// 7–8, Amazon Linux 2). Every hash page's key/data pairs are read; data
/// items are rpm headers, stored inline or in overflow page chains.
pub fn parse_bdb(data: &[u8]) -> Result<Vec<RpmPackage>> {
    const HASH_MAGIC: u32 = 0x0006_1561;
    if data.len() < 512 {
        bail!("not a Berkeley DB file");
    }
    let raw = |o: usize| -> Option<[u8; 4]> { data.get(o..o + 4)?.try_into().ok() };
    let big = match raw(12) {
        Some(m) if u32::from_le_bytes(m) == HASH_MAGIC => false,
        Some(m) if u32::from_be_bytes(m) == HASH_MAGIC => true,
        _ => bail!("not a Berkeley DB hash database"),
    };
    let u32_at = |b: &[u8], o: usize| -> Option<u32> {
        let a: [u8; 4] = b.get(o..o + 4)?.try_into().ok()?;
        Some(if big {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        })
    };
    let u16_at = |b: &[u8], o: usize| -> Option<usize> {
        let a: [u8; 2] = b.get(o..o + 2)?.try_into().ok()?;
        Some(if big {
            u16::from_be_bytes(a)
        } else {
            u16::from_le_bytes(a)
        } as usize)
    };
    let page_size = u32_at(data, 20).context("short meta page")? as usize;
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        bail!("invalid Berkeley DB page size");
    }
    let page = |n: u32| data.get(n as usize * page_size..(n as usize + 1) * page_size);
    let pages = data.len() / page_size;
    let mut out = Vec::new();
    for n in 1..pages {
        let Some(p) = page(n as u32) else { break };
        // P_HASH_UNSORTED (2) and P_HASH (13).
        if !matches!(p[25], 2 | 13) {
            continue;
        }
        let entries = u16_at(p, 20).unwrap_or(0);
        // Items come in key/data pairs; data is every odd index.
        for idx in (1..entries).step_by(2) {
            let Some(off) = u16_at(p, 26 + 2 * idx) else {
                break;
            };
            let Some(&kind) = p.get(off) else { continue };
            let blob: Option<Vec<u8>> = match kind {
                // H_KEYDATA: inline, ends where the previous item starts.
                1 => {
                    let end = u16_at(p, 26 + 2 * (idx - 1)).unwrap_or(page_size);
                    p.get(off + 1..end).map(<[u8]>::to_vec)
                }
                // H_OFFPAGE: pgno + total length, overflow chain.
                3 => (|| {
                    let mut next = u32_at(p, off + 4)?;
                    let total = u32_at(p, off + 8)? as usize;
                    if total > MAX_PAYLOAD {
                        return None;
                    }
                    let mut buf = Vec::with_capacity(total);
                    let mut hops = 0usize;
                    while next != 0 && buf.len() < total {
                        hops += 1;
                        if hops > pages {
                            return None;
                        }
                        let op = page(next)?;
                        if op[25] != 7 {
                            return None;
                        }
                        let used = u16_at(op, 22)?;
                        buf.extend_from_slice(op.get(26..26 + used)?);
                        next = u32_at(op, 16)?;
                    }
                    buf.truncate(total);
                    (buf.len() == total).then_some(buf)
                })(),
                _ => None,
            };
            if let Some(p) = blob.as_deref().and_then(parse_header)
                && p.name != "gpg-pubkey"
            {
                out.push(p);
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name).then(a.arch.cmp(&b.arch)));
    out.dedup();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds an rpm header blob with the given string tags and epoch.
    fn header(tags: &[(i32, &str)], epoch: Option<u32>) -> Vec<u8> {
        let mut index = Vec::new();
        let mut store = Vec::new();
        for (tag, val) in tags {
            index.extend_from_slice(&tag.to_be_bytes());
            index.extend_from_slice(&6u32.to_be_bytes());
            index.extend_from_slice(&(store.len() as u32).to_be_bytes());
            index.extend_from_slice(&1u32.to_be_bytes());
            store.extend_from_slice(val.as_bytes());
            store.push(0);
        }
        let mut n = tags.len();
        if let Some(e) = epoch {
            while store.len() % 4 != 0 {
                store.push(0);
            }
            index.extend_from_slice(&TAG_EPOCH.to_be_bytes());
            index.extend_from_slice(&4u32.to_be_bytes());
            index.extend_from_slice(&(store.len() as u32).to_be_bytes());
            index.extend_from_slice(&1u32.to_be_bytes());
            store.extend_from_slice(&e.to_be_bytes());
            n += 1;
        }
        let mut out = Vec::new();
        out.extend_from_slice(&(n as u32).to_be_bytes());
        out.extend_from_slice(&(store.len() as u32).to_be_bytes());
        out.extend_from_slice(&index);
        out.extend_from_slice(&store);
        out
    }

    #[test]
    fn header_tags_and_evr() {
        let blob = header(
            &[
                (TAG_NAME, "openssl-libs"),
                (TAG_VERSION, "3.2.2"),
                (TAG_RELEASE, "6.el9_5"),
                (TAG_ARCH, "x86_64"),
                (TAG_LICENSE, "Apache-2.0"),
                (TAG_SOURCERPM, "openssl-3.2.2-6.el9_5.src.rpm"),
            ],
            Some(1),
        );
        let p = parse_header(&blob).unwrap();
        assert_eq!(p.name, "openssl-libs");
        assert_eq!(p.evr(), "1:3.2.2-6.el9_5");
        assert_eq!(p.license.as_deref(), Some("Apache-2.0"));
        assert_eq!(
            p.source_rpm.as_deref(),
            Some("openssl-3.2.2-6.el9_5.src.rpm")
        );
        // Truncated or garbage blobs are rejected, not panicked on.
        assert!(parse_header(&blob[..blob.len() - 3]).is_none());
        assert!(parse_header(&[0xff; 12]).is_none());
    }

    /// `REDDOG_RPMDB_FIXTURE=/path/rpmdb.sqlite` checks a real database.
    #[test]
    fn real_rpmdb_when_given() {
        let Ok(path) = std::env::var("REDDOG_RPMDB_FIXTURE") else {
            return;
        };
        let pkgs = parse_sqlite(&std::fs::read(path).unwrap()).unwrap();
        assert!(!pkgs.is_empty());
        for p in &pkgs {
            eprintln!("{} {} {}", p.name, p.evr(), p.arch);
        }
    }

    /// Berkeley DB hash file: meta page, one hash page with an inline
    /// header and an off-page header split over two overflow pages.
    fn bdb(big: bool) -> Vec<u8> {
        const PS: usize = 512;
        let w32 = |v: u32| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let w16 = |v: u16| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let mut f = vec![0u8; PS * 4];
        f[12..16].copy_from_slice(&w32(0x0006_1561));
        f[20..24].copy_from_slice(&w32(PS as u32));
        f[25] = 8;
        let small = header(
            &[
                (TAG_NAME, "bash"),
                (TAG_VERSION, "4.4.20"),
                (TAG_RELEASE, "5.el8"),
            ],
            None,
        );
        let large = header(
            &[
                (TAG_NAME, "openssl-libs"),
                (TAG_VERSION, "1.1.1k"),
                (TAG_RELEASE, "14.el8_6"),
                (TAG_LICENSE, &"L".repeat(600)),
            ],
            Some(1),
        );
        // Page 1: hash page with 4 items (key, inline data, key, off-page).
        let hp = PS;
        f[hp + 25] = 13;
        f[hp + 20..hp + 22].copy_from_slice(&w16(4));
        let mut end = PS;
        let mut put = |f: &mut Vec<u8>, i: usize, item: &[u8]| {
            end -= item.len();
            f[hp + end..hp + end + item.len()].copy_from_slice(item);
            f[hp + 26 + 2 * i..hp + 28 + 2 * i].copy_from_slice(&w16(end as u16));
        };
        put(&mut f, 0, &[1, 1, 0, 0, 0]);
        let mut inline = vec![1u8];
        inline.extend_from_slice(&small);
        put(&mut f, 1, &inline);
        put(&mut f, 2, &[1, 2, 0, 0, 0]);
        let mut off = vec![3u8, 0, 0, 0];
        off.extend_from_slice(&w32(2));
        off.extend_from_slice(&w32(large.len() as u32));
        put(&mut f, 3, &off);
        // Pages 2-3: overflow chain.
        let room = PS - 26;
        for (k, chunk) in large.chunks(room).enumerate() {
            let op = PS * (2 + k);
            f[op + 25] = 7;
            let next = if (k + 1) * room < large.len() {
                3 + k as u32
            } else {
                0
            };
            f[op + 16..op + 20].copy_from_slice(&w32(next));
            f[op + 22..op + 24].copy_from_slice(&w16(chunk.len() as u16));
            f[op + 26..op + 26 + chunk.len()].copy_from_slice(chunk);
        }
        f
    }

    #[test]
    fn reads_berkeley_db_both_endians() {
        for big in [false, true] {
            let db = bdb(big);
            let pkgs = parse_bdb(&db).unwrap();
            assert_eq!(pkgs.len(), 2, "big={big}");
            assert_eq!(pkgs[0].name, "bash");
            assert_eq!(pkgs[1].evr(), "1:1.1.1k-14.el8_6");
            for cut in [100, 600, 1100, db.len() - 1] {
                let _ = parse_bdb(&db[..cut]);
            }
        }
        assert!(parse_bdb(&[0u8; 1024]).is_err());
    }

    /// `REDDOG_RPMDB_BDB_FIXTURE=/path/Packages` checks a real database.
    #[test]
    fn real_bdb_when_given() {
        let Ok(path) = std::env::var("REDDOG_RPMDB_BDB_FIXTURE") else {
            return;
        };
        for p in parse_bdb(&std::fs::read(path).unwrap()).unwrap() {
            eprintln!("{} {} {}", p.name, p.evr(), p.arch);
        }
    }

    #[test]
    fn rejects_non_sqlite_and_bad_pages() {
        assert!(parse_sqlite(b"not a database").is_err());
        let mut fake = b"SQLite format 3\0".to_vec();
        fake.resize(100, 0);
        fake[16] = 0x10; // page size 4096 but file is truncated
        assert!(parse_sqlite(&fake).is_err());
    }

    /// Fixture written by SQLite itself (tests/fixtures/rpmdb): 403 rows,
    /// so interior pages, and one 20 KB header, so an overflow chain.
    #[test]
    fn reads_database_written_by_sqlite() {
        let data = include_bytes!("../../../tests/fixtures/rpmdb/rpmdb.sqlite");
        let pkgs = parse_sqlite(data).unwrap();
        assert_eq!(pkgs.len(), 402);
        let ssl = pkgs.iter().find(|p| p.name == "openssl-libs").unwrap();
        assert_eq!(ssl.evr(), "1:3.2.2-6.el9_5");
        assert!(ssl.license.as_ref().unwrap().starts_with("Apache-2.0"));
        assert!(ssl.license.as_ref().unwrap().len() > 20_000);
        assert!(
            pkgs.iter()
                .any(|p| p.name == "bash" && p.evr() == "5.1.8-9.el9")
        );
        assert!(!pkgs.iter().any(|p| p.name == "gpg-pubkey"));
        // Truncation anywhere must error or yield fewer rows, never panic.
        for cut in [100, 4096, 30_000, data.len() - 1] {
            let _ = parse_sqlite(&data[..cut]);
        }
    }
}
