//! Ecosystem-aware version ordering. OS package versions follow their
//! package manager's rules (dpkg, rpm, apk), which a SemVer-style comparison
//! gets wrong: epochs, `~` pre-releases, `-r` revisions and distro release
//! suffixes. Everything else falls back to the generic comparator.

use std::cmp::Ordering;

use super::offline_osv::cmp_version;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Dpkg,
    Rpm,
    Apk,
    Generic,
}

/// Distro part of an OSV ecosystem (`Debian:12` → `Debian`).
fn distro(eco: &str) -> &str {
    eco.split(':').next().unwrap_or(eco).trim()
}

pub fn scheme(eco: &str) -> Scheme {
    match distro(eco) {
        "Debian" | "Ubuntu" => Scheme::Dpkg,
        "Alpine" | "Wolfi" | "Chainguard" => Scheme::Apk,
        "Red Hat" | "Rocky Linux" | "AlmaLinux" | "openSUSE" | "SUSE" | "Azure Linux"
        | "openEuler" | "Mageia" => Scheme::Rpm,
        _ => Scheme::Generic,
    }
}

/// Matching key for an ecosystem. Red Hat advisories name a repository
/// stream (`Red Hat:enterprise_linux:9::appstream`); an installed package
/// only knows its major release, so streams collapse into one key.
pub fn eco_key(eco: &str) -> String {
    let base = eco.split_once("::").map_or(eco, |(b, _)| b);
    base.trim().to_ascii_lowercase()
}

pub fn compare(eco: &str, a: &str, b: &str) -> Ordering {
    match scheme(eco) {
        Scheme::Dpkg => dpkg_cmp(a, b),
        Scheme::Rpm => rpm_evr_cmp(a, b),
        Scheme::Apk => apk_cmp(a, b),
        Scheme::Generic => cmp_version(a, b),
    }
}

// ---------------------------------------------------------------- dpkg

/// `[epoch:]upstream[-revision]` per deb-version(7).
pub fn dpkg_cmp(a: &str, b: &str) -> Ordering {
    let (ea, ua, ra) = split_dpkg(a);
    let (eb, ub, rb) = split_dpkg(b);
    ea.cmp(&eb)
        .then_with(|| dpkg_verrevcmp(ua, ub))
        .then_with(|| dpkg_verrevcmp(ra, rb))
}

fn split_dpkg(v: &str) -> (u64, &str, &str) {
    let v = v.trim();
    let (epoch, rest) = match v.split_once(':') {
        Some((e, r)) if e.chars().all(|c| c.is_ascii_digit()) && !e.is_empty() => {
            (e.parse().unwrap_or(0), r)
        }
        _ => (0, v),
    };
    match rest.rsplit_once('-') {
        Some((u, r)) => (epoch, u, r),
        None => (epoch, rest, ""),
    }
}

fn dpkg_order(c: Option<u8>) -> i32 {
    match c {
        None => 0,
        Some(b'~') => -1,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => c as i32,
        Some(c) => c as i32 + 256,
    }
}

fn dpkg_verrevcmp(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        let mut first_diff = 0;
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let ac = dpkg_order(a.get(i).copied().filter(|c| !c.is_ascii_digit()));
            let bc = dpkg_order(b.get(j).copied().filter(|c| !c.is_ascii_digit()));
            if ac != bc {
                return ac.cmp(&bc);
            }
            if i < a.len() && !a[i].is_ascii_digit() {
                i += 1;
            }
            if j < b.len() && !b[j].is_ascii_digit() {
                j += 1;
            }
        }
        while i < a.len() && a[i] == b'0' {
            i += 1;
        }
        while j < b.len() && b[j] == b'0' {
            j += 1;
        }
        while i < a.len() && a[i].is_ascii_digit() && j < b.len() && b[j].is_ascii_digit() {
            if first_diff == 0 {
                first_diff = a[i] as i32 - b[j] as i32;
            }
            i += 1;
            j += 1;
        }
        if i < a.len() && a[i].is_ascii_digit() {
            return Ordering::Greater;
        }
        if j < b.len() && b[j].is_ascii_digit() {
            return Ordering::Less;
        }
        if first_diff != 0 {
            return first_diff.cmp(&0);
        }
    }
    Ordering::Equal
}

// ----------------------------------------------------------------- rpm

/// `[epoch:]version[-release]`; a missing epoch is 0.
pub fn rpm_evr_cmp(a: &str, b: &str) -> Ordering {
    let (ea, va, ra) = split_evr(a);
    let (eb, vb, rb) = split_evr(b);
    ea.cmp(&eb)
        .then_with(|| rpmvercmp(va, vb))
        .then_with(|| match (ra, rb) {
            (Some(x), Some(y)) => rpmvercmp(x, y),
            // A bare version matches any release of it.
            _ => Ordering::Equal,
        })
}

fn split_evr(v: &str) -> (u64, &str, Option<&str>) {
    let v = v.trim();
    let (epoch, rest) = match v.split_once(':') {
        Some((e, r)) if e.chars().all(|c| c.is_ascii_digit()) && !e.is_empty() => {
            (e.parse().unwrap_or(0), r)
        }
        _ => (0, v),
    };
    match rest.rsplit_once('-') {
        Some((ver, rel)) => (epoch, ver, Some(rel)),
        None => (epoch, rest, None),
    }
}

/// rpmvercmp from rpm's `rpmvercmp.c`, including `~` and `^`.
pub fn rpmvercmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    let sep = |c: u8| !c.is_ascii_alphanumeric() && c != b'~' && c != b'^';
    loop {
        while i < a.len() && sep(a[i]) {
            i += 1;
        }
        while j < b.len() && sep(b[j]) {
            j += 1;
        }
        let (ta, tb) = (a.get(i) == Some(&b'~'), b.get(j) == Some(&b'~'));
        if ta || tb {
            if !(ta && tb) {
                return if ta {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
            i += 1;
            j += 1;
            continue;
        }
        let (ca, cb) = (a.get(i) == Some(&b'^'), b.get(j) == Some(&b'^'));
        if ca || cb {
            if i >= a.len() {
                return Ordering::Less;
            }
            if j >= b.len() {
                return Ordering::Greater;
            }
            // A caret sorts after the end of a version but before any
            // further segment: `1.0^git1` > `1.0`, < `1.0.1`.
            if !(ca && cb) {
                return if ca {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
            i += 1;
            j += 1;
            continue;
        }
        if i >= a.len() || j >= b.len() {
            break;
        }
        let numeric = a[i].is_ascii_digit();
        let take = |s: &[u8], mut k: usize| {
            let start = k;
            while k < s.len()
                && (if numeric {
                    s[k].is_ascii_digit()
                } else {
                    s[k].is_ascii_alphabetic()
                })
            {
                k += 1;
            }
            (start, k)
        };
        let (sa, xa) = take(a, i);
        let (sb, xb) = take(b, j);
        if sb == xb {
            // Segment types differ: numeric is newer than alpha.
            return if numeric {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let (mut pa, mut pb) = (&a[sa..xa], &b[sb..xb]);
        if numeric {
            while pa.first() == Some(&b'0') {
                pa = &pa[1..];
            }
            while pb.first() == Some(&b'0') {
                pb = &pb[1..];
            }
            if pa.len() != pb.len() {
                return pa.len().cmp(&pb.len());
            }
        }
        match pa.cmp(pb) {
            Ordering::Equal => {}
            o => return o,
        }
        i = xa;
        j = xb;
    }
    match (i >= a.len(), j >= b.len()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Less,
        _ => Ordering::Greater,
    }
}

// ----------------------------------------------------------------- apk

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone)]
enum ApkTok {
    Num(Vec<u8>),
    Letter(u8),
    Suffix(i8, Vec<u8>),
    Rev(u64),
    End,
}

fn apk_suffix_rank(s: &str) -> Option<i8> {
    Some(match s {
        "alpha" => -4,
        "beta" => -3,
        "pre" => -2,
        "rc" => -1,
        "cvs" => 1,
        "svn" => 2,
        "git" => 3,
        "hg" => 4,
        "p" => 5,
        _ => return None,
    })
}

fn apk_tokens(v: &str) -> Vec<ApkTok> {
    let v = v.trim();
    let (main, rev) = match v.rsplit_once("-r") {
        Some((m, r)) if !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()) => {
            (m, r.parse().ok())
        }
        _ => (v, None),
    };
    let mut out = Vec::new();
    let mut rest = main;
    while !rest.is_empty() {
        if let Some(s) = rest.strip_prefix('_') {
            let name: String = s.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
            let after = &s[name.len()..];
            let num: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
            out.push(ApkTok::Suffix(
                apk_suffix_rank(&name).unwrap_or(0),
                num.trim_start_matches('0').as_bytes().to_vec(),
            ));
            rest = &after[num.len()..];
        } else if rest.starts_with(|c: char| c.is_ascii_digit()) {
            let n: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            out.push(ApkTok::Num(n.trim_start_matches('0').as_bytes().to_vec()));
            rest = &rest[n.len()..];
        } else if rest.starts_with(|c: char| c.is_ascii_alphabetic()) {
            out.push(ApkTok::Letter(rest.as_bytes()[0]));
            rest = &rest[1..];
        } else {
            rest = &rest[1..];
        }
    }
    out.push(ApkTok::Rev(rev.unwrap_or(0)));
    out
}

fn num_cmp(a: &[u8], b: &[u8]) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

pub fn apk_cmp(a: &str, b: &str) -> Ordering {
    let (ta, tb) = (apk_tokens(a), apk_tokens(b));
    for k in 0..ta.len().max(tb.len()) {
        let x = ta.get(k).cloned().unwrap_or(ApkTok::End);
        let y = tb.get(k).cloned().unwrap_or(ApkTok::End);
        let o = match (&x, &y) {
            (ApkTok::Num(p), ApkTok::Num(q)) => num_cmp(p, q),
            (ApkTok::Suffix(r1, n1), ApkTok::Suffix(r2, n2)) => {
                r1.cmp(r2).then_with(|| num_cmp(n1, n2))
            }
            // An extra version component is newer than a revision marker.
            (ApkTok::Num(_) | ApkTok::Letter(_), ApkTok::Rev(_)) => Ordering::Greater,
            (ApkTok::Rev(_), ApkTok::Num(_) | ApkTok::Letter(_)) => Ordering::Less,
            // Pre-release suffixes sort before the bare version, post-release after.
            (ApkTok::Suffix(r, _), _) if !matches!(y, ApkTok::Suffix(..)) => {
                if *r < 0 {
                    Ordering::Less
                } else {
                    Ordering::Greater
                }
            }
            (_, ApkTok::Suffix(r, _)) => {
                if *r < 0 {
                    Ordering::Greater
                } else {
                    Ordering::Less
                }
            }
            _ => x.cmp(&y),
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::*;

    #[test]
    fn dpkg_rules() {
        assert_eq!(dpkg_cmp("1.0~rc1", "1.0"), Less);
        assert_eq!(dpkg_cmp("1:0.9", "2.0"), Greater);
        assert_eq!(dpkg_cmp("3.0.11-1~deb12u2", "3.0.11-1"), Less);
        assert_eq!(dpkg_cmp("3.0.15-1~deb12u1", "3.0.11-1~deb12u2"), Greater);
        assert_eq!(dpkg_cmp("2.36-9+deb12u4", "2.36-9+deb12u10"), Less);
        assert_eq!(dpkg_cmp("1.2.3", "1.2.3"), Equal);
        assert_eq!(dpkg_cmp("1.0a", "1.0+"), Less);
    }

    #[test]
    fn rpm_rules() {
        assert_eq!(rpmvercmp("1.0", "1.0"), Equal);
        assert_eq!(rpmvercmp("1.0", "1.0.1"), Less);
        assert_eq!(rpmvercmp("1.0a", "1.0"), Greater);
        assert_eq!(rpmvercmp("1.0~rc1", "1.0"), Less);
        assert_eq!(rpmvercmp("1.0^git1", "1.0"), Greater);
        assert_eq!(rpmvercmp("1.0^git1", "1.0.1"), Less);
        assert_eq!(rpmvercmp("2.el9", "10.el9"), Less);
        assert_eq!(rpmvercmp("1.el9_4", "1.el9"), Greater);
        assert_eq!(rpm_evr_cmp("1:3.0.7-27.el9", "3.2.2-6.el9_5"), Greater);
        assert_eq!(rpm_evr_cmp("0:3.0.7-27.el9", "3.0.7-27.el9"), Equal);
        assert_eq!(
            rpm_evr_cmp("1:3.0.7-24.el9", "1:3.0.7-27.el9"),
            Less,
            "release decides"
        );
        assert_eq!(
            rpm_evr_cmp("4.18.0-553.el8_10", "4.18.0-553.184.2.el8_10"),
            Less
        );
    }

    #[test]
    fn apk_rules() {
        assert_eq!(apk_cmp("3.1.4-r5", "3.1.4-r10"), Less);
        assert_eq!(apk_cmp("1.36.1-r15", "1.36.1-r2"), Greater);
        assert_eq!(apk_cmp("1.2.3_rc1-r0", "1.2.3-r0"), Less);
        assert_eq!(apk_cmp("1.2.3_p1-r0", "1.2.3-r0"), Greater);
        assert_eq!(apk_cmp("1.2.3a-r0", "1.2.3-r0"), Greater);
        assert_eq!(apk_cmp("1.2.3.1-r0", "1.2.3-r9"), Greater);
        assert_eq!(apk_cmp("3.0.12-r0", "3.0.12-r0"), Equal);
    }

    #[test]
    fn dispatch_and_keys() {
        assert_eq!(scheme("Red Hat:enterprise_linux:9::appstream"), Scheme::Rpm);
        assert_eq!(scheme("Alpine:v3.19"), Scheme::Apk);
        assert_eq!(scheme("npm"), Scheme::Generic);
        assert_eq!(
            eco_key("Red Hat:enterprise_linux:9::baseos"),
            eco_key("Red Hat:enterprise_linux:9")
        );
        // Generic would put the ~ pre-release after the release.
        assert_eq!(compare("Debian:12", "1.0~rc1", "1.0"), Less);
    }
}
