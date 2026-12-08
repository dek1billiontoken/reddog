//! `reddog trend`: how findings change across a series of saved reports of
//! the same target. Per scan: active counts by severity, new and fixed since
//! the previous scan. Over the series: mean time to remediate (first scan a
//! finding appeared to the first later scan it is gone) per severity, and the
//! age of findings still open in the latest scan.
//!
//! Findings are matched by fingerprint, which excludes line numbers, so a
//! moved line is not counted as fixed plus new.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

use anyhow::{Result, bail};
use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::model::{Report, Severity};

#[derive(Debug, Serialize)]
pub struct ScanPoint {
    pub scan_id: String,
    pub finished_at: DateTime<Utc>,
    pub active: usize,
    pub by_severity: BTreeMap<Severity, usize>,
    pub new: usize,
    pub fixed: usize,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct SeverityStats {
    pub fixed: usize,
    /// Mean days from first seen to the first scan without the finding.
    pub mttr_days: Option<f64>,
    pub open: usize,
    /// Age in days of the oldest finding still open.
    pub oldest_open_days: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct Trend {
    pub scans: Vec<ScanPoint>,
    pub by_severity: BTreeMap<Severity, SeverityStats>,
}

/// Active, unique fingerprints with their severity.
fn active(r: &Report) -> HashMap<&str, Severity> {
    r.findings
        .iter()
        .filter(|f| f.status.is_none() && f.duplicate_of.is_none())
        .map(|f| (f.fingerprint.as_str(), f.severity))
        .collect()
}

pub fn compute(mut reports: Vec<Report>) -> Trend {
    reports.sort_by_key(|r| r.finished_at);
    let mut scans = Vec::new();
    // fingerprint -> (first seen, severity)
    let mut open: HashMap<String, (DateTime<Utc>, Severity)> = HashMap::new();
    let mut fixed_days: BTreeMap<Severity, Vec<f64>> = BTreeMap::new();
    let mut prev: HashSet<String> = HashSet::new();

    for (i, r) in reports.iter().enumerate() {
        let now = active(r);
        let cur: HashSet<String> = now.keys().map(|s| s.to_string()).collect();
        let mut by_severity: BTreeMap<Severity, usize> =
            Severity::ALL_DESC.iter().map(|s| (*s, 0)).collect();
        for sev in now.values() {
            *by_severity.entry(*sev).or_default() += 1;
        }
        let new: Vec<&String> = cur.difference(&prev).collect();
        let gone: Vec<String> = prev.difference(&cur).cloned().collect();
        for fp in &new {
            open.entry((*fp).clone())
                .or_insert((r.finished_at, now[fp.as_str()]));
        }
        for fp in &gone {
            if let Some((seen, sev)) = open.remove(fp) {
                fixed_days
                    .entry(sev)
                    .or_default()
                    .push(days(r.finished_at - seen));
            }
        }
        scans.push(ScanPoint {
            scan_id: r.scan_id.clone(),
            finished_at: r.finished_at,
            active: now.len(),
            by_severity,
            new: if i == 0 { 0 } else { new.len() },
            fixed: gone.len(),
        });
        prev = cur;
    }

    let last = reports.last().map(|r| r.finished_at);
    let mut by_severity = BTreeMap::new();
    for sev in Severity::ALL_DESC {
        let fixed = fixed_days.get(&sev).cloned().unwrap_or_default();
        let ages: Vec<f64> = open
            .values()
            .filter(|(_, s)| *s == sev)
            .filter_map(|(seen, _)| last.map(|l| days(l - *seen)))
            .collect();
        by_severity.insert(
            sev,
            SeverityStats {
                fixed: fixed.len(),
                mttr_days: (!fixed.is_empty())
                    .then(|| round1(fixed.iter().sum::<f64>() / fixed.len() as f64)),
                open: ages.len(),
                oldest_open_days: ages.iter().cloned().reduce(f64::max).map(round1),
            },
        );
    }
    Trend { scans, by_severity }
}

fn days(d: chrono::TimeDelta) -> f64 {
    d.num_seconds() as f64 / 86_400.0
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

/// Reports from files, or every `reddog-report.json` one level under a directory.
pub fn load_all(paths: &[PathBuf]) -> Result<Vec<Report>> {
    let mut files = Vec::new();
    for p in paths {
        if p.is_dir() {
            for e in std::fs::read_dir(p)? {
                let f = e?.path().join("reddog-report.json");
                if f.is_file() {
                    files.push(f);
                }
            }
        } else {
            files.push(p.clone());
        }
    }
    if files.len() < 2 {
        bail!("need at least two reports (got {})", files.len());
    }
    files.iter().map(|f| crate::report::load(f)).collect()
}

pub fn render(t: &Trend) -> String {
    let mut s = String::from("scan                         active  crit  high   med   new fixed\n");
    for p in &t.scans {
        let c = |sev| p.by_severity.get(&sev).copied().unwrap_or(0);
        s.push_str(&format!(
            "{:<28} {:>6} {:>5} {:>5} {:>5} {:>5} {:>5}\n",
            p.scan_id,
            p.active,
            c(Severity::Critical),
            c(Severity::High),
            c(Severity::Medium),
            p.new,
            p.fixed
        ));
    }
    s.push_str("\nseverity  fixed  MTTR(days)  open  oldest open(days)\n");
    for (sev, st) in t.by_severity.iter().rev() {
        let o = |v: Option<f64>| v.map(|x| format!("{x:.1}")).unwrap_or_else(|| "-".into());
        s.push_str(&format!(
            "{:<9} {:>5} {:>11} {:>5} {:>18}\n",
            format!("{sev:?}").to_lowercase(),
            st.fixed,
            o(st.mttr_days),
            st.open,
            o(st.oldest_open_days)
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, Finding, Location, Summary};

    fn f(id: &str, sev: Severity, line: u32) -> Finding {
        Finding::new(
            "sast",
            id,
            Category::CodeWeakness,
            sev,
            id,
            Location::File {
                path: "a.py".into(),
                line: Some(line),
            },
        )
    }

    fn rep(id: &str, day: i64, findings: Vec<Finding>) -> Report {
        let t = DateTime::<Utc>::from_timestamp(1_700_000_000 + day * 86_400, 0).unwrap();
        Report {
            tool: "reddog".into(),
            version: "0".into(),
            scan_id: id.into(),
            mode: "code".into(),
            started_at: t,
            finished_at: t,
            targets: vec![],
            runs: vec![],
            summary: Summary::from_findings(&findings),
            findings,
            gate: None,
            upgrades: vec![],
            license_obligations: None,
        }
    }

    #[test]
    fn new_fixed_and_mttr() {
        // Out of order on purpose: compute sorts by time.
        let reports = vec![
            rep("s3", 10, vec![f("b", Severity::Medium, 9)]),
            rep(
                "s1",
                0,
                vec![f("a", Severity::High, 1), f("b", Severity::Medium, 2)],
            ),
            rep(
                "s2",
                4,
                vec![f("b", Severity::Medium, 7), f("c", Severity::High, 3)],
            ),
        ];
        let t = compute(reports);
        let ids: Vec<_> = t.scans.iter().map(|s| s.scan_id.as_str()).collect();
        assert_eq!(ids, ["s1", "s2", "s3"]);
        assert_eq!((t.scans[1].new, t.scans[1].fixed), (1, 1)); // c new, a fixed; b moved lines only
        assert_eq!((t.scans[2].new, t.scans[2].fixed), (0, 1)); // c fixed
        let high = &t.by_severity[&Severity::High];
        assert_eq!(high.fixed, 2);
        assert_eq!(high.mttr_days, Some(5.0)); // a: 4 days, c: 6 days
        let med = &t.by_severity[&Severity::Medium];
        assert_eq!((med.open, med.oldest_open_days), (1, Some(10.0)));
        assert!(render(&t).contains("MTTR"));
    }
}
