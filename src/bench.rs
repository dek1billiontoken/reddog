//! Score the scanners against labelled fixtures.
//!
//! A manifest lists directories and the findings a correct scan must produce.
//! The score rewards finding every label (recall) without reporting anything
//! else (precision), so a scanner cannot look good by reporting everything.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use clap::Args;
use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::engine::{self, ExitCode, ScanRequest};
use crate::model::{Finding, RunStatus, Severity};
use crate::runner::DockerMode;
use crate::scanners::{Domain, Mode, ScannerId};

#[derive(Args, Debug)]
pub struct BenchArgs {
    /// Labelled fixture manifest (TOML).
    #[arg(long, default_value = "bench/example.toml")]
    pub manifest: PathBuf,
    /// Benchmark configuration file (defaults to the built-in settings).
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Print the score as JSON on stdout.
    #[arg(long)]
    pub json: bool,
    /// Fail when aggregate recall falls below this fraction (0-1).
    #[arg(long, value_parser = parse_fraction)]
    pub min_recall: Option<f64>,
    /// Fail when aggregate precision falls below this fraction (0-1).
    #[arg(long, value_parser = parse_fraction)]
    pub min_precision: Option<f64>,
}

fn parse_fraction(raw: &str) -> Result<f64, String> {
    let value: f64 = raw
        .parse()
        .map_err(|_| format!("`{raw}` is not a number"))?;
    if (0.0..=1.0).contains(&value) {
        Ok(value)
    } else {
        Err("expected a fraction between 0 and 1".into())
    }
}

fn relative_path(path: &str) -> Result<String> {
    let normalized = path.replace('\\', "/");
    let relative = Path::new(&normalized);
    if normalized.trim().is_empty()
        || normalized.contains(':')
        || relative.components().any(|part| {
            matches!(
                part,
                Component::ParentDir | Component::Prefix(_) | Component::RootDir
            )
        })
    {
        bail!("fixture path must be relative and stay inside its root: {path}");
    }
    Ok(relative
        .components()
        .filter_map(|part| match part {
            Component::Normal(name) => name.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/"))
}

#[derive(Debug)]
struct ValidatedFixture<'a> {
    fixture: &'a Fixture,
    root: PathBuf,
    scanners: Vec<ScannerId>,
}

fn validate_manifest<'a>(
    manifest: &'a mut Manifest,
    base: &Path,
) -> Result<Vec<ValidatedFixture<'a>>> {
    if manifest.fixture.is_empty() {
        bail!("manifest lists no fixtures");
    }
    let mut names = HashSet::new();
    let mut validated = Vec::with_capacity(manifest.fixture.len());
    for fixture in &mut manifest.fixture {
        if fixture.name.trim().is_empty() || !names.insert(fixture.name.trim().to_string()) {
            bail!(
                "fixture names must be nonblank and unique: `{}`",
                fixture.name
            );
        }
        let directory = relative_path(&fixture.path)
            .with_context(|| format!("fixture `{}` directory", fixture.name))?;
        let root = base
            .join(directory)
            .canonicalize()
            .with_context(|| format!("fixture `{}` directory is unavailable", fixture.name))?;
        if !root.starts_with(base) || !root.is_dir() {
            bail!(
                "fixture `{}` escapes manifest directory or is not a directory",
                fixture.name
            );
        }
        let scanners = resolve_scanners(fixture)?;
        let mut scanner_names = HashSet::new();
        if scanners
            .iter()
            .any(|scanner| !scanner_names.insert(scanner.name()))
        {
            bail!("fixture `{}` contains duplicate scanners", fixture.name);
        }
        let mut labels = HashSet::new();
        for expected in &mut fixture.expect {
            if expected.rule_id.is_none() && expected.cve.is_none() {
                bail!(
                    "fixture `{}` has an expectation without rule_id or cve",
                    fixture.name
                );
            }
            if [&expected.rule_id, &expected.cve]
                .into_iter()
                .flatten()
                .any(|value| value.trim().is_empty())
            {
                bail!("fixture `{}` has a blank rule_id or cve", fixture.name);
            }
            if expected.line == Some(0) {
                bail!("fixture `{}` has a zero line number", fixture.name);
            }
            if let Some(path) = &mut expected.path {
                let normalized = relative_path(path)
                    .with_context(|| format!("fixture `{}` label path", fixture.name))?;
                let candidate = root.join(&normalized).canonicalize().with_context(|| {
                    format!(
                        "fixture `{}` label file is unavailable: {path}",
                        fixture.name
                    )
                })?;
                if !candidate.starts_with(&root) || !candidate.is_file() {
                    bail!(
                        "fixture `{}` label path is not a file inside its root: {path}",
                        fixture.name
                    );
                }
                *path = normalized;
            }
            if !labels.insert((
                expected.rule_id.as_deref().unwrap_or(""),
                expected.cve.as_deref().map(str::to_ascii_uppercase),
                expected.severity,
                expected.path.as_deref().unwrap_or(""),
                expected.line,
            )) {
                bail!("fixture `{}` contains duplicate labels", fixture.name);
            }
        }
        validated.push(ValidatedFixture {
            fixture,
            root,
            scanners,
        });
    }
    Ok(validated)
}

fn validate_runs(scanners: &[ScannerId], runs: &[crate::model::ScannerRun]) -> Result<()> {
    let expected: HashSet<&str> = scanners.iter().map(|scanner| scanner.name()).collect();
    if expected.len() != scanners.len() {
        bail!("requested scanner identities are duplicated");
    }
    let mut seen = HashSet::new();
    for run in runs {
        if !expected.contains(run.scanner.as_str()) {
            bail!("unexpected scanner run `{}`", run.scanner);
        }
        if !seen.insert(run.scanner.as_str()) {
            bail!("duplicate scanner run `{}`", run.scanner);
        }
        if !matches!(run.status, RunStatus::Completed) {
            bail!(
                "scanner `{}` did not complete: {:?}",
                run.scanner,
                run.status
            );
        }
    }
    if seen != expected {
        bail!("one or more requested scanners did not run");
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    #[serde(default)]
    pub fixture: Vec<Fixture>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fixture {
    pub name: String,
    /// Directory to scan, relative to the manifest.
    pub path: String,
    /// Explicit scanners to run.
    #[serde(default)]
    pub scanners: Vec<String>,
    /// Benchmark fixtures use built-in scanners.
    #[serde(default)]
    pub external: bool,
    /// Findings a correct scan must report.
    pub expect: Vec<Expectation>,
    #[serde(default)]
    pub note: Option<String>,
}

/// One expected finding. Every field that is present must match; omitted
/// fields match anything.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Expectation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cve: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    /// Path relative to the fixture, such as `src/app.js` or `.env`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
}

impl Expectation {
    fn matches(&self, finding: &Finding, file_path: Option<&str>) -> bool {
        let rule = self
            .rule_id
            .as_deref()
            .is_none_or(|rule| finding.rule_id == rule);
        let cve = self.cve.as_deref().is_none_or(|cve| {
            finding
                .cve
                .iter()
                .any(|found| found.eq_ignore_ascii_case(cve))
        });
        let severity = self
            .severity
            .is_none_or(|severity| finding.severity == severity);
        let location = match (&self.path, &finding.location) {
            (Some(expected), crate::model::Location::File { line, .. }) => {
                file_path == Some(expected.as_str())
                    && self
                        .line
                        .is_none_or(|expected_line| *line == Some(expected_line))
            }
            (Some(_), _) => false,
            (None, crate::model::Location::File { line, .. }) => self
                .line
                .is_none_or(|expected_line| *line == Some(expected_line)),
            (None, _) => self.line.is_none(),
        };
        rule && cve && severity && location
    }
}

#[derive(Debug, Serialize)]
pub struct ExtraFinding {
    pub scanner: String,
    pub rule_id: String,
    pub severity: Severity,
    pub location: String,
}

#[derive(Debug, Serialize)]
pub struct FixtureScore {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Raw findings returned by the selected scanners.
    pub findings: usize,
    pub tp: usize,
    pub fp: usize,
    pub missed: Vec<Expectation>,
    pub extra: Vec<ExtraFinding>,
    pub recall: Option<f64>,
    pub precision: Option<f64>,
    pub f1: Option<f64>,
    /// Class keys of the labels that were matched, for per-class counts.
    #[serde(skip)]
    pub matched_classes: Vec<String>,
}

/// Raw counts for one detection class (a rule id, or a CVE for CVE-only labels).
#[derive(Debug, Default, Serialize, PartialEq)]
pub struct ClassCounts {
    pub tp: usize,
    pub fp: usize,
    pub missed: usize,
    pub recall: Option<f64>,
    pub precision: Option<f64>,
}

impl Expectation {
    fn class(&self) -> String {
        self.rule_id
            .clone()
            .or_else(|| self.cve.as_ref().map(|cve| cve.to_ascii_uppercase()))
            .unwrap_or_default()
    }
}

/// Per-class counts across fixtures, so one strong class cannot mask a weak one.
fn class_counts(scores: &[FixtureScore]) -> std::collections::BTreeMap<String, ClassCounts> {
    let mut classes: std::collections::BTreeMap<String, ClassCounts> = Default::default();
    for score in scores {
        for class in &score.matched_classes {
            classes.entry(class.clone()).or_default().tp += 1;
        }
        for miss in &score.missed {
            classes.entry(miss.class()).or_default().missed += 1;
        }
        for extra in &score.extra {
            classes.entry(extra.rule_id.clone()).or_default().fp += 1;
        }
    }
    for counts in classes.values_mut() {
        counts.recall = ratio(counts.tp, counts.tp + counts.missed);
        counts.precision = ratio(counts.tp, counts.tp + counts.fp);
    }
    classes
}

#[derive(Debug, Serialize)]
pub struct Score {
    pub tp: usize,
    pub fp: usize,
    pub missed: usize,
    pub recall: Option<f64>,
    pub precision: Option<f64>,
    pub f1: Option<f64>,
    pub passed: bool,
}

#[derive(Serialize)]
struct Thresholds {
    min_recall: Option<f64>,
    min_precision: Option<f64>,
}

#[derive(Serialize)]
struct BenchOutput<'a> {
    aggregate: &'a Score,
    classes: std::collections::BTreeMap<String, ClassCounts>,
    fixtures: &'a [FixtureScore],
    thresholds: Thresholds,
    passed: bool,
}

pub async fn run(args: BenchArgs, cfg: &Config) -> Result<ExitCode> {
    let manifest_path = &args.manifest;
    let raw = std::fs::read_to_string(manifest_path)
        .with_context(|| format!("reading {}", manifest_path.display()))?;
    let mut manifest: Manifest = toml::from_str(&raw)
        .with_context(|| format!("{} is not a bench manifest", manifest_path.display()))?;
    let base = manifest_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()
        .with_context(|| format!("canonicalizing manifest parent {}", manifest_path.display()))?;
    let fixtures = validate_manifest(&mut manifest, &base)?;

    if !cfg.suppress.is_empty() {
        bail!("benchmark config must not contain suppressions; raw findings are scored");
    }

    let workspace = tempfile::Builder::new()
        .prefix("reddog-bench-")
        .tempdir()
        .context("creating benchmark workspace")?;
    let mut scores = Vec::with_capacity(fixtures.len());
    for ValidatedFixture {
        fixture,
        root,
        scanners,
    } in fixtures
    {
        if scanners.iter().any(|scanner| cfg.skip.contains(scanner)) {
            bail!(
                "fixture `{}` requests a scanner disabled by configuration",
                fixture.name
            );
        }
        let findings = scan_fixture(fixture, &root, &scanners, cfg, workspace.path()).await?;
        scores.push(score_fixture(fixture, &findings));
    }

    let aggregate = aggregate(&scores, args.min_recall, args.min_precision);

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&BenchOutput {
                aggregate: &aggregate,
                classes: class_counts(&scores),
                fixtures: &scores,
                thresholds: Thresholds {
                    min_recall: args.min_recall,
                    min_precision: args.min_precision,
                },
                passed: aggregate.passed,
            })?
        );
    } else {
        print_table(&scores, &aggregate);
    }
    Ok(if aggregate.passed {
        ExitCode::Ok
    } else {
        ExitCode::GateFailed
    })
}

fn resolve_scanners(fixture: &Fixture) -> Result<Vec<ScannerId>> {
    if fixture.external {
        bail!("fixture `{}` must use built-in scanners", fixture.name);
    }
    if fixture.scanners.is_empty() {
        bail!(
            "fixture `{}` must select at least one scanner",
            fixture.name
        );
    }
    let mut scanners = Vec::with_capacity(fixture.scanners.len());
    for name in &fixture.scanners {
        let id = ScannerId::ALL
            .into_iter()
            .find(|id| id.name() == name)
            .ok_or_else(|| anyhow!("fixture `{}`: unknown scanner `{name}`", fixture.name))?;
        if id.domain() != Domain::Code {
            bail!(
                "fixture `{}`: `{name}` is not a code scanner; bench scans source trees",
                fixture.name
            );
        }
        if id.is_external() {
            bail!(
                "fixture `{}` uses external scanner `{name}`; bench uses built-in scanners",
                fixture.name
            );
        }
        scanners.push(id);
    }
    Ok(scanners)
}

async fn scan_fixture(
    fixture: &Fixture,
    path: &Path,
    scanners: &[ScannerId],
    cfg: &Config,
    out_dir: &Path,
) -> Result<Vec<Finding>> {
    let mut request = ScanRequest::defaults(Mode::Code);
    request.paths = vec![path.to_path_buf()];
    request.only = scanners.to_vec();
    request.no_external = true;
    request.offline = true;
    request.docker = DockerMode::Never;
    request.quiet = true;
    request.formats = Vec::new();
    request.out_dir = out_dir.to_path_buf();
    let output = engine::execute(request, cfg)
        .await
        .with_context(|| format!("scanning fixture `{}`", fixture.name))?;
    validate_runs(scanners, &output.report.runs)
        .with_context(|| format!("fixture `{}`", fixture.name))?;
    Ok(output.report.findings)
}

fn score_fixture(fixture: &Fixture, findings: &[Finding]) -> FixtureScore {
    let file_paths: Vec<_> = findings
        .iter()
        .map(|finding| match &finding.location {
            crate::model::Location::File { path, .. } => relative_path(path).ok(),
            _ => None,
        })
        .collect();
    let matches: Vec<Vec<usize>> = fixture
        .expect
        .iter()
        .map(|expectation| {
            findings
                .iter()
                .zip(&file_paths)
                .enumerate()
                .filter_map(|(index, (finding, path))| {
                    expectation
                        .matches(finding, path.as_deref())
                        .then_some(index)
                })
                .collect()
        })
        .collect();
    let mut assigned = vec![None; findings.len()];
    let mut missed = Vec::new();
    for (index, expectation) in fixture.expect.iter().enumerate() {
        let mut visited = vec![false; findings.len()];
        if !assign_finding(index, &matches, &mut visited, &mut assigned) {
            missed.push(expectation.clone());
        }
    }
    let tp = fixture.expect.len() - missed.len();
    let fp = findings.len() - tp;
    let matched_classes = assigned
        .iter()
        .flatten()
        .map(|&label| fixture.expect[label].class())
        .collect();
    let extra = findings
        .iter()
        .enumerate()
        .filter(|(index, _)| assigned[*index].is_none())
        .map(|(_, finding)| ExtraFinding {
            scanner: finding.scanner.clone(),
            rule_id: finding.rule_id.clone(),
            severity: finding.severity,
            location: finding.location.to_string(),
        })
        .collect();
    let recall = ratio(tp, tp + missed.len());
    let precision = ratio(tp, tp + fp);
    let f1 = harmonic_counts(tp, fp, missed.len());
    FixtureScore {
        name: fixture.name.clone(),
        note: fixture.note.clone(),
        findings: findings.len(),
        tp,
        fp,
        missed,
        extra,
        recall,
        precision,
        f1,
        matched_classes,
    }
}

// Reassign an earlier label when it has another match, so overlapping labels
// do not lose a true positive based on the order of the findings.
fn assign_finding(
    label: usize,
    matches: &[Vec<usize>],
    visited: &mut [bool],
    assigned: &mut [Option<usize>],
) -> bool {
    for &finding in &matches[label] {
        if visited[finding] {
            continue;
        }
        visited[finding] = true;
        if assigned[finding]
            .is_none_or(|previous| assign_finding(previous, matches, visited, assigned))
        {
            assigned[finding] = Some(label);
            return true;
        }
    }
    false
}

fn aggregate(
    scores: &[FixtureScore],
    min_recall: Option<f64>,
    min_precision: Option<f64>,
) -> Score {
    let tp: usize = scores.iter().map(|score| score.tp).sum();
    let fp: usize = scores.iter().map(|score| score.fp).sum();
    let missed: usize = scores.iter().map(|score| score.missed.len()).sum();
    let recall = ratio(tp, tp + missed);
    let precision = ratio(tp, tp + fp);
    let f1 = harmonic_counts(tp, fp, missed);
    let passed = min_recall.is_none_or(|min| recall.is_some_and(|value| value >= min))
        && min_precision.is_none_or(|min| precision.is_some_and(|value| value >= min));
    Score {
        tp,
        fp,
        missed,
        recall,
        precision,
        f1,
        passed,
    }
}

fn ratio(part: usize, whole: usize) -> Option<f64> {
    (whole > 0).then(|| part as f64 / whole as f64)
}

fn harmonic_counts(tp: usize, fp: usize, missed: usize) -> Option<f64> {
    let denominator = 2 * tp + fp + missed;
    (denominator > 0).then(|| (2 * tp) as f64 / denominator as f64)
}

fn print_table(scores: &[FixtureScore], aggregate: &Score) {
    let width = scores
        .iter()
        .map(|score| score.name.len())
        .chain(std::iter::once("aggregate".len()))
        .max()
        .unwrap_or(9);
    println!(
        "{:<width$}  {:>3}  {:>3}  {:>3}  {:>7}  {:>9}  {:>5}",
        "fixture", "tp", "fp", "fn", "recall", "precision", "f1"
    );
    for score in scores {
        println!(
            "{:<width$}  {:>3}  {:>3}  {:>3}  {:>7}  {:>9}  {:>5}",
            score.name,
            score.tp,
            score.fp,
            score.missed.len(),
            metric(score.recall, true),
            metric(score.precision, true),
            metric(score.f1, false)
        );
        if let Some(note) = &score.note {
            println!("{:<width$}  note: {note}", "");
        }
        for miss in &score.missed {
            println!("{:<width$}  missed: {}", "", label(miss));
        }
        for extra in &score.extra {
            println!(
                "{:<width$}  extra:  {} ({}, {})",
                "",
                extra.rule_id,
                extra.severity.as_str(),
                extra.location
            );
        }
    }
    println!(
        "{:<width$}  {:>3}  {:>3}  {:>3}  {:>7}  {:>9}  {:>5}",
        "aggregate",
        aggregate.tp,
        aggregate.fp,
        aggregate.missed,
        metric(aggregate.recall, true),
        metric(aggregate.precision, true),
        metric(aggregate.f1, false)
    );
    let classes = class_counts(scores);
    let width = classes.keys().map(String::len).max().unwrap_or(5).max(5);
    println!();
    println!(
        "{:<width$}  {:>3}  {:>3}  {:>3}  {:>7}  {:>9}",
        "class", "tp", "fp", "fn", "recall", "precision"
    );
    for (class, counts) in &classes {
        println!(
            "{:<width$}  {:>3}  {:>3}  {:>3}  {:>7}  {:>9}",
            class,
            counts.tp,
            counts.fp,
            counts.missed,
            metric(counts.recall, true),
            metric(counts.precision, true)
        );
    }
}

fn metric(value: Option<f64>, percent: bool) -> String {
    match value {
        Some(v) if percent => format!("{:.1}%", v * 100.0),
        Some(v) => format!("{v:.3}"),
        None => "N/A".into(),
    }
}

fn label(expectation: &Expectation) -> String {
    let mut parts = Vec::new();
    if let Some(rule) = &expectation.rule_id {
        parts.push(rule.clone());
    }
    if let Some(cve) = &expectation.cve {
        parts.push(cve.clone());
    }
    if let Some(severity) = expectation.severity {
        parts.push(severity.as_str().to_string());
    }
    if let Some(path) = &expectation.path {
        parts.push(path.clone());
    }
    if let Some(line) = expectation.line {
        parts.push(format!("line {line}"));
    }
    parts.join(" · ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, Finding, Location};

    fn vulnerability(rule_id: &str, severity: Severity) -> Finding {
        Finding::new(
            "deps",
            rule_id,
            Category::Vulnerability,
            severity,
            "test",
            Location::Package {
                name: "openssl".into(),
                version: "1.0".into(),
                target: "app".into(),
            },
        )
    }

    fn fixture(expect: Vec<Expectation>) -> Fixture {
        Fixture {
            name: "t".into(),
            path: ".".into(),
            scanners: vec!["sast".into()],
            external: false,
            expect,
            note: None,
        }
    }

    fn expectation(rule_id: &str) -> Expectation {
        Expectation {
            rule_id: Some(rule_id.into()),
            cve: None,
            severity: None,
            path: None,
            line: None,
        }
    }

    #[test]
    fn manifest_rejects_empty_identity() {
        let f = fixture(vec![Expectation {
            rule_id: None,
            cve: None,
            severity: None,
            path: None,
            line: None,
        }]);
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        assert!(validate_manifest(&mut Manifest { fixture: vec![f] }, &base).is_err());
    }

    /// A canonical temporary base with one fixture directory `app/`.
    fn manifest_base() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        std::fs::create_dir(base.join("app")).unwrap();
        (dir, base)
    }

    fn validation_error(base: &Path, fixtures: Vec<Fixture>) -> String {
        let mut manifest = Manifest { fixture: fixtures };
        validate_manifest(&mut manifest, base)
            .expect_err("manifest must be rejected")
            .to_string()
    }

    fn app_fixture(name: &str) -> Fixture {
        Fixture {
            name: name.into(),
            path: "app".into(),
            ..fixture(vec![])
        }
    }

    #[test]
    fn manifest_accepts_explicit_negative_fixture() {
        let (_dir, base) = manifest_base();
        let mut manifest = Manifest {
            fixture: vec![app_fixture("clean")],
        };
        let validated = validate_manifest(&mut manifest, &base).unwrap();
        assert_eq!(validated[0].scanners, [ScannerId::Sast]);
    }

    #[test]
    fn manifest_rejects_duplicate_fixture_names() {
        let (_dir, base) = manifest_base();
        let error = validation_error(&base, vec![app_fixture("a"), app_fixture(" a ")]);
        assert!(error.contains("unique"), "{error}");
    }

    #[test]
    fn manifest_rejects_empty_and_duplicate_scanner_sets() {
        let (_dir, base) = manifest_base();
        let empty = Fixture {
            scanners: vec![],
            ..app_fixture("a")
        };
        assert!(validation_error(&base, vec![empty]).contains("at least one scanner"));
        let duplicated = Fixture {
            scanners: vec!["sast".into(), "sast".into()],
            ..app_fixture("a")
        };
        assert!(validation_error(&base, vec![duplicated]).contains("duplicate scanners"));
    }

    #[test]
    fn manifest_rejects_external_and_host_scanners() {
        let (_dir, base) = manifest_base();
        for (scanners, external) in [
            (vec!["semgrep".to_string()], false),
            (vec!["ports".to_string()], false),
            (vec!["sast".to_string()], true),
            (vec!["no-such-scanner".to_string()], false),
        ] {
            let case = Fixture {
                scanners: scanners.clone(),
                external,
                ..app_fixture("a")
            };
            let mut manifest = Manifest {
                fixture: vec![case],
            };
            assert!(
                validate_manifest(&mut manifest, &base).is_err(),
                "{scanners:?} external={external}"
            );
        }
    }

    #[test]
    fn manifest_rejects_root_escape() {
        let (_dir, base) = manifest_base();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), "").unwrap();
        let parent = Fixture {
            path: "../app".into(),
            ..app_fixture("a")
        };
        assert!(validation_error(&base, vec![parent]).contains("directory"));
        let label = Fixture {
            expect: vec![Expectation {
                path: Some("../secret.txt".into()),
                ..expectation("r")
            }],
            ..app_fixture("a")
        };
        assert!(validation_error(&base, vec![label]).contains("label path"));

        // Symlinks need extra privileges on Windows; cover them where allowed.
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(outside.path(), base.join("link")).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_dir(outside.path(), base.join("link")).is_ok();
        if linked {
            let escaped_root = Fixture {
                path: "link".into(),
                ..app_fixture("a")
            };
            assert!(validation_error(&base, vec![escaped_root]).contains("escapes"));
        }
    }

    #[test]
    fn fixture_path_normalizes_windows_separators() {
        assert_eq!(relative_path(r"src\app.js").unwrap(), "src/app.js");
        for invalid in [
            "",
            "../app.js",
            r"src\..\app.js",
            "/app.js",
            r"C:\app.js",
            r"\app.js",
        ] {
            assert!(relative_path(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn every_present_field_must_match() {
        let rich = Expectation {
            rule_id: Some("r".into()),
            cve: None,
            severity: Some(Severity::High),
            path: None,
            line: None,
        };
        let mut finding = vulnerability("r", Severity::High);
        assert!(rich.matches(&finding, None));
        finding.severity = Severity::Low;
        assert!(!rich.matches(&finding, None));
    }

    #[test]
    fn empty_predictions_preserve_undefined_precision() {
        let score = score_fixture(&fixture(vec![expectation("r")]), &[]);
        assert_eq!(score.recall, Some(0.0));
        assert_eq!(score.precision, None);
        assert_eq!(score.f1, Some(0.0));
        let scores = [score];
        assert!(!aggregate(&scores, None, Some(0.0)).passed);
        assert!(aggregate(&scores, Some(0.0), None).passed);
        assert!(!aggregate(&scores, Some(1e-10), None).passed);
    }

    #[test]
    fn negative_clean_metrics_are_undefined() {
        let score = score_fixture(&fixture(vec![]), &[]);
        assert_eq!((score.tp, score.fp, score.missed.len()), (0, 0, 0));
        assert_eq!(
            (score.recall, score.precision, score.f1),
            (None, None, None)
        );
    }

    #[test]
    fn a_repeated_finding_is_only_credited_once() {
        let mut findings = vec![vulnerability("r", Severity::High); 3];
        for (index, finding) in findings.iter_mut().enumerate() {
            finding.fingerprint = format!("f{index}");
        }
        let score = score_fixture(&fixture(vec![expectation("r")]), &findings);
        assert_eq!((score.tp, score.fp), (1, 2));
        assert!((score.precision.unwrap() - 1.0 / 3.0).abs() < 1e-9);
    }

    #[test]
    fn a_missing_label_costs_recall() {
        let score = score_fixture(&fixture(vec![expectation("r")]), &[]);
        assert_eq!(score.tp, 0);
        assert_eq!(score.missed.len(), 1);
        assert_eq!(score.recall, Some(0.0));
    }

    #[test]
    fn thresholds_override_a_perfect_score() {
        let scores = vec![score_fixture(
            &fixture(vec![expectation("r")]),
            &[vulnerability("r", Severity::High)],
        )];
        assert!(aggregate(&scores, Some(1.0), Some(1.0)).passed);
        assert!(!aggregate(&scores, Some(1.01), None).passed);
    }

    #[test]
    fn overlapping_labels_match_independently_of_finding_order() {
        let high = Expectation {
            severity: Some(Severity::High),
            ..expectation("r")
        };
        let fixture = fixture(vec![expectation("r"), high]);
        let mut findings = [
            vulnerability("r", Severity::High),
            vulnerability("r", Severity::Low),
        ];
        for _ in 0..2 {
            let score = score_fixture(&fixture, &findings);
            assert_eq!((score.tp, score.fp, score.missed.len()), (2, 0, 0));
            findings.reverse();
        }
    }

    #[test]
    fn label_paths_match_exact_files_and_lines() {
        let case = fixture(vec![Expectation {
            path: Some("app.js".into()),
            line: Some(7),
            ..expectation("r")
        }]);
        let findings = ["backup/app.js", "app.js"].map(|path| {
            let mut finding = vulnerability("r", Severity::High);
            finding.location = Location::File {
                path: path.into(),
                line: Some(7),
            };
            finding
        });
        let score = score_fixture(&case, &findings);
        assert_eq!((score.tp, score.fp), (1, 1));
        assert_eq!(score.extra[0].location, "backup/app.js:7");
    }

    #[test]
    fn statuses_and_duplicate_markers_do_not_hide_extra_findings() {
        use crate::model::FindingStatus;
        let mut suppressed = vulnerability("extra-suppressed", Severity::Low);
        suppressed.status = Some(FindingStatus::Suppressed {
            reason: "test".into(),
        });
        let mut baseline = vulnerability("extra-baseline", Severity::Low);
        baseline.status = Some(FindingStatus::Baseline);
        let mut duplicate = vulnerability("extra-duplicate", Severity::Low);
        duplicate.duplicate_of = Some("other".into());
        let findings = [
            vulnerability("r", Severity::High),
            suppressed,
            baseline,
            duplicate,
        ];
        let score = score_fixture(&fixture(vec![expectation("r")]), &findings);
        assert_eq!((score.tp, score.fp), (1, 3));
    }

    #[test]
    fn class_counts_split_tp_fp_and_missed_by_rule() {
        let a = score_fixture(
            &fixture(vec![expectation("r"), expectation("s")]),
            &[
                vulnerability("r", Severity::High),
                vulnerability("x", Severity::Low),
            ],
        );
        let b = score_fixture(
            &fixture(vec![Expectation {
                rule_id: None,
                cve: Some("cve-2024-1".into()),
                ..expectation("r")
            }]),
            &[vulnerability("r", Severity::High)],
        );
        let classes = class_counts(&[a, b]);
        let get = |k: &str| {
            let c = &classes[k];
            (c.tp, c.fp, c.missed)
        };
        assert_eq!(get("r"), (1, 1, 0));
        assert_eq!(get("s"), (0, 0, 1));
        assert_eq!(get("x"), (0, 1, 0));
        assert_eq!(get("CVE-2024-1"), (0, 0, 1));
        assert_eq!(classes["s"].precision, None);
        assert_eq!(classes["x"].recall, None);
    }

    #[test]
    fn normalized_labels_cannot_encode_the_same_expectation_twice() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        std::fs::create_dir(base.join("src")).unwrap();
        std::fs::write(base.join("src/app.js"), "").unwrap();
        let labels = ["src/app.js", r".\src\app.js"].map(|path| Expectation {
            path: Some(path.into()),
            ..expectation("r")
        });
        let mut manifest = Manifest {
            fixture: vec![fixture(labels.into())],
        };
        let error = validate_manifest(&mut manifest, &base).unwrap_err();
        assert!(error.to_string().contains("duplicate labels"));
    }

    #[test]
    fn only_complete_requested_runs_pass_validation() {
        use crate::model::ScannerRun;
        let run = |scanner: &str, status| ScannerRun {
            scanner: scanner.into(),
            engine: "builtin".into(),
            status,
            duration_ms: 0,
            findings: 0,
            artifacts: vec![],
        };
        let selected = [ScannerId::Sast];
        assert!(validate_runs(&selected, &[]).is_err());
        for status in [
            RunStatus::Skipped {
                reason: "test".into(),
            },
            RunStatus::Partial {
                errors: vec!["test".into()],
            },
            RunStatus::Failed {
                error: "test".into(),
            },
        ] {
            assert!(validate_runs(&selected, &[run("sast", status)]).is_err());
        }
        let completed = run("sast", RunStatus::Completed);
        assert!(validate_runs(&selected, std::slice::from_ref(&completed)).is_ok());
        assert!(validate_runs(&selected, &[completed.clone(), completed]).is_err());
        assert!(validate_runs(&selected, &[run("secrets", RunStatus::Completed)]).is_err());
    }

    #[test]
    fn shipped_manifest_lists_existing_fixtures() {
        let raw = include_str!("../bench/example.toml");
        let manifest: Manifest = toml::from_str(raw).expect("valid manifest");
        assert!(!manifest.fixture.is_empty());
        for fixture in &manifest.fixture {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("bench")
                .join(&fixture.path);
            assert!(
                path.is_dir(),
                "{} missing at {}",
                fixture.name,
                path.display()
            );
            assert!(
                !fixture.scanners.is_empty(),
                "{} has no explicit scanners",
                fixture.name
            );
        }
    }
}
