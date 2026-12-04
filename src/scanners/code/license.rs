//! Native open-source license detection and risk classification.
//!
//! Sources are license texts (`LICENSE*`/`COPYING*`), SPDX header comments and
//! the license fields recorded in lockfiles. SPDX expressions are evaluated per
//! operand, so a deny or allow rule for one license never leaks onto the other
//! operands of a compound expression.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::config::LicensePolicy;
use crate::model::{Category, Finding, Location, Severity};

use super::{inventory, walk};

const SCANNER: &str = "license";
const HEADER_LINES: usize = 30;
/// Lockfiles are untrusted input; this also bounds the parser's recursion.
const MAX_EXPRESSION_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LicenseRisk {
    Forbidden,
    Restricted,
    Reciprocal,
    Notice,
    Unencumbered,
    Unknown,
}

impl LicenseRisk {
    pub fn as_str(self) -> &'static str {
        match self {
            LicenseRisk::Forbidden => "forbidden",
            LicenseRisk::Restricted => "restricted",
            LicenseRisk::Reciprocal => "reciprocal",
            LicenseRisk::Notice => "notice",
            LicenseRisk::Unencumbered => "unencumbered",
            LicenseRisk::Unknown => "unknown",
        }
    }

    fn severity(self) -> Severity {
        match self {
            LicenseRisk::Forbidden => Severity::High,
            LicenseRisk::Restricted => Severity::Medium,
            LicenseRisk::Reciprocal => Severity::Low,
            LicenseRisk::Notice | LicenseRisk::Unencumbered | LicenseRisk::Unknown => {
                Severity::Info
            }
        }
    }

    /// Obligations that apply together: an unknown license is worse than a
    /// permissive one but never masks a known copyleft one.
    fn rank(self) -> u8 {
        match self {
            LicenseRisk::Unencumbered => 0,
            LicenseRisk::Notice => 1,
            LicenseRisk::Unknown => 2,
            LicenseRisk::Reciprocal => 3,
            LicenseRisk::Restricted => 4,
            LicenseRisk::Forbidden => 5,
        }
    }
}

#[derive(Debug, PartialEq)]
enum Expr {
    Id(String),
    With(Box<Expr>, String),
    And(Vec<Expr>),
    Or(Vec<Expr>),
}

#[derive(Debug, PartialEq)]
enum Token {
    Open,
    Close,
    And,
    Or,
    With,
    Name(String),
}

fn tokenize(raw: &str) -> Vec<Token> {
    // Legacy Cargo manifests write alternatives as `MIT/Apache-2.0`.
    let raw = if raw.contains("://") {
        raw.to_string()
    } else {
        raw.replace('/', " OR ")
    };
    let spaced = raw.replace('(', " ( ").replace(')', " ) ");
    let mut out: Vec<Token> = Vec::new();
    for word in spaced.split_whitespace() {
        let token = match word {
            "(" => Token::Open,
            ")" => Token::Close,
            "AND" | "and" => Token::And,
            "OR" | "or" => Token::Or,
            "WITH" | "with" => Token::With,
            name => {
                // Free-form names ("Apache License 2.0") stay one operand.
                if let Some(Token::Name(previous)) = out.last_mut() {
                    previous.push(' ');
                    previous.push_str(name);
                    continue;
                }
                Token::Name(name.to_string())
            }
        };
        out.push(token);
    }
    out
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn eat(&mut self, token: Token) -> bool {
        let found = self.tokens.get(self.pos) == Some(&token);
        if found {
            self.pos += 1;
        }
        found
    }

    fn or(&mut self) -> Expr {
        let mut items = vec![self.and()];
        while self.eat(Token::Or) {
            items.push(self.and());
        }
        single_or(items, Expr::Or)
    }

    fn and(&mut self) -> Expr {
        let mut items = vec![self.with()];
        while self.eat(Token::And) {
            items.push(self.with());
        }
        single_or(items, Expr::And)
    }

    fn with(&mut self) -> Expr {
        let base = self.primary();
        if self.eat(Token::With)
            && let Some(Token::Name(exception)) = self.tokens.get(self.pos)
        {
            let exception = exception.clone();
            self.pos += 1;
            return Expr::With(Box::new(base), exception);
        }
        base
    }

    fn primary(&mut self) -> Expr {
        if self.eat(Token::Open) {
            let inner = self.or();
            self.eat(Token::Close);
            return inner;
        }
        match self.tokens.get(self.pos) {
            Some(Token::Name(name)) => {
                let name = name.clone();
                self.pos += 1;
                Expr::Id(name)
            }
            _ => Expr::Id(String::new()),
        }
    }
}

fn single_or(mut items: Vec<Expr>, combine: fn(Vec<Expr>) -> Expr) -> Expr {
    if items.len() == 1 {
        items.remove(0)
    } else {
        combine(items)
    }
}

fn parse(raw: &str) -> Expr {
    if raw.len() > MAX_EXPRESSION_BYTES {
        return Expr::Id(String::new());
    }
    let mut parser = Parser {
        tokens: tokenize(raw),
        pos: 0,
    };
    let mut items = vec![parser.or()];
    // Malformed leftovers are conservatively treated as additional obligations.
    while parser.pos < parser.tokens.len() {
        let before = parser.pos;
        let next = parser.or();
        if parser.pos == before {
            parser.pos += 1;
        } else {
            items.push(next);
        }
    }
    single_or(items, Expr::And)
}

fn classify_id(id: &str) -> LicenseRisk {
    let id = id.trim().to_ascii_lowercase();
    let id = id.strip_prefix("the ").unwrap_or(&id);
    // `family` must end at a version or word boundary, so `mpl` != `mplus`.
    let is = |families: &[&str]| {
        families.iter().any(|family| {
            id.strip_prefix(family).is_some_and(|rest| {
                rest.chars()
                    .next()
                    .is_none_or(|c| c.is_ascii_digit() || "-+v ,.".contains(c))
            })
        })
    };
    if is(&["agpl", "sspl", "commons-clause", "busl", "bsl-1.1"]) {
        LicenseRisk::Forbidden
    } else if is(&["gpl", "lgpl"]) {
        LicenseRisk::Restricted
    } else if is(&["mpl", "epl", "cddl", "eupl", "osl"]) {
        LicenseRisk::Reciprocal
    } else if is(&["unlicense", "cc0", "0bsd", "wtfpl"]) {
        // npm's "UNLICENSED" means proprietary; the boundary rule excludes it.
        LicenseRisk::Unencumbered
    } else if is(&[
        "mit",
        "bsd",
        "apache",
        "isc",
        "zlib",
        "psf",
        "python-2.0",
        "bsl-1.0",
        "x11",
        "unicode",
    ]) {
        LicenseRisk::Notice
    } else {
        LicenseRisk::Unknown
    }
}

fn risk_of(expr: &Expr) -> LicenseRisk {
    match expr {
        Expr::Id(id) => classify_id(id),
        // Exceptions only relax the base license; Commons-Clause adds a limit.
        Expr::With(base, exception) => match classify_id(exception) {
            LicenseRisk::Forbidden => LicenseRisk::Forbidden,
            _ => risk_of(base),
        },
        Expr::And(items) => items
            .iter()
            .map(risk_of)
            .max_by_key(|r| r.rank())
            .unwrap_or(LicenseRisk::Unknown),
        // The licensee picks, but an unrecognized alternative is no safe pick.
        Expr::Or(items) => items
            .iter()
            .map(risk_of)
            .filter(|r| *r != LicenseRisk::Unknown)
            .min_by_key(|r| r.rank())
            .unwrap_or(LicenseRisk::Unknown),
    }
}

/// Risk of an SPDX identifier or expression: `OR` takes the least restrictive
/// operand, `AND` and `WITH` the most restrictive.
#[allow(dead_code)] // public query; reporting works on parsed operands
pub fn classify(spdx_expr: &str) -> LicenseRisk {
    risk_of(&parse(spdx_expr))
}

/// The operand that decides how an expression is reported.
struct Hit {
    id: String,
    risk: LicenseRisk,
    severity: Severity,
    denied: bool,
}

fn listed_exactly(list: &[String], name: &str) -> bool {
    list.iter().any(|entry| entry.eq_ignore_ascii_case(name))
}

fn assess_id(id: &str, policy: &LicensePolicy) -> Option<Hit> {
    if id.is_empty() {
        return None;
    }
    let risk = classify_id(id);
    let (severity, _) = policy.evaluate(id, risk.severity())?;
    // `evaluate` reports deny-listed names even when classified below the floor.
    let denied = policy
        .deny
        .iter()
        .any(|p| id.to_ascii_lowercase().starts_with(&p.to_ascii_lowercase()));
    Some(Hit {
        id: id.to_string(),
        risk,
        severity,
        denied,
    })
}

fn worst(hits: impl Iterator<Item = Hit>) -> Option<Hit> {
    hits.max_by_key(|h| (h.severity, h.risk.rank()))
}

fn assess(expr: &Expr, policy: &LicensePolicy) -> Option<Hit> {
    match expr {
        Expr::Id(id) => assess_id(id, policy),
        Expr::With(base, exception) => {
            let base_hit = assess(base, policy);
            if classify_id(exception) == LicenseRisk::Forbidden {
                worst(base_hit.into_iter().chain(assess_id(exception, policy)))
            } else {
                base_hit
            }
        }
        Expr::And(items) => worst(items.iter().filter_map(|e| assess(e, policy))),
        Expr::Or(items) => {
            if items
                .iter()
                .any(|e| matches!(e, Expr::Id(id) if listed_exactly(&policy.allow, id)))
            {
                return None;
            }
            let any_known = items.iter().any(|e| risk_of(e) != LicenseRisk::Unknown);
            let mut best: Option<Hit> = None;
            for item in items {
                if any_known && risk_of(item) == LicenseRisk::Unknown {
                    continue;
                }
                // One acceptable alternative makes the whole choice acceptable.
                let hit = assess(item, policy)?;
                if best
                    .as_ref()
                    .is_none_or(|b| (hit.severity, hit.risk.rank()) < (b.severity, b.risk.rank()))
                {
                    best = Some(hit);
                }
            }
            best
        }
    }
}

const KNOWN_IDS: &[&str] = &[
    "0BSD",
    "AFL-2.1",
    "AFL-3.0",
    "AGPL-1.0-only",
    "AGPL-1.0-or-later",
    "AGPL-3.0",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "Apache-1.1",
    "Apache-2.0",
    "Artistic-1.0",
    "Artistic-2.0",
    "BlueOak-1.0.0",
    "BSD-1-Clause",
    "BSD-2-Clause",
    "BSD-2-Clause-Patent",
    "BSD-3-Clause",
    "BSD-3-Clause-Clear",
    "BSD-4-Clause",
    "BSL-1.0",
    "BUSL-1.1",
    "CC-BY-3.0",
    "CC-BY-4.0",
    "CC-BY-SA-4.0",
    "CC0-1.0",
    "CDDL-1.0",
    "CDDL-1.1",
    "curl",
    "EPL-1.0",
    "EPL-2.0",
    "EUPL-1.1",
    "EUPL-1.2",
    "GPL-1.0-only",
    "GPL-1.0-or-later",
    "GPL-2.0",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-3.0",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "HPND",
    "ISC",
    "LGPL-2.0",
    "LGPL-2.0-only",
    "LGPL-2.0-or-later",
    "LGPL-2.1",
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "LGPL-3.0",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
    "MIT",
    "MIT-0",
    "MPL-1.0",
    "MPL-1.1",
    "MPL-2.0",
    "MS-PL",
    "MS-RL",
    "NCSA",
    "ODbL-1.0",
    "OFL-1.1",
    "OpenSSL",
    "OSL-3.0",
    "PostgreSQL",
    "PSF-2.0",
    "Python-2.0",
    "Ruby",
    "SSPL-1.0",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "Unlicense",
    "UPL-1.0",
    "WTFPL",
    "X11",
    "Zlib",
    "ZPL-2.1",
];

/// A declared license that is safe to put into an SBOM document.
#[derive(Debug, PartialEq)]
pub(super) enum SpdxLicense {
    Id(String),
    Expression(String),
}

fn known_id(raw: &str) -> Option<&'static str> {
    KNOWN_IDS
        .iter()
        .find(|id| id.eq_ignore_ascii_case(raw))
        .copied()
}

/// Canonical text of an expression, or None if any operand is not a known id.
fn render(expr: &Expr) -> Option<String> {
    let join = |items: &[Expr], operator: &str| {
        let parts: Option<Vec<String>> = items
            .iter()
            .map(|item| {
                let text = render(item)?;
                Some(match item {
                    Expr::Or(_) => format!("({text})"),
                    _ => text,
                })
            })
            .collect();
        parts.map(|p| p.join(operator))
    };
    match expr {
        Expr::Id(id) => match id.strip_suffix('+') {
            Some(base) => known_id(base).map(|k| format!("{k}+")),
            None => known_id(id).map(String::from),
        },
        Expr::With(base, exception) => {
            let valid = exception.contains("-exception")
                && exception
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
            let base = render(base)?;
            valid.then(|| format!("{base} WITH {exception}"))
        }
        Expr::And(items) => join(items, " AND "),
        Expr::Or(items) => join(items, " OR "),
    }
}

pub(super) fn spdx_license(raw: &str) -> Option<SpdxLicense> {
    let expr = parse(raw);
    let text = render(&expr)?;
    Some(match expr {
        Expr::Id(ref id) if !id.ends_with('+') => SpdxLicense::Id(text),
        _ => SpdxLicense::Expression(text),
    })
}

/// SPDX id of a full license text, recognized by distinctive phrases.
pub fn detect_text(text: &str) -> Option<String> {
    let normalized = text
        .split_whitespace()
        .filter(|w| !matches!(*w, "*" | "#" | "//"))
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    let has = |phrase: &str| normalized.contains(phrase);

    // Order matters: SSPL derives from the GPL text, and MPL names the GPLs.
    let id = if has("server side public license") {
        "SSPL-1.0"
    } else if has("business source license 1.1") {
        "BUSL-1.1"
    } else if has("mozilla public license version 2.0") {
        "MPL-2.0"
    } else if has("gnu affero general public license version 3") {
        "AGPL-3.0"
    } else if has("gnu lesser general public license version 3") {
        "LGPL-3.0"
    } else if has("gnu lesser general public license version 2.1") {
        "LGPL-2.1"
    } else if has("gnu general public license version 3") {
        "GPL-3.0"
    } else if has("gnu general public license version 2") {
        "GPL-2.0"
    } else if has("apache license version 2.0, january 2004") {
        "Apache-2.0"
    } else if has("permission is hereby granted, free of charge, to any person obtaining a copy")
        && has("the above copyright notice and this permission notice")
    {
        "MIT"
    } else if has("redistribution and use in source and binary forms, with or without modification")
    {
        if has("neither the name of") || has("may not be used to endorse or promote") {
            "BSD-3-Clause"
        } else {
            "BSD-2-Clause"
        }
    } else if has("permission to use, copy, modify, and/or distribute this software")
        && has("provided that the above copyright notice")
    {
        "ISC"
    } else if has("this is free and unencumbered software released into the public domain") {
        "Unlicense"
    } else {
        return None;
    };
    Some(id.to_string())
}

/// The expression of an SPDX header comment. Only comment punctuation may
/// precede the tag, so string literals and prose mentioning it are ignored.
pub fn spdx_header(line: &str) -> Option<&str> {
    const TAG: &str = "SPDX-License-Identifier:";
    let (before, after) = line.split_once(TAG)?;
    if !before
        .chars()
        .all(|c| c.is_whitespace() || "/*#;-!<%{.".contains(c))
    {
        return None;
    }
    let after = after.trim_start();
    let end = after
        .find(|c: char| !(c.is_ascii_alphanumeric() || " .+-():".contains(c)))
        .unwrap_or(after.len());
    // The trailing `--` is what remains of an HTML `-->` terminator.
    let expr = after[..end].trim_end().trim_end_matches("--").trim_end();
    (!expr.is_empty()).then_some(expr)
}

fn is_license_file(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let Some(rest) = ["license", "licence", "copying"]
        .iter()
        .find_map(|stem| name.strip_prefix(stem))
    else {
        return false;
    };
    if !(rest.is_empty() || rest.starts_with(['.', '-', '_'])) {
        return false;
    }
    // Excludes code such as `license.rs` or `license-check.js`.
    match rest.rsplit_once('.') {
        None => true,
        Some((_, ext)) => {
            matches!(
                ext,
                "txt" | "md" | "rst" | "html" | "mit" | "apache" | "bsd" | "lesser"
            ) || ext.chars().all(|c| c.is_ascii_digit())
        }
    }
}

fn is_source_file(path: &Path) -> bool {
    const EXTENSIONS: &[&str] = &[
        "bash", "c", "cc", "cjs", "cpp", "cs", "cxx", "dart", "ex", "exs", "go", "h", "hpp", "hs",
        "java", "js", "jsx", "kt", "kts", "lua", "m", "mjs", "mm", "php", "pl", "ps1", "py", "rb",
        "rs", "scala", "sh", "sol", "sql", "svelte", "swift", "ts", "tsx", "vue", "zig",
    ];
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
}

/// Turns a declared or detected license into a finding if the policy reports it.
/// `seen` deduplicates per location, ignoring line numbers like fingerprints do.
fn report(
    expr: &str,
    location: Location,
    subject: &str,
    policy: &LicensePolicy,
    seen: &mut HashSet<(String, String)>,
) -> Option<Finding> {
    let expr = expr.trim();
    if listed_exactly(&policy.allow, expr) {
        return None;
    }
    let hit = assess(&parse(expr), policy)?;
    let slug: String = hit
        .id
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || ".+-".contains(c) {
                c
            } else {
                '-'
            }
        })
        .collect();
    let rule_id = format!("license.{}-{slug}", hit.risk.as_str());
    let key = match &location {
        Location::File { path, .. } => path.clone(),
        other => other.to_string(),
    };
    if !seen.insert((key, rule_id.clone())) {
        return None;
    }
    let reason = if hit.denied {
        format!("{} is on the license deny list.", hit.id)
    } else {
        format!(
            "{} is classified as a {} license.",
            hit.id,
            hit.risk.as_str()
        )
    };
    Some(
        Finding::new(
            SCANNER,
            rule_id,
            Category::License,
            hit.severity,
            format!("{} license: {subject}", hit.id),
            location,
        )
        .description(format!("{reason} Declared expression: {expr}."))
        .remediation(
            "Confirm the license obligations with your legal/compliance owner, replace the \
             component, or add the license to [license].allow in reddog.toml once approved.",
        ),
    )
}

/// License findings from license texts, SPDX headers and lockfile metadata.
pub fn scan(
    roots: &[PathBuf],
    include_ignored: bool,
    packages: &[inventory::Package],
    policy: &LicensePolicy,
) -> anyhow::Result<Vec<Finding>> {
    let mut findings = Vec::new();
    let mut seen = HashSet::new();

    for root in roots {
        anyhow::ensure!(root.exists(), "path does not exist: {}", root.display());
        for path in walk::files(root, include_ignored) {
            let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
                continue;
            };
            let license_file = is_license_file(&name);
            if !license_file && !is_source_file(&path) {
                continue;
            }
            let Some(text) = walk::read_text(&path) else {
                continue;
            };
            // A root that is itself a file has an empty relative path.
            let mut shown = walk::display(root, &path);
            if shown.is_empty() {
                shown = name.clone();
            }

            let full_text = if license_file {
                detect_text(&text)
            } else {
                None
            };
            let detected: Vec<(String, Option<u32>)> = match full_text {
                Some(id) => vec![(id, None)],
                None => text
                    .lines()
                    .take(HEADER_LINES)
                    .zip(1u32..)
                    .filter_map(|(l, n)| {
                        spdx_header(l.trim_start_matches('\u{feff}'))
                            .map(|e| (e.to_string(), Some(n)))
                    })
                    .collect(),
            };
            for (expr, line) in detected {
                let location = Location::File {
                    path: shown.clone(),
                    line,
                };
                findings.extend(report(&expr, location, &shown, policy, &mut seen));
            }
        }
    }

    for package in packages {
        let Some(license) = &package.license else {
            continue;
        };
        let location = Location::Package {
            name: package.name.clone(),
            version: package.version.clone(),
            target: package.source.clone(),
        };
        let subject = format!("{} {}", package.name, package.version);
        findings.extend(report(license, location, &subject, policy, &mut seen));
    }

    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use LicenseRisk::*;

    #[test]
    fn license_classify_families() {
        for (id, risk) in [
            ("AGPL-3.0-only", Forbidden),
            ("SSPL-1.0", Forbidden),
            ("Commons-Clause", Forbidden),
            ("BUSL-1.1", Forbidden),
            ("BSL-1.1", Forbidden),
            ("BSL-1.0", Notice),
            ("GPL-2.0+", Restricted),
            ("LGPL-2.1-or-later", Restricted),
            ("GPLv3", Restricted),
            ("MPL-2.0", Reciprocal),
            ("EPL-1.0", Reciprocal),
            ("CDDL-1.1", Reciprocal),
            ("EUPL-1.2", Reciprocal),
            ("OSL-3.0", Reciprocal),
            ("MIT", Notice),
            ("Apache License, Version 2.0", Notice),
            ("BSD-3-Clause", Notice),
            ("Unicode-DFS-2016", Notice),
            ("Unlicense", Unencumbered),
            ("CC0-1.0", Unencumbered),
            ("0BSD", Unencumbered),
            ("WTFPL", Unencumbered),
            ("UNLICENSED", Unknown),
            ("SEE LICENSE IN LICENSE.txt", Unknown),
            ("", Unknown),
        ] {
            assert_eq!(classify(id), risk, "{id}");
        }
    }

    #[test]
    fn license_classify_compound() {
        for (expr, risk) in [
            ("MIT OR GPL-3.0-only", Notice),
            ("MIT/Apache-2.0", Notice),
            ("MIT AND GPL-3.0-only", Restricted),
            ("(MIT OR Apache-2.0) AND MPL-2.0", Reciprocal),
            ("MIT OR (GPL-2.0 AND AGPL-3.0)", Notice),
            ("GPL-2.0 WITH Classpath-exception-2.0", Restricted),
            ("Apache-2.0 WITH LLVM-exception", Notice),
            ("Apache-2.0 WITH Commons-Clause", Forbidden),
            ("GPL-3.0 OR LicenseRef-Commercial", Restricted),
            ("MIT AND LicenseRef-x", Unknown),
            ("MIT) AGPL-3.0", Forbidden),
        ] {
            assert_eq!(classify(expr), risk, "{expr}");
        }
        assert_eq!(classify(&"(".repeat(100_000)), Unknown);
    }

    #[test]
    fn license_policy_applies_per_operand() {
        let policy = LicensePolicy {
            deny: vec!["GPL-3.0".into()],
            allow: vec!["MIT".into()],
            min_severity: Severity::Medium,
        };
        let severity = |e: &str| assess(&parse(e), &policy).map(|h| h.severity);
        assert_eq!(severity("MIT AND GPL-3.0-only"), Some(Severity::High));
        assert_eq!(severity("GPL-3.0-only OR MIT"), None);
        assert_eq!(severity("GPL-3.0 OR AGPL-3.0"), Some(Severity::High));
        assert_eq!(severity("GPL-2.0-only"), Some(Severity::Medium));
        // Reciprocal is Low, below the default floor.
        assert_eq!(severity("MPL-2.0"), None);
    }

    #[test]
    fn license_detect_text_snippets() {
        let mit = "MIT License\n\nPermission is hereby granted, free of charge, to any person\nobtaining a copy of this software... The above copyright notice and this\npermission notice shall be included in all copies.";
        let bsd = "Redistribution and use in source and binary forms, with or without\nmodification, are permitted provided that";
        let bsd3 = format!("{bsd}\nNeither the name of the copyright holder");
        for (text, id) in [
            (mit, "MIT"),
            (bsd, "BSD-2-Clause"),
            (bsd3.as_str(), "BSD-3-Clause"),
            (
                "                 Apache License\n           Version 2.0, January 2004",
                "Apache-2.0",
            ),
            (
                "GNU GENERAL PUBLIC LICENSE\n Version 2, June 1991",
                "GPL-2.0",
            ),
            (
                "GNU GENERAL PUBLIC LICENSE\n Version 3, 29 June 2007\n ... the GNU Affero General Public License into",
                "GPL-3.0",
            ),
            (
                "GNU LESSER GENERAL PUBLIC LICENSE\n Version 2.1, February 1999",
                "LGPL-2.1",
            ),
            (
                "GNU LESSER GENERAL PUBLIC LICENSE\n Version 3, 29 June 2007",
                "LGPL-3.0",
            ),
            (
                "GNU AFFERO GENERAL PUBLIC LICENSE\n Version 3, 19 November 2007",
                "AGPL-3.0",
            ),
            (
                "Mozilla Public License Version 2.0\n the GNU General Public License, Version 2.0",
                "MPL-2.0",
            ),
            (
                "Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted, provided that the above copyright notice",
                "ISC",
            ),
            (
                "This is free and unencumbered software released into the public domain.",
                "Unlicense",
            ),
            (
                "Server Side Public License\nVERSION 1, OCTOBER 16, 2018",
                "SSPL-1.0",
            ),
            ("Business Source License 1.1", "BUSL-1.1"),
        ] {
            assert_eq!(detect_text(text).as_deref(), Some(id), "{id}");
        }
        assert_eq!(detect_text("All rights reserved."), None);
    }

    #[test]
    fn license_spdx_header_extraction() {
        let tag = "SPDX-License-Identifier:";
        for (before, after, expected) in [
            ("// ", " MIT", "MIT"),
            (
                "/* ",
                " GPL-2.0-only WITH Linux-syscall-note */",
                "GPL-2.0-only WITH Linux-syscall-note",
            ),
            ("# ", " (MIT OR Apache-2.0)", "(MIT OR Apache-2.0)"),
            ("<!-- ", " MPL-2.0 -->", "MPL-2.0"),
        ] {
            assert_eq!(
                spdx_header(&format!("{before}{tag}{after}")),
                Some(expected)
            );
        }
        assert_eq!(spdx_header(&format!("let s = \"{tag} MIT\";")), None);
        assert_eq!(spdx_header(&format!("// {tag}   ")), None);
        assert_eq!(spdx_header("// no header"), None);
    }

    #[test]
    fn license_file_names() {
        for name in [
            "LICENSE",
            "licence.md",
            "COPYING.LESSER",
            "LICENSE-APACHE",
            "LICENSE.MIT",
            "LICENSE-2.0",
        ] {
            assert!(is_license_file(name), "{name}");
        }
        for name in ["license.rs", "license-check.js", "licenses.json", "README"] {
            assert!(!is_license_file(name), "{name}");
        }
    }

    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn license_scan_files_headers_and_packages() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = TempDir(
            std::env::temp_dir().join(format!("reddog-license-{}-{nanos}", std::process::id())),
        );
        std::fs::create_dir_all(dir.0.join("sub")).unwrap();
        std::fs::write(
            dir.0.join("sub/LICENSE"),
            "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007\n",
        )
        .unwrap();
        let header = format!(
            "// {tag} GPL-3.0-only\n// {tag} GPL-3.0-only\nfn main() {{}}\n",
            tag = "SPDX-License-Identifier:"
        );
        std::fs::write(dir.0.join("main.rs"), header).unwrap();

        let package = |name: &str, license: Option<&str>| inventory::Package {
            ecosystem: "npm",
            name: name.into(),
            version: "1.0.0".into(),
            source: "package-lock.json".into(),
            license: license.map(String::from),
            purl_qualifiers: None,
        };
        let packages = [
            package("copyleft", Some("GPL-3.0-or-later")),
            package("copyleft", Some("GPL-3.0-or-later")),
            package("permissive", Some("MIT")),
            package("undeclared", None),
        ];
        let findings = scan(
            std::slice::from_ref(&dir.0),
            false,
            &packages,
            &LicensePolicy::default(),
        )
        .unwrap();

        let mut got: Vec<(String, Severity, String)> = findings
            .iter()
            .map(|f| (f.rule_id.clone(), f.severity, f.location.to_string()))
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                (
                    "license.forbidden-agpl-3.0".into(),
                    Severity::High,
                    "sub/LICENSE".into()
                ),
                (
                    "license.restricted-gpl-3.0-only".into(),
                    Severity::Medium,
                    "main.rs:1".into()
                ),
                (
                    "license.restricted-gpl-3.0-or-later".into(),
                    Severity::Medium,
                    "package-lock.json (copyleft@1.0.0)".into()
                ),
            ]
        );
        assert!(
            findings
                .iter()
                .all(|f| f.scanner == "license" && f.category == Category::License)
        );
    }
}
