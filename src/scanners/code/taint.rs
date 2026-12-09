//! Bounded, conservative intra-file source-to-sink taint analysis.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::model::{Category, Finding, Location, Severity, fingerprint};

const MAX_FILE_BYTES: usize = 1024 * 1024;
const MAX_TOKENS: usize = 100_000;
const MAX_CONTINUATION_LINES: usize = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lang {
    Js,
    Py,
    Java,
    Go,
    Php,
    Cs,
}
impl Lang {
    fn of(path: &str) -> Option<Self> {
        match Path::new(path)
            .extension()?
            .to_str()?
            .to_ascii_lowercase()
            .as_str()
        {
            "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" => Some(Self::Js),
            "py" | "pyw" => Some(Self::Py),
            "java" => Some(Self::Java),
            "go" => Some(Self::Go),
            "php" | "phtml" => Some(Self::Php),
            "cs" => Some(Self::Cs),
            _ => None,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Js => "js",
            Self::Py => "py",
            Self::Java => "java",
            Self::Go => "go",
            Self::Php => "php",
            Self::Cs => "cs",
        }
    }
}

#[derive(Clone, Copy)]
struct Sink {
    key: &'static str,
    rule: &'static str,
    cwe: &'static str,
    title: &'static str,
    remediation: &'static str,
    severity: Severity,
}
const SINKS: &[Sink] = &[
    Sink {
        key: "sqli",
        rule: "sqli",
        cwe: "CWE-89",
        title: "Tainted data reaches a SQL query",
        remediation: "Use a parameterized query and bind untrusted values separately.",
        severity: Severity::High,
    },
    Sink {
        key: "command",
        rule: "command-injection",
        cwe: "CWE-78",
        title: "Tainted data reaches a command interpreter",
        remediation: "Pass validated arguments as an argument vector; avoid shell command construction.",
        severity: Severity::High,
    },
    Sink {
        key: "path",
        rule: "path-traversal",
        cwe: "CWE-22",
        title: "Tainted data reaches a filesystem path",
        remediation: "Resolve paths beneath a fixed root and verify the canonical path stays inside it.",
        severity: Severity::High,
    },
    Sink {
        key: "ssrf",
        rule: "ssrf",
        cwe: "CWE-918",
        title: "Tainted data reaches an outbound request",
        remediation: "Allowlist destinations and validate the resolved address before connecting.",
        severity: Severity::High,
    },
    Sink {
        key: "xss",
        rule: "xss",
        cwe: "CWE-79",
        title: "Tainted data reaches an HTML output sink",
        remediation: "Use context-aware output encoding or a safe text API.",
        severity: Severity::High,
    },
    Sink {
        key: "eval",
        rule: "code-injection",
        cwe: "CWE-94",
        title: "Tainted data reaches dynamic code execution",
        remediation: "Replace dynamic evaluation with structured parsing and explicit dispatch.",
        severity: Severity::Critical,
    },
    Sink {
        key: "redirect",
        rule: "open-redirect",
        cwe: "CWE-601",
        title: "Tainted data controls a redirect destination",
        remediation: "Allowlist redirect destinations or accept only relative paths.",
        severity: Severity::Medium,
    },
    Sink {
        key: "deserialize",
        rule: "unsafe-deserialization",
        cwe: "CWE-502",
        title: "Tainted data reaches an unsafe deserializer",
        remediation: "Use a safe data-only format and restrict accepted types.",
        severity: Severity::High,
    },
    Sink {
        key: "ldap",
        rule: "ldap-injection",
        cwe: "CWE-90",
        title: "Tainted data reaches an LDAP search filter",
        remediation: "Escape LDAP filter metacharacters or bind filter parameters safely.",
        severity: Severity::High,
    },
    Sink {
        key: "xpath",
        rule: "xpath-injection",
        cwe: "CWE-643",
        title: "Tainted data reaches an XPath query expression",
        remediation: "Use parameterized XPath variables or strict allowlist validation.",
        severity: Severity::High,
    },
    Sink {
        key: "trustbound",
        rule: "trust-boundary-violation",
        cwe: "CWE-501",
        title: "Untrusted input stored directly into server session state",
        remediation: "Validate and sanitize untrusted input before storing it in the HTTP session.",
        severity: Severity::Medium,
    },
];

#[derive(Clone)]
struct Taint {
    source: String,
    source_line: usize,
    safe_for: BTreeSet<&'static str>,
}

static SOURCE_JS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:req|request)\.(?:query|body|params|headers|cookies)").unwrap()
});
static SOURCE_PY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"request\.(?:args|form|json|values)|\binput\s*\(|sys\.argv").unwrap()
});
static SOURCE_JAVA: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:getParameter(?:Values|Map|Names)?|getHeaders?|getCookies|getQueryString|getPathInfo)\s*\(|@RequestParam").unwrap()
});
static SOURCE_GO: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"r\.URL\.Query\s*\(|\b(?:FormValue|PostFormValue)\s*\(").unwrap());
static SOURCE_PHP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$_(?:GET|POST|REQUEST|COOKIE)\b").unwrap());
static SOURCE_CS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"Request\.(?:Query|Form|Headers|Cookies)|\bRequest\[").unwrap());
static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\b(?:const|let|var|String|int|auto|final)\s+)?(\$?[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*(?:=|:=|\.=)").unwrap()
});
static FUNC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[^\w$])([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\(").unwrap()
});
static NUM_SAN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:^|[^\w$])(?:int|intval|floatval|parseInt|Number|Atoi|ParseInt|strconv\.Atoi)\s*\(",
    )
    .unwrap()
});
static XSS_SAN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:^|[^\w$])(?:encodeURIComponent|htmlspecialchars|htmlentities|escapeHtml|escape|forHtml\w*|HtmlEncode|EscapeString|HTMLEscapeString)\s*\(",
    )
    .unwrap()
});
static CMD_SAN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|[^\w$])(?:escapeshellarg|shlex\.quote)\s*\(").unwrap());
static PATH_SAN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:^|[^\w$])(?:basename|filepath\.Base|path\.Base|Path\.GetFileName|FilenameUtils\.getName)\s*\(",
    )
    .unwrap()
});
/// A value read out of a fixed collection by a tainted key (`FEEDS[key]`,
/// `PAGES.get(key)`) comes from the collection, not from the request.
static LOOKUP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\$?([A-Za-z_][\w]*)\s*(?:\[|\.(?:get|getOrDefault|GetValueOrDefault)\s*\()")
        .unwrap()
});
/// A negated prefix check on a path: `if (!target.startsWith(ROOT))`,
/// `if not p.startswith(root):`, `if !strings.HasPrefix(p, root)`,
/// `if (!str_starts_with($p, $root))`. Group 1 or 2 is the checked variable.
static PATH_GUARD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^if\s*\(?\s*(?:!|not\s+)\s*(?:(\$?[A-Za-z_][\w]*)\.(?:startsWith|StartsWith|startswith)\s*\(|(?:strings\.HasPrefix|str_starts_with)\s*\(\s*(\$?[A-Za-z_][\w]*)\s*,)",
    )
    .unwrap()
});
/// Path APIs that canonicalize a path so `..` segments are resolved.
static NORMALIZE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:\bPath\.GetFullPath|\.getCanonicalPath|\.toRealPath|\.normalize|\bos\.path\.(?:realpath|abspath|normpath)|\bfilepath\.(?:Abs|Clean|Join)|\bpath\.(?:resolve|normalize)|(?:^|[^\w$>.])realpath)\s*\(|\.resolve\(\s*(?:strict\s*=\s*\w+\s*)?\)",
    )
    .unwrap()
});
/// A statement that leaves the current handler.
static TERMINATOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:return|throw|abort|raise|exit|die|panic)\b").unwrap());
/// How many statements after an `if` line are searched for its body.
const GUARD_LOOKAHEAD: usize = 8;
/// Method chains that turn a value into a number or boolean.
static NUM_TAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:\.[A-Za-z_]\w*(?:\(\))?)*?\.(?:length|size|hashCode|next|isEmpty|Length|Count)\b",
    )
    .unwrap()
});
const SHELLS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
];

type Statement = (usize, String, String);
type FnSummaries = BTreeMap<String, Vec<(usize, &'static Sink)>>;

/// Analyze multiple source files together, sharing interprocedural function summaries across files of the same language.
pub fn analyze_project(files: &[(String, String)]) -> Vec<Finding> {
    let mut parsed: Vec<(&str, Lang, Vec<Statement>)> = Vec::new();
    let mut by_lang: BTreeMap<&'static str, FnSummaries> = BTreeMap::new();

    for (path, text) in files {
        let Some(lang) = Lang::of(path) else {
            continue;
        };
        if text.len() > MAX_FILE_BYTES {
            continue;
        }
        let lines = lex_lines(text, lang);
        if lines
            .iter()
            .map(|l| l.1.split_whitespace().count())
            .sum::<usize>()
            > MAX_TOKENS
        {
            continue;
        }
        let statements = build_statements(&lines, lang);
        let file_summaries = collect_fn_summaries(&statements, lang);
        let lang_map = by_lang.entry(lang.name()).or_default();
        for (fname, sinks) in file_summaries {
            let entry = lang_map.entry(fname).or_default();
            for item in sinks {
                if !entry
                    .iter()
                    .any(|(i, s)| *i == item.0 && s.key == item.1.key)
                {
                    entry.push(item);
                }
            }
        }
        parsed.push((path.as_str(), lang, statements));
    }

    let empty = BTreeMap::new();
    let mut findings = Vec::new();
    for (path, lang, statements) in parsed {
        let summaries = by_lang.get(lang.name()).unwrap_or(&empty);
        findings.extend(analyze_statements(path, lang, &statements, summaries));
    }
    findings
}

fn build_statements(lines: &[(usize, String, String)], lang: Lang) -> Vec<(usize, String, String)> {
    let mut statements = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let (ln, raw, mut code) = lines[i].clone();
        let mut depth = paren_delta(&code);
        let mut j = i + 1;
        let starts_sink = SINKS.iter().any(|sink| sink_matches(sink.key, &code, lang));
        while starts_sink && depth > 0 && j < lines.len() && j - i < MAX_CONTINUATION_LINES {
            code.push(' ');
            code.push_str(&lines[j].2);
            depth += paren_delta(&lines[j].2);
            j += 1;
        }
        statements.push((ln, raw, code));
        i = j;
    }
    statements
}

/// Analyze one source file. Dotted assignment targets are tracked as full names (for example `obj.field`).
#[allow(dead_code)]
pub fn analyze(path: &str, text: &str) -> Vec<Finding> {
    let Some(lang) = Lang::of(path) else {
        return Vec::new();
    };
    if text.len() > MAX_FILE_BYTES {
        return Vec::new();
    }
    let lines = lex_lines(text, lang);
    if lines
        .iter()
        .map(|l| l.1.split_whitespace().count())
        .sum::<usize>()
        > MAX_TOKENS
    {
        return Vec::new();
    }
    let statements = build_statements(&lines, lang);
    let fn_summaries = collect_fn_summaries(&statements, lang);
    analyze_statements(path, lang, &statements, &fn_summaries)
}

fn analyze_statements(
    path: &str,
    lang: Lang,
    statements: &[(usize, String, String)],
    fn_summaries: &BTreeMap<String, Vec<(usize, &'static Sink)>>,
) -> Vec<Finding> {
    let mut vars: BTreeMap<String, Taint> = BTreeMap::new();
    let mut findings = Vec::new();
    let mut brace_depth = 0isize;
    let mut py_indent = 0usize;
    // Variables last assigned from a canonicalizing call; a prefix check on
    // anything else is bypassable with `../`.
    let mut normalized: BTreeSet<String> = BTreeSet::new();
    for (idx, stmt) in statements.iter().enumerate() {
        let (line_no, raw, code) = stmt.clone();
        let trim = code.trim();
        let indent = code.len() - code.trim_start().len();
        let boundary = match lang {
            Lang::Py => trim.starts_with("def ") && indent <= py_indent,
            Lang::Js => (trim.starts_with("function ") || trim.contains("=>")) && brace_depth == 0,
            _ => is_decl(trim, lang) && brace_depth <= 1,
        };
        if boundary {
            vars.clear();
            normalized.clear();
        }
        if lang == Lang::Py && !trim.is_empty() {
            py_indent = indent;
        }
        let src = source_expr(&code, lang).map(|s| Taint {
            source: s,
            source_line: line_no,
            safe_for: BTreeSet::new(),
        });
        let assigned = assignment_target(&code, lang);
        let inherited = vars
            .iter()
            .find(|(name, _)| contains_identifier(&code, name, lang))
            .map(|(_, t)| t.clone());
        let mut flow = src.or(inherited);
        if let Some(t) = flow.as_mut() {
            apply_sanitizers(&code, t);
        }
        if let Some(name) = assigned {
            // The result of a sink call (rows from a query, output of a command,
            // a deserialized object) is reported at the sink; it is data from
            // another system, not the request, so it does not carry the taint.
            // Likewise a value looked up in a fixed collection by a tainted key.
            let rhs = assignment_rhs(&code)
                .map(|rhs| rhs.split(';').next().unwrap_or(rhs))
                .unwrap_or("");
            // A source read such as Go's `r.URL.Query().Get("id")` can look like
            // a sink call (`Query(`); reading the request is never laundering.
            let laundered = (source_expr(rhs, lang).is_none()
                && SINKS.iter().any(|sink| sink_matches(sink.key, rhs, lang)))
                || lookup_rhs(&code, lang, &vars);
            if NORMALIZE.is_match(rhs) {
                normalized.insert(name.clone());
            } else {
                normalized.remove(&name);
            }
            match flow.clone() {
                Some(t) if !laundered => {
                    vars.insert(name, t);
                }
                _ => {
                    vars.remove(&name);
                }
            }
        }
        // `if (!target.startsWith(ROOT)) return ...` on a canonicalized path is
        // the standard containment check; the path is safe past this guard.
        if let Some(c) = PATH_GUARD.captures(trim) {
            let name = c.get(1).or_else(|| c.get(2)).map_or("", |m| m.as_str());
            if normalized.contains(name)
                && guard_rejects(&code, &statements[idx + 1..], lang)
                && let Some(t) = vars.get_mut(name)
            {
                t.safe_for.insert("path");
            }
        }
        if raw.contains("reddog:ignore") {
            brace_depth += brace_delta(&code);
            continue;
        }
        for sink in SINKS {
            if !sink_matches(sink.key, &code, lang) {
                continue;
            }
            let args = sink_arguments(sink.key, &code, lang);
            if args.is_empty() {
                continue;
            }
            if sink.key == "sqli" && parameterized(&code, &args, lang) {
                continue;
            }
            let reaches = |name: &str| tainted_use(&args, name, sink.key, lang);
            let taint = vars
                .iter()
                .find(|(n, t)| !t.safe_for.contains(sink.key) && reaches(n))
                .map(|(_, t)| t)
                .or_else(|| {
                    flow.as_ref()
                        .filter(|t| !t.safe_for.contains(sink.key) && reaches(&t.source))
                })
                .or_else(|| {
                    vars.values()
                        .find(|t| !t.safe_for.contains(sink.key) && reaches(&t.source))
                });
            let Some(t) = taint else { continue };
            let sink_expr = normalized_sink(&code, sink.key, lang);
            let rule_id = format!("taint.{}.{}", lang.name(), sink.rule);
            let mut f = Finding::new(
                "sast",
                rule_id.clone(),
                Category::CodeWeakness,
                sink.severity,
                sink.title,
                Location::File {
                    path: path.to_string(),
                    line: Some(line_no as u32),
                },
            )
            .description(format!(
                "{}; {} data flow: {} (line {}) -> {}",
                sink.cwe, sink.key, t.source, t.source_line, sink_expr
            ))
            .remediation(sink.remediation);
            f.fingerprint = fingerprint(&[path, &rule_id, &sink_expr, &t.source]);
            findings.push(f);
        }
        // Interprocedural pass: check calls to helper functions whose parameters reach sinks.
        if !fn_summaries.is_empty() && parse_fn_signature(trim, lang).is_none() {
            for (fname, param_sinks) in fn_summaries {
                let needle = format!("{fname}(");
                let Some(open) = call_open(&code, &needle) else {
                    continue;
                };
                let args_str = balanced_args(&code, open);
                let call_args = split_call_args(&args_str);
                for (pidx, sink) in param_sinks {
                    let Some(arg_expr) = call_args.get(*pidx) else {
                        continue;
                    };
                    let taint = vars
                        .iter()
                        .find(|(n, t)| {
                            !t.safe_for.contains(sink.key) && contains_identifier(arg_expr, n, lang)
                        })
                        .map(|(_, t)| t)
                        .or_else(|| {
                            flow.as_ref().filter(|t| {
                                !t.safe_for.contains(sink.key) && arg_expr.contains(&t.source)
                            })
                        });
                    let Some(t) = taint else { continue };
                    let rule_id = format!("taint.{}.{}", lang.name(), sink.rule);
                    let sink_expr = format!("{fname}(arg#{pidx})");
                    let mut f = Finding::new(
                        "sast",
                        rule_id.clone(),
                        Category::CodeWeakness,
                        sink.severity,
                        sink.title,
                        Location::File {
                            path: path.to_string(),
                            line: Some(line_no as u32),
                        },
                    )
                    .description(format!(
                        "{}; interprocedural {} data flow: {} (line {}) -> {}",
                        sink.cwe, sink.key, t.source, t.source_line, sink_expr
                    ))
                    .remediation(sink.remediation);
                    f.fingerprint = fingerprint(&[path, &rule_id, &sink_expr, &t.source]);
                    if !findings.iter().any(|e| e.fingerprint == f.fingerprint) {
                        findings.push(f);
                    }
                }
            }
        }
        brace_depth = (brace_depth + brace_delta(&code)).max(0);
    }
    findings
}

/// Extracts `(function_name, parameter_names)` from a function declaration line.
fn parse_fn_signature(trim: &str, lang: Lang) -> Option<(String, Vec<String>)> {
    let open = trim.find('(')?;
    let close = close_paren(trim, open)?;
    let params_str = &trim[open + 1..close];
    let prefix = trim[..open].trim();
    let name = match lang {
        Lang::Py => prefix.strip_prefix("def ")?.trim(),
        Lang::Js => {
            let prefix = prefix
                .strip_prefix("export default ")
                .or_else(|| prefix.strip_prefix("export "))
                .unwrap_or(prefix);
            if let Some(rest) = prefix.strip_prefix("async function ") {
                rest.trim()
            } else if let Some(rest) = prefix.strip_prefix("function ") {
                rest.trim()
            } else if trim[close..].contains("=>") {
                prefix.split('=').next()?.split_whitespace().last()?.trim()
            } else {
                return None;
            }
        }
        Lang::Go => {
            let rest = prefix.strip_prefix("func ")?.trim();
            // Skip method receiver `(r *Repo) Name`
            let rest = if rest.starts_with('(') {
                rest.split_once(')')?.1.trim()
            } else {
                rest
            };
            rest.split_whitespace().last()?
        }
        _ => prefix.split_whitespace().last()?,
    };
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let mut params = Vec::new();
    for raw_p in params_str.split(',') {
        let p = raw_p.trim();
        if p.is_empty() {
            continue;
        }
        // Strip default value `= ...` and type annotations `: Type`
        let p = p.split('=').next().unwrap_or(p).trim();
        let p = p.split(':').next().unwrap_or(p).trim();
        let ident = match lang {
            Lang::Go | Lang::Py | Lang::Js => p.split_whitespace().next().unwrap_or(""),
            _ => p.split_whitespace().last().unwrap_or(""),
        }
        .trim_start_matches(['*', '&', '$']);
        if ident == "self" || ident == "cls" || ident.is_empty() {
            continue;
        }
        if ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            params.push(ident.to_string());
        }
    }
    if params.is_empty() {
        return None;
    }
    Some((name.to_string(), params))
}

/// Splits top-level comma-separated call arguments.
fn split_call_args(args: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let bytes = args.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                out.push(args[start..i].trim().to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = args[start..].trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    out
}

/// Pass 1: summarizes intra-file helper functions whose parameters flow directly into a sink.
fn collect_fn_summaries(
    statements: &[(usize, String, String)],
    lang: Lang,
) -> BTreeMap<String, Vec<(usize, &'static Sink)>> {
    let mut summaries: BTreeMap<String, Vec<(usize, &'static Sink)>> = BTreeMap::new();
    let mut current_fn: Option<(String, Vec<String>)> = None;
    let mut brace_depth = 0isize;
    let mut fn_indent = 0usize;

    for (_ln, _raw, code) in statements {
        let trim = code.trim();
        let indent = code.len() - code.trim_start().len();
        if let Some((fname, params)) = parse_fn_signature(trim, lang) {
            let is_top = match lang {
                Lang::Py => true,
                _ => brace_depth <= 1,
            };
            if is_top {
                current_fn = Some((fname, params));
                fn_indent = indent;
                brace_depth = (brace_depth + brace_delta(code)).max(0);
                continue;
            }
        }
        if lang == Lang::Py && !trim.is_empty() && indent <= fn_indent && !trim.starts_with("def ")
        {
            current_fn = None;
        }
        if let Some((ref fname, ref params)) = current_fn {
            for sink in SINKS {
                if !sink_matches(sink.key, code, lang) {
                    continue;
                }
                let args = sink_arguments(sink.key, code, lang);
                if args.is_empty() || (sink.key == "sqli" && parameterized(code, &args, lang)) {
                    continue;
                }
                for (pidx, pname) in params.iter().enumerate() {
                    if tainted_use(&args, pname, sink.key, lang) {
                        let entry = summaries.entry(fname.clone()).or_default();
                        if !entry.iter().any(|(i, s)| *i == pidx && s.key == sink.key) {
                            entry.push((pidx, sink));
                        }
                    }
                }
            }
        }
        brace_depth = (brace_depth + brace_delta(code)).max(0);
        if lang != Lang::Py && brace_depth == 0 {
            current_fn = None;
        }
    }
    summaries
}

fn is_decl(s: &str, l: Lang) -> bool {
    match l {
        Lang::Java => {
            s.contains(" class ")
                || s.starts_with("class ")
                || s.contains(" void ")
                || s.starts_with("public ")
                || s.starts_with("private ")
        }
        Lang::Cs => {
            s.contains(" class ")
                || s.starts_with("class ")
                || s.contains("public ")
                || s.contains("private ")
        }
        Lang::Go => s.starts_with("func "),
        Lang::Php => s.contains("function "),
        _ => false,
    }
}
fn brace_delta(s: &str) -> isize {
    s.chars()
        .map(|c| {
            if c == '{' {
                1
            } else if c == '}' {
                -1
            } else {
                0
            }
        })
        .sum()
}
fn paren_delta(s: &str) -> isize {
    s.chars()
        .map(|c| {
            if c == '(' {
                1
            } else if c == ')' {
                -1
            } else {
                0
            }
        })
        .sum()
}
fn lex_lines(text: &str, lang: Lang) -> Vec<(usize, String, String)> {
    let mut out = Vec::new();
    let mut block = false;
    for (idx, line) in text.lines().enumerate() {
        let mut clean = String::new();
        let mut chars = line.chars().peekable();
        let mut quote = None;
        let mut escaped = false;
        while let Some(c) = chars.next() {
            if block {
                if c == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    block = false
                }
                continue;
            }
            if let Some(q) = quote {
                clean.push(c);
                if escaped {
                    escaped = false
                } else if c == '\\' {
                    escaped = true
                } else if c == q {
                    quote = None
                }
                continue;
            }
            if c == '\'' || c == '"' || (c == '`' && lang == Lang::Js) {
                quote = Some(c);
                clean.push(c);
                continue;
            }
            if c == '/' && chars.peek() == Some(&'/') {
                break;
            }
            if c == '/' && chars.peek() == Some(&'*') {
                chars.next();
                block = true;
                continue;
            }
            if c == '#' && lang == Lang::Py {
                break;
            }
            clean.push(c);
        }
        if !clean.trim().is_empty() {
            out.push((idx + 1, line.to_string(), clean))
        }
    }
    out
}
fn source_expr(s: &str, l: Lang) -> Option<String> {
    let r = match l {
        Lang::Js => &*SOURCE_JS,
        Lang::Py => &*SOURCE_PY,
        Lang::Java => &*SOURCE_JAVA,
        Lang::Go => &*SOURCE_GO,
        Lang::Php => &*SOURCE_PHP,
        Lang::Cs => &*SOURCE_CS,
    };
    r.find(s).map(|m| m.as_str().to_string())
}
fn assignment_target(s: &str, _l: Lang) -> Option<String> {
    for c in ASSIGN.captures_iter(s) {
        let m = c.get(0)?;
        let start = m.start();
        let end = m.end();
        let b = s.as_bytes();
        if start > 0 && matches!(b[start - 1], b'=' | b'!' | b'<' | b'>') {
            continue;
        }
        if end < s.len() && matches!(b[end], b'=' | b'>') {
            continue;
        }
        // `'n=' + x` is text, not an assignment to `n`.
        if in_string_literal(s, start) {
            continue;
        }
        return c.get(1).map(|n| n.as_str().to_string());
    }
    None
}

/// Is byte offset `at` inside a quoted string literal on this line?
fn in_string_literal(s: &str, at: usize) -> bool {
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for &c in &s.as_bytes()[..at] {
        match quote {
            Some(_) if escaped => escaped = false,
            Some(_) if c == b'\\' => escaped = true,
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if matches!(c, b'\'' | b'"' | b'`') => quote = Some(c),
            None => {}
        }
    }
    quote.is_some()
}
fn contains_identifier(s: &str, name: &str, l: Lang) -> bool {
    if name.is_empty() {
        return false;
    }
    let bytes = s.as_bytes();
    let n = name.as_bytes();
    let mut pos = 0;
    while let Some(i) = s[pos..].find(name) {
        let a = pos + i;
        let b = a + n.len();
        let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'$';
        let left = a == 0 || !ident(bytes[a - 1]);
        let right = b >= bytes.len() || !ident(bytes[b]);
        if left && right {
            return true;
        }
        pos = b;
    }
    let _ = l;
    false
}
fn apply_sanitizers(s: &str, t: &mut Taint) {
    if NUM_SAN.is_match(s) {
        t.safe_for.extend([
            "sqli",
            "command",
            "path",
            "ssrf",
            "xss",
            "eval",
            "redirect",
            "deserialize",
        ])
    }
    if XSS_SAN.is_match(s) {
        t.safe_for.extend(["xss", "redirect"])
    }
    if CMD_SAN.is_match(s) {
        t.safe_for.insert("command");
    }
    if PATH_SAN.is_match(s) {
        t.safe_for.insert("path");
    }
}

/// Right-hand side of the statement's assignment, if any.
fn assignment_rhs(s: &str) -> Option<&str> {
    for c in ASSIGN.captures_iter(s) {
        let m = c.get(0)?;
        let b = s.as_bytes();
        if m.start() > 0 && matches!(b[m.start() - 1], b'=' | b'!' | b'<' | b'>') {
            continue;
        }
        if m.end() < s.len() && matches!(b[m.end()], b'=' | b'>') {
            continue;
        }
        return Some(&s[m.end()..]);
    }
    None
}

/// `x = TABLE[key]` / `x = TABLE.get(key)` where `TABLE` is neither a request
/// object nor itself tainted: the result is one of the collection's values.
fn lookup_rhs(s: &str, l: Lang, vars: &BTreeMap<String, Taint>) -> bool {
    let Some(rhs) = assignment_rhs(s) else {
        return false;
    };
    let rhs = rhs.trim_start();
    let rhs = rhs.strip_prefix("await ").unwrap_or(rhs).trim_start();
    let Some(c) = LOOKUP.captures(rhs) else {
        return false;
    };
    let table = &c[1];
    let starts_with_source = source_expr(rhs, l).is_some_and(|src| rhs.starts_with(&src));
    !starts_with_source && !vars.contains_key(table) && !vars.contains_key(&format!("${table}"))
}

/// Does the `if` on `code` leave the handler when the check fails? Only
/// statements directly inside the `if` body count: the same-line body, the
/// single statement after a brace-less `if`, the top level of its `{}` block,
/// or the deeper-indented Python suite.
fn guard_rejects(code: &str, rest: &[(usize, String, String)], lang: Lang) -> bool {
    let Some(close) = code.find('(').and_then(|open| close_paren(code, open)) else {
        return false;
    };
    let after = code[close + 1..].trim();
    let body_start = |t: &str| TERMINATOR.is_match(t.trim_start_matches(['{', ' ']).trim());
    if lang == Lang::Py {
        let Some(inline) = after.strip_prefix(':') else {
            return false;
        };
        if !inline.trim().is_empty() {
            return body_start(inline);
        }
        let indent = |s: &str| s.len() - s.trim_start().len();
        let base = indent(code);
        let suite: Vec<&String> = rest
            .iter()
            .take(GUARD_LOOKAHEAD)
            .map(|(_, _, c)| c)
            .filter(|c| !c.trim().is_empty())
            .take_while(|c| indent(c) > base)
            .collect();
        // Only the suite's own level; a nested `if` may not run.
        let Some(level) = suite.first().map(|c| indent(c)) else {
            return false;
        };
        return suite.iter().any(|c| indent(c) == level && body_start(c));
    }
    let mut stmts = rest.iter().take(GUARD_LOOKAHEAD).map(|(_, _, c)| c.trim());
    if let Some(block) = after.strip_prefix('{') {
        if !block.trim().is_empty() {
            return body_start(block);
        }
    } else if !after.is_empty() {
        return body_start(after);
    } else {
        match stmts.next() {
            Some("{") => {}
            Some(single) => return body_start(single),
            None => return false,
        }
    }
    // Inside the block: only its top-level statements are the body.
    let mut depth = 1isize;
    for t in stmts {
        // `}` at the body's level ends it, including `} else {`.
        if depth == 1 && t.starts_with('}') {
            return false;
        }
        if depth == 1 && body_start(t) {
            return true;
        }
        depth += brace_delta(t);
        if depth <= 0 {
            return false;
        }
    }
    false
}

/// Does `name` reach the sink arguments in a way that still carries taint?
fn tainted_use(args: &str, name: &str, kind: &str, l: Lang) -> bool {
    contains_identifier(args, name, l) && !neutralized(args, name, kind)
}

/// True when every use of `name` in `args` is wrapped by a sanitizer for this
/// sink class (`escapeHtml(q)`) or reduced to a number (`s.length()`).
fn neutralized(args: &str, name: &str, kind: &str) -> bool {
    let mut sanitizers: Vec<&Regex> = vec![&NUM_SAN];
    match kind {
        "xss" | "redirect" => sanitizers.push(&XSS_SAN),
        "command" => sanitizers.push(&CMD_SAN),
        "path" => sanitizers.push(&PATH_SAN),
        _ => {}
    }
    let spans: Vec<(usize, usize)> = sanitizers
        .iter()
        .flat_map(|re| re.find_iter(args))
        .filter_map(|m| {
            let open = m.end() - 1;
            close_paren(args, open).map(|close| (open, close))
        })
        .collect();
    let bytes = args.as_bytes();
    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'$';
    let mut seen = false;
    let mut pos = 0;
    while let Some(i) = args[pos..].find(name) {
        let a = pos + i;
        let b = a + name.len();
        pos = b;
        if (a > 0 && ident(bytes[a - 1])) || (b < bytes.len() && ident(bytes[b])) {
            continue;
        }
        seen = true;
        let wrapped = spans.iter().any(|&(open, close)| open < a && b <= close);
        if !wrapped && !NUM_TAIL.is_match(&args[b..]) {
            return false;
        }
    }
    seen
}

/// First top-level argument of an argument list, ignoring commas inside
/// strings, brackets and nested calls.
fn first_arg(args: &str) -> &str {
    let mut depth = 0i32;
    let mut quote = None;
    for (i, c) in args.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                '"' | '\'' | '`' => quote = Some(c),
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth -= 1,
                ',' if depth == 0 => return args[..i].trim(),
                _ => {}
            },
        }
    }
    args.trim()
}

/// A single string literal (no concatenation or interpolation).
fn string_literal(arg: &str) -> Option<&str> {
    let arg = arg.trim();
    let q = arg.chars().next()?;
    if !matches!(q, '"' | '\'') || arg.len() < 2 || !arg.ends_with(q) {
        return None;
    }
    let inner = &arg[1..arg.len() - 1];
    (!inner.contains(q)).then_some(inner)
}

/// An argument-vector call whose program is a fixed, non-shell literal
/// (`execFile("ping", [...])`, `["ping", host]`, `ProcessBuilder("ping", ...)`):
/// no shell parses the arguments, so it is not command injection.
fn argv_without_shell(s: &str, open: usize) -> bool {
    if s.contains("shell=True") || s.contains("shell: true") || s.contains("UseShellExecute = true")
    {
        return false;
    }
    let args = balanced_args(s, open);
    let mut first = first_arg(&args);
    for prefix in ["new String[]", "new string[]", "new[]", "[]string"] {
        if let Some(rest) = first.strip_prefix(prefix) {
            first = rest.trim_start();
        }
    }
    if let Some(inner) = first.strip_prefix('[').or_else(|| first.strip_prefix('{')) {
        first = first_arg(inner.trim_end_matches([']', '}']));
    }
    string_literal(first).is_some_and(|program| {
        let name = program.rsplit(['/', '\\']).next().unwrap_or(program);
        !SHELLS.iter().any(|shell| name.eq_ignore_ascii_case(shell))
    })
}

/// Position of the `(` that opens the call to `needle` (which ends in `(`).
fn call_open(s: &str, needle: &str) -> Option<usize> {
    s.find(needle).map(|i| i + needle.len() - 1)
}

fn call_name_matches(found: &str, expected: &str) -> bool {
    found.eq_ignore_ascii_case(expected)
        || found
            .rsplit_once('.')
            .is_some_and(|(_, tail)| tail.eq_ignore_ascii_case(expected))
}

/// True when the `exec` call whose name starts at `name_start` is invoked on a
/// regex (`/a/g.exec(x)` or `new RegExp(p).exec(x)`), which matches strings and
/// never runs a shell. Only that call's own receiver is examined, so other
/// text on the line cannot hide a real command sink.
fn regex_receiver(s: &str, name_start: usize) -> bool {
    let Some(receiver) = s[..name_start].trim_end().strip_suffix('.') else {
        return false;
    };
    let receiver = receiver.trim_end();
    let without_flags = receiver.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    if let Some(body) = without_flags.strip_suffix('/') {
        // A regex literal closes with an unescaped `/` and opens with another.
        return !body.ends_with('\\') && body.contains('/');
    }
    // `new RegExp(p).exec(x)`: the receiver is exactly one balanced RegExp call.
    receiver.rfind("RegExp(").is_some_and(|i| {
        let call = &receiver[i..];
        call.ends_with(')') && call.matches('(').count() == call.matches(')').count()
    })
}

/// JS command sink check per call: a bare `exec` is skipped only when its own
/// receiver is a regex; qualified names (`child_process.exec`, `cp.exec`) and
/// the distinctive `execSync`/`spawn` family always count.
fn js_command_call(s: &str) -> bool {
    FUNC.captures_iter(s).any(|c| {
        let Some(m) = c.get(1) else { return false };
        let name = m.as_str();
        if !JS_COMMAND.iter().any(|n| call_name_matches(name, n)) {
            return false;
        }
        // Judge the receiver from the `exec` token itself: in `/a/gi.exec(x)`
        // the flags `gi` are captured as part of the name.
        let tail_is_exec = name.len() >= 4
            && name[name.len() - 4..].eq_ignore_ascii_case("exec")
            && (name.len() == 4 || name.as_bytes()[name.len() - 5] == b'.');
        if tail_is_exec && regex_receiver(s, m.end() - 4) {
            return false;
        }
        // execFile/spawn run a program directly unless `shell: true` is set.
        let tail = name.rsplit('.').next().unwrap_or(name);
        let direct = ["execFile", "execFileSync", "spawn", "spawnSync"].contains(&tail);
        let open = s[m.end()..].find('(').map(|i| m.end() + i);
        !(direct && open.is_some_and(|open| argv_without_shell(s, open)))
    })
}

/// Command sinks. `sink_matches` and `sink_arguments` must use the same list,
/// or a matched sink yields no argument span and the flow is dropped.
const PY_COMMAND: &[&str] = &[
    "subprocess.run",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.Popen",
    "os.system",
    "os.popen",
    "Popen",
];
/// Bare `exec` is excluded (RegExp.prototype.exec); destructured
/// `execSync`/`spawnSync` are distinctive enough to match unqualified.
const JS_COMMAND: &[&str] = &[
    // Bare names cover destructured/aliased imports such as
    // `const { exec } = require("child_process")`.
    "exec",
    "execSync",
    "execFile",
    "execFileSync",
    "spawn",
    "spawnSync",
    "child_process.exec",
    "child_process.execSync",
    "child_process.spawn",
];

fn sink_matches(k: &str, s: &str, l: Lang) -> bool {
    let function = |names: &[&str]| {
        FUNC.captures_iter(s).any(|c| {
            c.get(1).is_some_and(|m| {
                names.iter().any(|n| {
                    let found = m.as_str();
                    call_name_matches(found, n)
                })
            })
        })
    };
    // SQL method names are matched case-sensitively: Go's `template.Execute`
    // is not Python's `cursor.execute`.
    let exact = |names: &[&str]| {
        FUNC.captures_iter(s).any(|c| {
            c.get(1).is_some_and(|m| {
                let found = m.as_str();
                names
                    .iter()
                    .any(|n| found == *n || found.rsplit_once('.').is_some_and(|(_, t)| t == *n))
            })
        })
    };
    // A direct, non-shell program run (`ProcessBuilder("ping", ...)`).
    let direct =
        |needle: &str| call_open(s, needle).is_some_and(|open| argv_without_shell(s, open));
    // PHP `file_get_contents('/srv/' . $x)` reads a file; with a bare URL
    // argument it fetches a remote resource.
    // Some(true) for a literal path prefix, Some(false) for a bare argument.
    let php_reader = |names: &[&str]| -> Option<bool> {
        if l != Lang::Php {
            return None;
        }
        FUNC.captures_iter(s).find_map(|c| {
            let m = c.get(1)?;
            if !names.contains(&m.as_str()) {
                return None;
            }
            let open = m.end() + s[m.end()..].find('(')?;
            Some(first_arg(&balanced_args(s, open)).starts_with(['\'', '"']))
        })
    };
    match k {
        "sqli" => {
            exact(&[
                "query",
                "Query",
                "execute",
                "executeQuery",
                "executeUpdate",
                "prepare",
            ]) || s.contains("SqlCommand(")
        }
        "command" => match l {
            Lang::Py => {
                function(PY_COMMAND)
                    && !FUNC.captures_iter(s).any(|c| {
                        c.get(1).is_some_and(|m| {
                            PY_COMMAND.iter().any(|n| call_name_matches(m.as_str(), n))
                                && s[m.end()..]
                                    .find('(')
                                    .is_some_and(|i| argv_without_shell(s, m.end() + i))
                        })
                    })
            }
            Lang::Js => js_command_call(s),
            Lang::Php => function(&["exec", "system", "shell_exec", "passthru"]) || s.contains('`'),
            Lang::Java => {
                (s.contains("Runtime.getRuntime") && !direct("exec("))
                    || (s.contains("ProcessBuilder(") && !direct("ProcessBuilder("))
            }
            Lang::Cs => s.contains("Process.Start(") && !direct("Process.Start("),
            Lang::Go => s.contains("exec.Command(") && !direct("exec.Command("),
        },
        "path" => {
            function(&[
                "readFile",
                "readFileSync",
                "open",
                "File",
                "createReadStream",
                "ReadAllBytes",
                "ReadAllText",
                "OpenRead",
            ]) || php_reader(&["file_get_contents", "readfile"]) == Some(true)
        }
        "ssrf" => {
            function(&[
                "fetch",
                "GetStringAsync",
                "GetAsync",
                "GetStreamAsync",
                "DownloadString",
                "curl_init",
            ]) || ["axios.get(", "requests.get(", "http.Get(", "client.Get("]
                .iter()
                .any(|call| s.contains(call))
                || (s.contains("new URL(")
                    && (s.contains("openStream(") || s.contains("openConnection(")))
                || php_reader(&["file_get_contents"]) == Some(false)
        }
        "xss" => match l {
            Lang::Js => {
                s.contains("innerHTML")
                    || s.contains("outerHTML")
                    || s.contains("document.write(")
                    || s.contains("res.send(")
                    || s.contains("res.write(")
            }
            Lang::Php => {
                s.trim_start().starts_with("echo ") || s.trim_start().starts_with("print ")
            }
            Lang::Java => {
                s.contains("response.getWriter().write(")
                    || s.contains("response.getWriter().print(")
            }
            Lang::Cs => s.contains("Response.Write("),
            Lang::Py => {
                s.contains("return ")
                    && (s.contains("make_response(")
                        || s.contains("HttpResponse(")
                        || s.contains("render_template_string("))
            }
            // Writing markup straight to the ResponseWriter bypasses html/template.
            Lang::Go => {
                [
                    "fmt.Fprintf(",
                    "fmt.Fprint(",
                    "fmt.Fprintln(",
                    "io.WriteString(",
                ]
                .iter()
                .any(|call| s.contains(call))
                    && s.contains('<')
            }
        },
        "eval" => match l {
            Lang::Py => function(&["eval", "exec"]),
            Lang::Js => function(&["eval", "Function"]),
            Lang::Php => function(&["eval"]),
            _ => false,
        },
        "redirect" => {
            function(&["redirect", "sendRedirect"])
                || (l == Lang::Php
                    && s.contains("header(")
                    && s.to_ascii_lowercase().contains("location:"))
        }
        "deserialize" => {
            function(&[
                "pickle.loads",
                "unserialize",
                "ObjectInputStream",
                "gob.NewDecoder",
            ]) || (l == Lang::Cs
                // BinaryFormatter-style `.Deserialize`; the JSON and XML
                // serializers bind to a declared type.
                && s.contains(".Deserialize(")
                && !["JsonSerializer.", "JsonConvert.", "XmlSerializer"]
                    .iter()
                    .any(|safe| s.contains(safe)))
        }
        "ldap" => {
            l == Lang::Java
                && s.contains(".search(")
                && (s.contains("filter") || s.contains("uid=") || s.contains("cn="))
        }
        "xpath" => {
            l == Lang::Java
                && (s.contains(".evaluate(") || s.contains(".compile("))
                && (s.contains("xp") || s.contains("XPath") || s.contains("expression"))
        }
        "trustbound" => {
            l == Lang::Java && s.contains("getSession()") && s.contains(".setAttribute(")
        }
        _ => false,
    }
}
fn sink_arguments(k: &str, s: &str, l: Lang) -> String {
    if k == "xss" && matches!(l, Lang::Php) {
        return s
            .strip_prefix("echo ")
            .or_else(|| s.strip_prefix("print "))
            .unwrap_or("")
            .to_string();
    }
    if k == "xss"
        && l == Lang::Cs
        && let Some(i) = s.find("Response.Write(")
    {
        return balanced_args(s, i + "Response.Write".len());
    }
    if k == "xss"
        && l == Lang::Java
        && let Some(i) = s
            .find("response.getWriter().write(")
            .or_else(|| s.find("response.getWriter().print("))
    {
        return balanced_args(s, i + "response.getWriter().".len() + 5);
    }
    if k == "xss" && l == Lang::Py {
        return s.to_string();
    }
    // JS XSS sinks: `res.send(x)` / `res.write(x)` / `document.write(x)` carry
    // the payload as an argument; `el.innerHTML = x` carries it on the line.
    if k == "xss" && l == Lang::Js {
        for call in ["res.send(", "res.write(", "document.write("] {
            if let Some(i) = s.find(call) {
                return balanced_args(s, i + call.len() - 1);
            }
        }
        return s.to_string();
    }
    let names = match k {
        "sqli" => &[
            "query",
            "Query",
            "execute",
            "executeQuery",
            "executeUpdate",
            "prepare",
            "SqlCommand",
        ][..],
        "command" => match l {
            Lang::Py => PY_COMMAND,
            Lang::Js => JS_COMMAND,
            _ => &[
                "exec",
                "system",
                "shell_exec",
                "passthru",
                "Process.Start",
                "ProcessBuilder",
                "exec.Command",
            ][..],
        },
        "path" => &[
            "readFile",
            "readFileSync",
            "open",
            "File",
            "createReadStream",
            "ReadAllBytes",
            "ReadAllText",
            "OpenRead",
            "file_get_contents",
            "readfile",
        ][..],
        "ssrf" => &[
            "fetch",
            "get",
            "Get",
            "GetStringAsync",
            "GetAsync",
            "GetStreamAsync",
            "DownloadString",
            "URL",
            "file_get_contents",
            "curl_init",
        ][..],
        // Go writes markup through fmt/io; other languages return earlier.
        "xss" => &["Fprintf", "Fprint", "Fprintln", "WriteString"][..],
        "eval" => &["eval", "exec", "Function"][..],
        "redirect" => &["redirect", "sendRedirect", "header"][..],
        "deserialize" => &[
            "loads",
            "unserialize",
            "ObjectInputStream",
            "NewDecoder",
            "Deserialize",
        ][..],
        "ldap" => &["search"][..],
        "xpath" => &["evaluate", "compile"][..],
        "trustbound" => &["setAttribute"][..],
        _ => &[],
    };
    for c in FUNC.captures_iter(s) {
        let Some(name) = c.get(1) else { continue };
        let target = name.as_str();
        if !names.iter().any(|n| call_name_matches(target, n)) {
            continue;
        }
        let end = c.get(0).map(|m| m.end()).unwrap_or(name.end());
        if let Some(open) = s[..end].rfind('(') {
            return balanced_args(s, open);
        }
    }
    let _ = l;
    String::new()
}
fn balanced_args(s: &str, open: usize) -> String {
    close_paren(s, open)
        .map(|close| s[open + 1..close].to_string())
        .unwrap_or_default()
}
/// Index of the `)` matching the `(` at `open`.
fn close_paren(s: &str, open: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(open) != Some(&b'(') {
        return None;
    }
    let mut d = 0i32;
    for (i, &b) in bytes.iter().enumerate().skip(open) {
        if b == b'(' {
            d += 1
        } else if b == b')' {
            d -= 1;
            if d == 0 {
                return Some(i);
            }
        }
    }
    None
}
fn parameterized(full: &str, args: &str, l: Lang) -> bool {
    if l == Lang::Php && full.contains("prepare(") {
        return plain_first_arg(args);
    }
    // PDO: `$stmt->execute([$id])` binds values to an already prepared query.
    if l == Lang::Php && full.contains("->execute(") {
        let a = args.trim_start();
        return a.starts_with('[') || a.starts_with("array(");
    }
    if l == Lang::Cs {
        return (full.contains("SqlParameter")
            || full.contains("Parameters.Add")
            || full.contains("AddWithValue")
            || plain_first_arg(args) && args.contains('@'))
            && !args.contains('+');
    }
    if !plain_first_arg(args) {
        return false;
    }
    args.contains(',')
}
fn plain_first_arg(args: &str) -> bool {
    let a = args.trim_start();
    if a.starts_with('"') || a.starts_with('\'') {
        let q = a.as_bytes()[0];
        return a[1..].find(q as char).is_some_and(|i| {
            let tail = a[1 + i + 1..].trim_start();
            tail.is_empty() || tail.starts_with(',')
        });
    }
    false
}
fn normalized_sink(s: &str, k: &str, l: Lang) -> String {
    let args = sink_arguments(k, s, l);
    let target = FUNC
        .captures_iter(s)
        .find_map(|c| {
            let name = c.get(1)?.as_str();
            let recognized = match k {
                "sqli" => [
                    "query",
                    "execute",
                    "executeQuery",
                    "executeUpdate",
                    "prepare",
                ]
                .iter()
                .any(|n| name.ends_with(n)),
                "command" => [
                    "exec",
                    "execSync",
                    "spawn",
                    "spawnSync",
                    "system",
                    "shell_exec",
                    "passthru",
                    "ProcessBuilder",
                    "run",
                    "call",
                    "check_call",
                    "check_output",
                    "Popen",
                    "popen",
                ]
                .iter()
                .any(|n| name.ends_with(n)),
                "path" => ["open", "readFile", "readFileSync", "File"]
                    .iter()
                    .any(|n| name.ends_with(n)),
                "ssrf" => ["fetch", "get", "Get"].iter().any(|n| name.ends_with(n)),
                "eval" => ["eval", "exec", "Function"]
                    .iter()
                    .any(|n| name.ends_with(n)),
                "redirect" => ["redirect", "sendRedirect"]
                    .iter()
                    .any(|n| name.ends_with(n)),
                "deserialize" => ["loads", "unserialize", "ObjectInputStream"]
                    .iter()
                    .any(|n| name.ends_with(n)),
                _ => false,
            };
            recognized.then(|| name.to_string())
        })
        .unwrap_or_else(|| "sink".to_string());
    let compact = target.split_whitespace().collect::<Vec<_>>().join("");
    let ac = args.split_whitespace().collect::<Vec<_>>().join(" ");
    format!("{}:{}({})", k, compact, ac)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ids(p: &str, s: &str) -> Vec<String> {
        analyze(p, s).into_iter().map(|f| f.rule_id).collect()
    }
    #[test]
    fn whole_identifiers_do_not_match_substrings() {
        assert!(analyze("a.js", "const q=req.query.id; db.query(valid);\n").is_empty());
        assert!(analyze("a.js", "const id=req.query.id; db.query(valid);\n").is_empty());
        assert!(!analyze("a.js", "const q=req.query.id; db.query(q);\n").is_empty());
    }
    #[test]
    fn function_name_boundaries_avoid_substrings() {
        assert!(analyze("a.py", "q=request.args\nprint(q)\n").is_empty());
        assert!(analyze("a.js", "const q=req.query.id; unescape(q);\n").is_empty());
        assert!(analyze("a.js", "const q=req.query.id; urlopen(q);\n").is_empty());
        assert!(analyze("a.php", "$q=$_GET['x']; fopen($q);\n").is_empty());
    }
    #[test]
    fn sanitization_is_per_sink_class() {
        let s = "$q=$_GET['id'];\n$safe=htmlspecialchars($q);\n$db->query($safe);\n";
        assert!(!analyze("a.php", s).is_empty());
        assert!(
            analyze(
                "a.js",
                "const q=req.query.id; const safe=encodeURIComponent(q); res.send(safe);\n"
            )
            .is_empty()
        );
    }
    #[test]
    fn javascript_xss_sinks_read_their_argument() {
        let sink = "function h(req,res) {\nconst name=req.query.name;\nres.send(name);\n}\n";
        assert!(ids("a.js", sink).contains(&"taint.js.xss".to_string()));
        let inner = "function h(req,res) {\nconst name=req.query.name;\nel.innerHTML=name;\n}\n";
        assert!(ids("a.js", inner).contains(&"taint.js.xss".to_string()));
        let safe = "function h(req,res) {\nconst name=req.query.name;\nconst clean=escapeHtml(name);\nres.send(clean);\n}\n";
        assert!(analyze("a.js", safe).is_empty(), "{:?}", ids("a.js", safe));
    }

    #[test]
    fn destructured_child_process_calls_are_traced() {
        let destructured = "const { exec } = require(\"child_process\");\nfunction h(req,res) {\nconst cmd=req.query.cmd;\nexec(cmd);\n}\n";
        assert!(
            ids("a.js", destructured).contains(&"taint.js.command-injection".to_string()),
            "{:?}",
            ids("a.js", destructured)
        );
        let namespaced = "const cp = require(\"child_process\");\nfunction h(req,res) {\nconst cmd=req.query.cmd;\ncp.exec(cmd);\n}\n";
        assert!(
            ids("a.js", namespaced).contains(&"taint.js.command-injection".to_string()),
            "{:?}",
            ids("a.js", namespaced)
        );
    }

    #[test]
    fn formatting_is_not_parameterization() {
        for s in [
            "q=request.args\ncursor.execute(\"SELECT %s\" % q)\n",
            "q=request.args\ncursor.execute(\"SELECT {}\".format(q))\n",
            "q=request.args\ncursor.execute(f\"SELECT {q}\")\n",
            "q=request.args\ncursor.execute(\"SELECT \" + q, ())\n",
        ] {
            assert!(!analyze("a.py", s).is_empty(), "{s}")
        }
    }
    #[test]
    fn unrelated_taint_outside_sink_arguments_does_not_count() {
        assert!(
            analyze(
                "a.js",
                "const q=req.query.id; log(q); db.query(\"SELECT 1\");\n"
            )
            .is_empty()
        );
    }
    #[test]
    fn exec_classification_is_language_specific() {
        let py = "q=request.args\nexec(q)\n";
        assert_eq!(ids("a.py", py), vec!["taint.py.code-injection"]);
        assert_eq!(
            ids("a.php", "$q=$_GET['x']; eval($q);\n"),
            vec!["taint.php.code-injection"]
        );
        assert_eq!(
            ids("a.js", "const q=req.query.id; child_process.exec(q);\n"),
            vec!["taint.js.command-injection"]
        );
        assert_eq!(
            ids("a.js", "const q=req.query.id; eval(q);\n"),
            vec!["taint.js.code-injection"]
        );
    }
    #[test]
    fn xss_sinks_are_language_specific() {
        assert!(analyze("a.py", "q=request.args\nf.write(q)\n").is_empty());
    }
    #[test]
    fn assignment_rejects_comparison_and_tracks_chained_target() {
        assert_eq!(assignment_target("a == b", Lang::Js), None);
        assert_eq!(assignment_target("a != b", Lang::Js), None);
        assert_eq!(assignment_target("a <= b", Lang::Js), None);
        assert_eq!(assignment_target("a >= b", Lang::Js), None);
        assert_eq!(assignment_target("a => b", Lang::Js), None);
        assert_eq!(
            assignment_target("a = b = c", Lang::Js).as_deref(),
            Some("a")
        );
        assert_eq!(
            assignment_target("obj.field = q", Lang::Js).as_deref(),
            Some("obj.field")
        );
    }
    #[test]
    fn taint_is_reset_at_function_boundaries() {
        assert!(
            analyze(
                "a.js",
                "function one(){ const q=req.query.id; }\nfunction two(){ db.query(q); }\n"
            )
            .is_empty()
        );
    }
    #[test]
    fn multiline_sink_arguments_are_joined() {
        assert!(!analyze("a.js", "const q=req.query.id;\ndb.query(\n q\n);\n").is_empty());
    }
    #[test]
    fn normalized_fingerprint_ignores_whitespace() {
        let a = analyze("a.js", "const q=req.query.id; db.query(q);\n").remove(0);
        let b = analyze("a.js", "const q = req.query.id;\ndb.query( q );\n").remove(0);
        assert_eq!(a.fingerprint, b.fingerprint);
    }
    #[test]
    fn realistic_language_fixtures_include_positives_and_negatives() {
        let cases = [
            (
                "x.js",
                "app.get('/', handler);\nfunction handler(req,res) {\nconst q=req.query.id;\nconst safe=htmlspecialchars(q);\ndb.query(q);\ndb.query(safe);\ndb.query(valid_q);\n}",
            ),
            (
                "x.py",
                "q=request.args\nsafe=htmlspecialchars(q)\ncursor.execute(q)\ncursor.execute(safe)\ncursor.execute(valid_q)",
            ),
            (
                "x.java",
                "class C {\n void get(){\n String q=request.getParameter(\"id\");\n String safe=htmlspecialchars(q);\n stmt.executeQuery(q);\n stmt.executeQuery(safe);\n stmt.executeQuery(valid_q);\n }\n}",
            ),
            (
                "x.go",
                "func handler(w http.ResponseWriter,r *http.Request){\nq:=r.FormValue(\"id\")\nsafe:=htmlspecialchars(q)\ndb.Query(q)\ndb.Query(safe)\ndb.Query(valid_q)\n}",
            ),
            (
                "x.php",
                "$q=$_GET['id'];\n$safe=htmlspecialchars($q);\n$db->query($q);\n$db->query($safe);\n$db->query($valid_q);",
            ),
            (
                "x.cs",
                "class C {\n public void Get(){\n var q=Request.Query[\"id\"];\n var safe=htmlspecialchars(q);\n db.Query(q);\n db.Query(safe);\n db.Query(valid_q);\n }\n}",
            ),
        ];
        for (p, s) in cases {
            let findings = analyze(p, s);
            assert_eq!(findings.len(), 2, "{p}: {findings:?}");
        }
    }

    #[test]
    fn python_and_node_command_sinks_report_flows() {
        let py = "def ping():
    host = request.args.get(\"host\")
    subprocess.call(\"ping -c1 \" + host, shell=True)
";
        let f = analyze("views.py", py);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].rule_id, "taint.py.command-injection");
        let js = "app.get('/x', (req, res) => {
  const h = req.query.h;
  execSync('ping ' + h);
});
";
        let f = analyze("a.js", js);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].rule_id, "taint.js.command-injection");
        // RegExp.prototype.exec on tainted input is not a command sink.
        let re = "app.get('/x', (req, res) => {
  const h = req.query.h;
  /a/.exec(h);
});
";
        assert!(analyze("a.js", re).is_empty());
    }

    #[test]
    fn regex_exclusion_only_covers_the_regex_call_itself() {
        let wrap = |line: &str| {
            format!(
                "const {{ exec }} = require('child_process');\napp.get('/x', (req, res) => {{\n  const h = req.query.h;\n  {line}\n}});\n"
            )
        };
        // Other text on the line must not hide a real command sink.
        for line in [
            "const r = a / b; cp.exec(h);",
            "const re = new RegExp('x'); exec(h);",
            "exec('/bin/sh -c ' + h); // see /docs/",
            "require('child_process').exec(h);",
        ] {
            let f = analyze("a.js", &wrap(line));
            assert!(
                f.iter().any(|x| x.rule_id == "taint.js.command-injection"),
                "{line}: {f:?}"
            );
        }
        for line in ["/a+/gi.exec(h);", "new RegExp('^a').exec(h);"] {
            let f = analyze("a.js", &wrap(line));
            assert!(f.is_empty(), "{line}: {f:?}");
        }
    }

    #[test]
    fn lookups_and_sink_results_do_not_carry_taint() {
        let lookup = "const id=req.query.id;\nconst user=USERS[id];\nres.send(user);\n";
        assert!(
            analyze("a.js", lookup).is_empty(),
            "{:?}",
            ids("a.js", lookup)
        );
        let lookup_get = "const id=req.query.id;\nconst user=users.get(id);\nres.send(user);\n";
        assert!(analyze("a.js", lookup_get).is_empty());
        let concat =
            "const id=req.query.id;\nconst q='select * from t where id='+id;\ndb.query(q);\n";
        assert!(ids("a.js", concat).contains(&"taint.js.sqli".to_string()));
    }

    #[test]
    fn sanitizer_or_numeric_use_on_the_sink_line_neutralizes_it() {
        assert!(assignment_target("res.send('n=' + name);", Lang::Js).is_none());
        let wrap = |line: &str| format!("const name=req.query.name;\n{line}\n");
        for line in [
            "res.send(escapeHtml(name));",
            "res.send('n=' + name.length);",
        ] {
            let f = analyze("a.js", &wrap(line));
            assert!(f.is_empty(), "{line}: {f:?}");
        }
        // One unsanitized use is enough.
        let mixed = wrap("res.send(escapeHtml(name) + name);");
        assert!(ids("a.js", &mixed).contains(&"taint.js.xss".to_string()));
    }

    #[test]
    fn argument_vectors_without_a_shell_are_not_command_injection() {
        let py = |line: &str| format!("p=request.args.get('p')\n{line}\n");
        assert!(analyze("a.py", &py("subprocess.run(['ls', p])")).is_empty());
        assert!(!analyze("a.py", &py("subprocess.run(p, shell=True)")).is_empty());
        let js = |line: &str| {
            format!("const cp = require('child_process');\nconst h=req.query.h;\n{line}\n")
        };
        assert!(analyze("a.js", &js("cp.execFile('git', ['log', h]);")).is_empty());
        let shell = js("cp.spawn('sh', ['-c', h]);");
        assert!(
            ids("a.js", &shell).contains(&"taint.js.command-injection".to_string()),
            "{:?}",
            ids("a.js", &shell)
        );
    }

    #[test]
    fn sql_sink_names_are_case_sensitive() {
        let go = "func h(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get(\"n\")\n\ttmpl.Execute(w, name)\n}\n";
        assert!(
            !ids("a.go", go).iter().any(|id| id == "taint.go.sqli"),
            "{:?}",
            ids("a.go", go)
        );
    }

    #[test]
    fn php_prepared_execute_and_intval_are_safe() {
        let pdo = "$id = $_GET['id'];\n$stmt = $pdo->prepare('SELECT * FROM t WHERE id = ?');\n$stmt->execute([$id]);\n";
        assert!(analyze("a.php", pdo).is_empty(), "{:?}", ids("a.php", pdo));
        let num = "$a = intval($_GET['a']);\necho json_encode(['r' => $a]);\n";
        assert!(analyze("a.php", num).is_empty(), "{:?}", ids("a.php", num));
        let raw = "$a = $_GET['a'];\necho $a;\n";
        assert!(ids("a.php", raw).contains(&"taint.php.xss".to_string()));
    }

    #[test]
    fn root_prefix_guard_clears_path_taint() {
        let body = |guard: &str| {
            format!(
                "string name = Request.Query[\"f\"];\nvar target = Path.GetFullPath(Path.Combine(Root, name));\n{guard}\nvar data = File.ReadAllBytes(target);\n"
            )
        };
        let guarded = body("if (!target.StartsWith(Root)) return BadRequest();");
        assert!(
            analyze("A.cs", &guarded).is_empty(),
            "{:?}",
            ids("A.cs", &guarded)
        );
        let block =
            body("if (!target.StartsWith(Root))\n{\n    Log(target);\n    return BadRequest();\n}");
        assert!(
            analyze("A.cs", &block).is_empty(),
            "{:?}",
            ids("A.cs", &block)
        );
        // Without canonicalization `../` passes a prefix check.
        let raw = "string name = Request.Query[\"f\"];\nvar target = Path.Combine(Root, name);\nif (!target.StartsWith(Root)) return BadRequest();\nvar data = File.ReadAllBytes(target);\n";
        assert!(ids("A.cs", raw).contains(&"taint.cs.path-traversal".to_string()));
        let py = |guard: &str| {
            format!(
                "def h():\n    name = request.args.get('f')\n    p = os.path.realpath(os.path.join(ROOT, name))\n{guard}\n    return open(p).read()\n"
            )
        };
        let rejects = py("    if not p.startswith(ROOT):\n        abort(400)");
        assert!(
            analyze("a.py", &rejects).is_empty(),
            "{:?}",
            ids("a.py", &rejects)
        );
        // The rejecting branch is the `else`: the guard does not protect the read.
        let logs_only =
            py("    if not p.startswith(ROOT):\n        log(p)\n    else:\n        abort(400)");
        assert!(!analyze("a.py", &logs_only).is_empty());
        // A `return` after the `if` body is not part of the guard.
        let after_body = "string name = Request.Query[\"f\"];\nvar target = Path.GetFullPath(Path.Combine(Root, name));\nif (!target.StartsWith(Root))\n    Log(target);\nvar data = File.ReadAllBytes(target);\nreturn File(data);\n";
        assert!(ids("A.cs", after_body).contains(&"taint.cs.path-traversal".to_string()));
        let closed = body(
            "if (!target.StartsWith(Root))\n{\n    Log(target);\n}\nif (debug) { return Ok(); }",
        );
        assert!(ids("A.cs", &closed).contains(&"taint.cs.path-traversal".to_string()));
        let else_branch = body(
            "if (!target.StartsWith(Root)) {\n    Log(target);\n} else {\n    return BadRequest();\n}",
        );
        assert!(ids("A.cs", &else_branch).contains(&"taint.cs.path-traversal".to_string()));
        let nested =
            py("    if not p.startswith(ROOT):\n        if debug:\n            abort(400)");
        assert!(
            !analyze("a.py", &nested).is_empty(),
            "nested suite may not run"
        );
        let dedented = py("    if not p.startswith(ROOT):\n        log(p)");
        assert!(
            !analyze("a.py", &dedented).is_empty(),
            "dedented return is not the guard body"
        );
        // A positive (non-negated) check does not reject anything.
        for guard in ["", "if (target.StartsWith(Root)) Log(target);"] {
            assert!(
                ids("A.cs", &body(guard)).contains(&"taint.cs.path-traversal".to_string()),
                "{guard}"
            );
        }
    }

    #[test]
    fn tracks_interprocedural_taint_across_helper_functions() {
        let js_tp = r#"
function runUserQuery(userInput) {
    return db.query("SELECT * FROM users WHERE name = '" + userInput + "'");
}
function handle(req, res) {
    const q = req.query.name;
    return runUserQuery(q);
}
"#;
        let findings = analyze("app.js", js_tp);
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "taint.js.sqli" && f.description.contains("interprocedural")),
            "expected interprocedural sqli finding, got: {findings:?}"
        );

        let py_tp = r#"
def exec_helper(cmd_arg):
    os.system("ping -c 1 " + cmd_arg)

def route():
    host = request.args.get("host")
    exec_helper(host)
"#;
        let py_findings = analyze("app.py", py_tp);
        assert!(
            py_findings
                .iter()
                .any(|f| f.rule_id == "taint.py.command-injection"
                    && f.description.contains("interprocedural")),
            "expected interprocedural command-injection finding, got: {py_findings:?}"
        );

        let js_tn = r#"
function runSafeQuery(userInput) {
    return db.query("SELECT * FROM users WHERE name = $1", [userInput]);
}
function handle(req, res) {
    const q = req.query.name;
    return runSafeQuery(q);
}
"#;
        assert!(
            analyze("safe.js", js_tn).is_empty(),
            "parameterized helper must not trigger false positive"
        );
    }

    #[test]
    fn tracks_cross_file_interprocedural_taint() {
        let files = vec![
            (
                "db.js".to_string(),
                r#"
export function runUserQuery(userInput) {
    return db.query("SELECT * FROM users WHERE name = '" + userInput + "'");
}
"#
                .to_string(),
            ),
            (
                "handler.js".to_string(),
                r#"
function getUser(req, res) {
    const q = req.query.name;
    return runUserQuery(q);
}
"#
                .to_string(),
            ),
        ];
        let findings = analyze_project(&files);
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "taint.js.sqli" && f.description.contains("interprocedural")),
            "expected cross-file interprocedural sqli finding, got: {findings:?}"
        );
    }
}
