//! Bounded, conservative intra-file source-to-sink taint analysis.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use super::taint_eval::{eval_const_bool, eval_const_int, eval_const_str, split_ternary};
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
    Rust,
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
            "rs" => Some(Self::Rust),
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
            Self::Rust => "rs",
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
    Regex::new(r"\b(?:getParameter(?:Values|Map|Names)?|getHeaders?|getHeaderNames|getCookies|getQueryString|getPathInfo|getInputStream|getReader|getRequestURI|getRequestURL)\s*\(|@RequestParam").unwrap()
});
static SOURCE_GO: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"r\.URL\.Query\s*\(|\b(?:FormValue|PostFormValue)\s*\(").unwrap());
static SOURCE_PHP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$_(?:GET|POST|REQUEST|COOKIE)\b").unwrap());
static SOURCE_CS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"Request\.(?:Query|Form|Headers|Cookies)|\bRequest\[").unwrap());
static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\b(?:const|let|var|auto|final)\s+)?(?:[A-Za-z_][\w$.]*(?:<[^>]+>)?(?:\[\])?\s+)?(\$?[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*(?:=|:=|\.=|\+=)").unwrap()
});
static ENHANCED_FOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*for\s*\(\s*(?:final\s+)?[A-Za-z_][\w$.]*(?:<[^>]+>)?(?:\[\])?\s+([A-Za-z_]\w*)\s*:\s*([A-Za-z_]\w*)\s*\)").unwrap()
});
static MUTATE_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([A-Za-z_]\w*)\.(add|addLast|push|append|put|remove|set)\s*\((.*)\)\s*;?$")
        .unwrap()
});
static COLL_GET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\(\s*[A-Za-z_][\w$.<>\[\]]*\s*\)\s*)*([A-Za-z_]\w*)\.get\s*\(([^)]+)\)\s*;?$")
        .unwrap()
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
        r"(?i)(?:^|[^\w$])(?:encodeURIComponent|htmlspecialchars|htmlentities|escapeHtml\w*|htmlEscape|escape|forHtml\w*|encodeForHtml\w*|HtmlEncode|EscapeString|HTMLEscapeString)\s*\(",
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
        if lang == Lang::Rust {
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
    for (path, text) in files {
        if Lang::of(path) == Some(Lang::Rust) && text.len() <= MAX_FILE_BYTES {
            findings.extend(analyze_rust(path, text));
        }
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
        let trim = code.trim();
        let is_control_hdr = trim.starts_with("if ")
            || trim.starts_with("if(")
            || trim.starts_with("else")
            || trim.starts_with("for ")
            || trim.starts_with("for(")
            || trim.starts_with("while ")
            || trim.starts_with("while(")
            || trim.starts_with("switch ")
            || trim.starts_with("switch(")
            || trim.starts_with("try")
            || trim.starts_with("catch")
            || trim.starts_with("finally");
        let java_multiline = matches!(lang, Lang::Java | Lang::Cs)
            && !trim.is_empty()
            && !trim.starts_with('@')
            && !trim.starts_with("case ")
            && !trim.starts_with("default:")
            && !is_decl(trim, lang)
            && !is_control_hdr
            && !trim.ends_with(';')
            && !trim.ends_with('{')
            && !trim.ends_with('}')
            && !trim.ends_with(':');
        while j < lines.len() && j - i < MAX_CONTINUATION_LINES {
            let need_more = if java_multiline {
                let ct = code.trim_end();
                depth > 0 || (!ct.ends_with(';') && !ct.ends_with('{') && !ct.ends_with('}'))
            } else if is_control_hdr && matches!(lang, Lang::Java | Lang::Cs) {
                depth > 0
            } else {
                starts_sink && depth > 0
            };
            if !need_more {
                break;
            }
            let next_t = lines[j].2.trim();
            if java_multiline && (next_t.is_empty() || next_t == "}" || next_t.starts_with("case "))
            {
                break;
            }
            code.push(' ');
            code.push_str(next_t);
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
    if lang == Lang::Rust {
        return analyze_rust(path, text);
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

#[derive(Default)]
struct JavaAliases {
    runtime_vars: BTreeSet<String>,
    pb_vars: BTreeSet<String>,
    writer_vars: BTreeSet<String>,
    session_vars: BTreeSet<String>,
    dirctx_vars: BTreeSet<String>,
    has_js_child_process: bool,
    js_regex_vars: BTreeSet<String>,
}

impl JavaAliases {
    fn clear(&mut self) {
        self.runtime_vars.clear();
        self.pb_vars.clear();
        self.writer_vars.clear();
        self.session_vars.clear();
        self.dirctx_vars.clear();
    }
}

fn find_taint_in_expr(
    expr: &str,
    lang: Lang,
    line_no: usize,
    vars: &BTreeMap<String, Taint>,
) -> Option<Taint> {
    let src = source_expr(expr, lang).map(|s| Taint {
        source: s,
        source_line: line_no,
        safe_for: BTreeSet::new(),
    });
    let inherited = vars
        .iter()
        .find(|(name, _)| contains_identifier(expr, name, lang))
        .map(|(_, t)| t.clone());
    let mut flow = src.or(inherited);
    if let Some(t) = flow.as_mut() {
        apply_sanitizers(expr, t);
    }
    flow
}

/// Collect intra-file return-flow summaries: maps each helper function name to
/// the set of parameter indices whose taint can flow to a live `return` statement.
fn collect_return_summaries(
    lang: Lang,
    statements: &[(usize, String, String)],
) -> BTreeMap<String, BTreeSet<usize>> {
    let mut summaries: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    let empty_fn = BTreeMap::new();
    let empty_ret = BTreeMap::new();
    let mut i = 0;
    while i < statements.len() {
        let trim = statements[i].2.trim();
        if let Some((fname, params)) = parse_fn_signature(trim, lang)
            && !params.is_empty()
            && !matches!(
                fname.as_str(),
                "doGet" | "doPost" | "doPut" | "doDelete" | "service" | "main"
            )
        {
            // Find the body slice `{ ... }` for this function.
            let mut depth = brace_delta(&statements[i].2);
            let mut j = i + 1;
            while depth <= 0 && j < statements.len() && j - i < 5 {
                depth += brace_delta(&statements[j].2);
                j += 1;
                if depth > 0 {
                    break;
                }
            }
            if depth > 0 {
                let body_start = j;
                while j < statements.len() && depth > 0 {
                    depth += brace_delta(&statements[j].2);
                    j += 1;
                }
                let body_end = j.saturating_sub(1);
                if body_end >= body_start {
                    let mut init_vars = BTreeMap::new();
                    for (pidx, pname) in params.iter().enumerate() {
                        init_vars.insert(
                            pname.clone(),
                            Taint {
                                source: format!("__param_{pidx}"),
                                source_line: statements[i].0,
                                safe_for: BTreeSet::new(),
                            },
                        );
                    }
                    let mut ret_params = BTreeSet::new();
                    let _ = analyze_statements_core(
                        "",
                        lang,
                        &statements[body_start..body_end],
                        &empty_fn,
                        &empty_ret,
                        init_vars,
                        Some(&mut ret_params),
                    );
                    summaries.insert(fname, ret_params);
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }
    summaries
}

fn analyze_statements(
    path: &str,
    lang: Lang,
    statements: &[(usize, String, String)],
    fn_summaries: &BTreeMap<String, Vec<(usize, &'static Sink)>>,
) -> Vec<Finding> {
    let return_summaries = collect_return_summaries(lang, statements);
    analyze_statements_core(
        path,
        lang,
        statements,
        fn_summaries,
        &return_summaries,
        BTreeMap::new(),
        None,
    )
}

fn analyze_statements_core(
    path: &str,
    lang: Lang,
    statements: &[(usize, String, String)],
    fn_summaries: &BTreeMap<String, Vec<(usize, &'static Sink)>>,
    return_summaries: &BTreeMap<String, BTreeSet<usize>>,
    mut vars: BTreeMap<String, Taint>,
    mut collect_returns: Option<&mut BTreeSet<usize>>,
) -> Vec<Finding> {
    let mut const_ints: BTreeMap<String, i64> = BTreeMap::new();
    let mut const_strs: BTreeMap<String, String> = BTreeMap::new();
    let mut lists: BTreeMap<String, Vec<Option<Taint>>> = BTreeMap::new();
    let mut maps: BTreeMap<String, BTreeMap<String, Option<Taint>>> = BTreeMap::new();
    let mut aliases = JavaAliases {
        has_js_child_process: lang == Lang::Js
            && statements
                .iter()
                .any(|(_, raw, _)| raw.contains("child_process")),
        ..Default::default()
    };
    let mut findings = Vec::new();
    let mut brace_depth = 0isize;
    let mut py_indent = 0usize;
    // Dead-branch tracking for statically-known `if` / `else` and `switch`.
    let mut skip_until_depth: Option<isize> = None;
    let mut skip_next_stmt = false;
    let mut pending_else_dead = false;
    let mut pending_else_depth: Option<isize> = None;
    // Active constant `switch`: (switch_brace_depth, target_val, matched_any, in_live_case)
    let mut active_switch: Option<(isize, i64, bool, bool)> = None;
    // Variables last assigned from a canonicalizing call; a prefix check on
    // anything else is bypassable with `../`.
    let mut normalized: BTreeSet<String> = BTreeSet::new();
    for (idx, stmt) in statements.iter().enumerate() {
        let (line_no, raw, orig_code) = stmt.clone();
        let mut code = orig_code.clone();
        let trim = code.trim();
        let indent = code.len() - code.trim_start().len();
        let boundary = match lang {
            Lang::Py => trim.starts_with("def ") && indent <= py_indent,
            Lang::Js => (trim.starts_with("function ") || trim.contains("=>")) && brace_depth == 0,
            _ => is_decl(trim, lang) && brace_depth <= 1,
        };
        if boundary {
            vars.clear();
            const_ints.clear();
            const_strs.clear();
            lists.clear();
            maps.clear();
            aliases.clear();
            normalized.clear();
            skip_until_depth = None;
            skip_next_stmt = false;
            pending_else_dead = false;
            pending_else_depth = None;
            active_switch = None;
            if lang == Lang::Java && collect_returns.is_none() {
                for (pname, ann) in annotated_java_param_sources(trim) {
                    vars.insert(
                        pname,
                        Taint {
                            source: ann,
                            source_line: line_no,
                            safe_for: BTreeSet::new(),
                        },
                    );
                }
            }
        }
        if lang == Lang::Py && !trim.is_empty() {
            py_indent = indent;
        }

        // Handle active dead-branch block skipping.
        if let Some(target_depth) = skip_until_depth {
            let next_depth = (brace_depth + brace_delta(&code)).max(0);
            if next_depth <= target_depth {
                skip_until_depth = None;
                // Check `} else {` or `} else stmt;` on the closing brace line
                if let Some(else_pos) = trim.find("else") {
                    let after_else = trim[else_pos + 4..].trim();
                    if !after_else.is_empty() && !after_else.starts_with('{') {
                        code = after_else.to_string();
                        brace_depth = next_depth;
                    } else {
                        brace_depth = next_depth;
                        continue;
                    }
                } else {
                    brace_depth = next_depth;
                    continue;
                }
            } else {
                brace_depth = next_depth;
                continue;
            }
        }
        let trim = code.trim();
        if skip_next_stmt {
            skip_next_stmt = false;
            if trim.starts_with("else") {
                // previous dead `if` had inline body; this `else` is LIVE
                let after_else = trim.strip_prefix("else").unwrap_or("").trim();
                if !after_else.is_empty() && !after_else.starts_with('{') {
                    code = after_else.to_string();
                } else {
                    brace_depth = (brace_depth + brace_delta(&code)).max(0);
                    continue;
                }
            } else {
                brace_depth = (brace_depth + brace_delta(&code)).max(0);
                continue;
            }
        }
        let trim = code.trim();
        // If the `if` branch was statically TRUE, its `else` branch is dead.
        if pending_else_dead
            && pending_else_depth.is_none_or(|d| brace_depth <= d)
            && (trim.starts_with("else") || trim.starts_with("} else"))
        {
            pending_else_dead = false;
            pending_else_depth = None;
            let after_else = trim
                .trim_start_matches('}')
                .trim()
                .strip_prefix("else")
                .unwrap_or("")
                .trim();
            if after_else.starts_with('{') {
                skip_until_depth = Some(brace_depth);
            } else if after_else.is_empty() {
                skip_next_stmt = true;
            }
            // If inline `else bar = param;`, simply skip this statement!
            brace_depth = (brace_depth + brace_delta(&code)).max(0);
            continue;
        } else if pending_else_dead
            && pending_else_depth.is_none_or(|d| brace_depth <= d)
            && !trim.is_empty()
            && !trim.starts_with('}')
        {
            pending_else_dead = false;
            pending_else_depth = None;
        }

        // Constant `switch (expr)` dispatch
        if let Some((sw_depth, sw_val, ref mut matched, ref mut live)) = active_switch {
            let next_depth = (brace_depth + brace_delta(&code)).max(0);
            if next_depth < sw_depth {
                active_switch = None;
            } else if trim.starts_with("case ") {
                if let Some(colon) = trim.find(':') {
                    let case_expr = trim[5..colon].trim();
                    if eval_const_int(case_expr, &const_ints, &const_strs) == Some(sw_val) {
                        *matched = true;
                        *live = true;
                    }
                    let rest = trim[colon + 1..].trim();
                    if !*live || rest.is_empty() {
                        brace_depth = next_depth;
                        continue;
                    }
                    code = rest.to_string();
                }
            } else if trim.starts_with("default:") {
                if !*matched {
                    *matched = true;
                    *live = true;
                }
                let rest = trim.strip_prefix("default:").unwrap_or("").trim();
                if !*live || rest.is_empty() {
                    brace_depth = next_depth;
                    continue;
                }
                code = rest.to_string();
            } else if trim == "break;" || trim.starts_with("break;") {
                if *live {
                    *live = false;
                }
                brace_depth = next_depth;
                continue;
            } else if !*live {
                brace_depth = next_depth;
                continue;
            }
        }

        let trim = code.trim();
        // Check for statically-known `switch (expr) {`
        if matches!(lang, Lang::Java | Lang::Cs | Lang::Js)
            && (trim.starts_with("switch ") || trim.starts_with("switch("))
            && let Some(open) = trim.find('(')
            && let Some(close) = close_paren(trim, open)
            && let Some(val) = eval_const_int(&trim[open + 1..close], &const_ints, &const_strs)
        {
            let next_depth = (brace_depth + brace_delta(&code)).max(0);
            active_switch = Some((next_depth, val, false, false));
            brace_depth = next_depth;
            continue;
        }

        // Check for statically-known `if (cond)`
        if matches!(lang, Lang::Java | Lang::Cs | Lang::Js)
            && (trim.starts_with("if ") || trim.starts_with("if("))
            && let Some(open) = trim.find('(')
            && let Some(close) = close_paren(trim, open)
            && let Some(cond_val) =
                eval_const_bool(&trim[open + 1..close], &const_ints, &const_strs)
        {
            let after = trim[close + 1..].trim();
            if cond_val {
                // `if` branch is LIVE; mark following `else` as dead.
                pending_else_dead = true;
                pending_else_depth = Some(brace_depth);
                if !after.is_empty() && !after.starts_with('{') {
                    // Inline single-statement `if (cond) bar = "safe";`
                    code = after.to_string();
                } else {
                    brace_depth = (brace_depth + brace_delta(&code)).max(0);
                    continue;
                }
            } else {
                // `if` branch is DEAD; skip it (and let any following `else` run).
                if after.starts_with('{') {
                    skip_until_depth = Some(brace_depth);
                } else if after.is_empty() {
                    skip_next_stmt = true;
                }
                brace_depth = (brace_depth + brace_delta(&code)).max(0);
                continue;
            }
        }

        let trim = code.trim();
        // Enhanced-for loop taint propagation: `for (Cookie c : theCookies)`
        if matches!(lang, Lang::Java)
            && let Some(caps) = ENHANCED_FOR.captures(trim)
        {
            let item = &caps[1];
            let coll = &caps[2];
            if let Some(t) = vars.get(coll).cloned() {
                vars.insert(item.to_string(), t);
            }
        }

        // Mutating collection/builder calls: `list.add(x)`, `list.remove(0)`, `map.put("k", v)`, `sb.append(x)`
        if matches!(lang, Lang::Java | Lang::Cs)
            && let Some(caps) = MUTATE_CALL.captures(trim)
        {
            let recv = caps[1].to_string();
            let method = &caps[2];
            let arg_str = caps[3].trim();
            match method {
                "add" | "addLast" | "push" => {
                    let item_taint = find_taint_in_expr(arg_str, lang, line_no, &vars);
                    if let Some(t) = item_taint.clone() {
                        vars.insert(recv.clone(), t);
                    }
                    lists.entry(recv).or_default().push(item_taint);
                }
                "remove" => {
                    if let Some(i) = eval_const_int(arg_str, &const_ints, &const_strs)
                        && i >= 0
                        && let Some(v) = lists.get_mut(&recv)
                        && (i as usize) < v.len()
                    {
                        v.remove(i as usize);
                        if !v.iter().any(|x| x.is_some()) {
                            vars.remove(&recv);
                        }
                    }
                }
                "put" => {
                    let parts = split_call_args(arg_str);
                    if parts.len() >= 2 {
                        let val_taint = find_taint_in_expr(&parts[1], lang, line_no, &vars);
                        if let Some(t) = val_taint.clone() {
                            vars.insert(recv.clone(), t);
                        }
                        if let Some(key) = eval_const_str(&parts[0], &const_ints, &const_strs) {
                            maps.entry(recv).or_default().insert(key, val_taint);
                        }
                    }
                }
                "append" => {
                    if let Some(t) = find_taint_in_expr(arg_str, lang, line_no, &vars) {
                        vars.insert(recv, t);
                    }
                }
                "set" => {
                    let parts = split_call_args(arg_str);
                    if parts.len() >= 2
                        && let Some(i) = eval_const_int(&parts[0], &const_ints, &const_strs)
                        && i >= 0
                    {
                        let val_taint = find_taint_in_expr(&parts[1], lang, line_no, &vars);
                        if let Some(t) = val_taint.clone() {
                            vars.insert(recv.clone(), t);
                        }
                        if let Some(v) = lists.get_mut(&recv)
                            && (i as usize) < v.len()
                        {
                            v[i as usize] = val_taint;
                        }
                    }
                }
                _ => {}
            }
        }

        let assigned = assignment_target(&code, lang);
        // Resolve effective RHS (evaluating constant ternary expressions if present).
        let raw_rhs = assignment_rhs(&code)
            .map(|r| r.split(';').next().unwrap_or(r).trim())
            .unwrap_or("");
        let effective_rhs: &str = if assigned.is_some() {
            if let Some((cond, t_expr, f_expr)) = split_ternary(raw_rhs) {
                match eval_const_bool(cond, &const_ints, &const_strs) {
                    Some(true) => t_expr,
                    Some(false) => f_expr,
                    None => raw_rhs,
                }
            } else {
                raw_rhs
            }
        } else {
            &code
        };

        // Track Java receiver aliases (`Runtime r = Runtime.getRuntime()`, `PrintWriter out = response.getWriter()`, etc.)
        if lang == Lang::Java
            && let Some(ref name) = assigned
        {
            if effective_rhs.contains("Runtime.getRuntime()") {
                aliases.runtime_vars.insert(name.clone());
            }
            if effective_rhs.contains("new ProcessBuilder") || code.contains("ProcessBuilder ") {
                aliases.pb_vars.insert(name.clone());
            }
            if effective_rhs.contains("getWriter()") {
                aliases.writer_vars.insert(name.clone());
            }
            if effective_rhs.contains("getSession()") {
                aliases.session_vars.insert(name.clone());
            }
            if code.contains("DirContext ") || effective_rhs.contains("DirContext") {
                aliases.dirctx_vars.insert(name.clone());
            }
        }
        if lang == Lang::Js
            && let Some(ref name) = assigned
        {
            let rhs_t = effective_rhs.trim_start();
            let is_regex_lit =
                rhs_t.starts_with('/') && !rhs_t.starts_with("//") && rhs_t[1..].contains('/');
            if is_regex_lit || rhs_t.contains("RegExp(") {
                aliases.js_regex_vars.insert(name.clone());
            } else {
                aliases.js_regex_vars.remove(name);
            }
        }

        let mut flow = find_taint_in_expr(effective_rhs, lang, line_no, &vars);

        // Intra-file return-value summary override: if RHS calls a summarized helper `fn(a0, a1)`,
        // only propagate taint from argument positions that actually reach a live `return`.
        let mut ret_summary_resolved = false;
        if assigned.is_some() && !return_summaries.is_empty() {
            for (fname, ret_params) in return_summaries {
                let needle = format!("{fname}(");
                if let Some(open) = call_open(effective_rhs, &needle) {
                    let args_str = balanced_args(effective_rhs, open);
                    let call_args = split_call_args(&args_str);
                    let mut helper_taint = None;
                    for &pidx in ret_params {
                        if let Some(arg_expr) = call_args.get(pidx)
                            && let Some(t) = find_taint_in_expr(arg_expr, lang, line_no, &vars)
                        {
                            helper_taint = Some(t);
                            break;
                        }
                    }
                    flow = helper_taint;
                    ret_summary_resolved = true;
                    break;
                }
            }
        }

        // Index/key-sensitive collection read override: `bar = valuesList.get(1)` or `bar = map.get("keyA")`
        let mut coll_resolved = false;
        if assigned.is_some()
            && let Some(caps) = COLL_GET.captures(effective_rhs)
        {
            let coll = &caps[1];
            let key_expr = caps[2].trim();
            if let Some(v) = lists.get(coll)
                && let Some(i) = eval_const_int(key_expr, &const_ints, &const_strs)
                && i >= 0
                && (i as usize) < v.len()
            {
                flow = v[i as usize].clone();
                coll_resolved = true;
            } else if let Some(m) = maps.get(coll)
                && let Some(k) = eval_const_str(key_expr, &const_ints, &const_strs)
                && let Some(entry) = m.get(&k)
            {
                flow = entry.clone();
                coll_resolved = true;
            }
        }

        if let Some(name) = assigned {
            // Update constant-propagation maps.
            if let Some(iv) = eval_const_int(effective_rhs, &const_ints, &const_strs) {
                const_ints.insert(name.clone(), iv);
                const_strs.remove(&name);
            } else if let Some(sv) = eval_const_str(effective_rhs, &const_ints, &const_strs) {
                const_strs.insert(name.clone(), sv);
                const_ints.remove(&name);
            } else {
                const_ints.remove(&name);
                const_strs.remove(&name);
            }
            // The result of a sink call (rows from a query, output of a command,
            // a deserialized object) is reported at the sink; it is data from
            // another system, not the request, so it does not carry the taint.
            // Likewise a value looked up in a fixed collection by a tainted key.
            let is_known_coll = COLL_GET
                .captures(effective_rhs)
                .is_some_and(|c| lists.contains_key(&c[1]) || maps.contains_key(&c[1]));
            let laundered = !coll_resolved
                && !ret_summary_resolved
                && ((source_expr(effective_rhs, lang).is_none()
                    && SINKS.iter().any(|sink| {
                        sink_matches_with_aliases(sink.key, effective_rhs, lang, &aliases)
                    }))
                    || (!is_known_coll && lookup_rhs(&code, lang, &vars)));
            if NORMALIZE.is_match(effective_rhs) {
                normalized.insert(name.clone());
            } else {
                normalized.remove(&name);
            }
            let is_conditional_inline =
                trim.starts_with("if ") || trim.starts_with("if(") || trim.starts_with("else if");
            match flow.clone() {
                Some(t) if !laundered => {
                    vars.insert(name, t);
                }
                _ if is_conditional_inline => {
                    // A non-constant `if (param == null) param = "";` only overwrites on one branch;
                    // preserve taint from the other branch.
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
        if let Some(ret_out) = collect_returns.as_deref_mut() {
            if let Some(ret_expr) = trim.strip_prefix("return ") {
                let ret_expr = ret_expr.trim_end_matches(';').trim();
                for (vname, vt) in &vars {
                    if contains_identifier(ret_expr, vname, lang)
                        && let Some(idx_str) = vt.source.strip_prefix("__param_")
                        && let Ok(pidx) = idx_str.parse::<usize>()
                    {
                        ret_out.insert(pidx);
                    }
                }
            }
            brace_depth = (brace_depth + brace_delta(&code)).max(0);
            continue;
        }
        if raw.contains("reddog:ignore") {
            brace_depth += brace_delta(&code);
            continue;
        }
        for sink in SINKS {
            if !sink_matches_with_aliases(sink.key, &code, lang, &aliases) {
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

const SPRING_TAINT_ANNOTATIONS: &[&str] = &[
    "@RequestParam",
    "@PathVariable",
    "@RequestBody",
    "@RequestHeader",
    "@CookieValue",
    "@MatrixVariable",
];

/// Extract `(param_name, annotation)` pairs for Spring MVC annotated parameters
/// on a Java method declaration line.
fn annotated_java_param_sources(trim: &str) -> Vec<(String, String)> {
    let Some(open) = trim.find('(') else {
        return Vec::new();
    };
    let Some(close) = close_paren(trim, open) else {
        return Vec::new();
    };
    let params_str = &trim[open + 1..close];
    let mut out = Vec::new();
    for raw_p in split_call_args(params_str) {
        let p = raw_p.trim();
        let Some(ann) = SPRING_TAINT_ANNOTATIONS.iter().find(|&&a| p.contains(a)) else {
            continue;
        };
        let ident = p
            .split_whitespace()
            .last()
            .unwrap_or("")
            .trim_end_matches(['[', ']']);
        if !ident.is_empty() && ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            out.push((ident.to_string(), (*ann).to_string()));
        }
    }
    out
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
    for raw_p in split_call_args(params_str) {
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
        Lang::Rust => return None,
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
fn mask_non_interpolated_strings(s: &str, l: Lang) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let is_quote = c == b'"' || c == b'\'';
        if is_quote {
            let interpolated = match l {
                Lang::Php => c == b'"',
                Lang::Py => i > 0 && matches!(b[i - 1], b'f' | b'F'),
                Lang::Cs => i > 0 && b[i - 1] == b'$',
                _ => false,
            };
            out.push(c);
            i += 1;
            while i < b.len() {
                if b[i] == b'\\' && i + 1 < b.len() {
                    if interpolated {
                        out.push(b[i]);
                        out.push(b[i + 1]);
                    } else {
                        out.push(b' ');
                        out.push(b' ');
                    }
                    i += 2;
                    continue;
                }
                if b[i] == c {
                    out.push(c);
                    i += 1;
                    break;
                }
                out.push(if interpolated { b[i] } else { b' ' });
                i += 1;
            }
            continue;
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn contains_identifier(s: &str, name: &str, l: Lang) -> bool {
    if name.is_empty() {
        return false;
    }
    let masked = mask_non_interpolated_strings(s, l);
    let bytes = masked.as_bytes();
    let n = name.as_bytes();
    let mut pos = 0;
    while let Some(i) = masked[pos..].find(name) {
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
fn js_command_call(s: &str, aliases: &JavaAliases) -> bool {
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
        if tail_is_exec {
            let receiver_var = name.rsplit_once('.').map(|(recv, _)| recv);
            let is_known_regex_var =
                receiver_var.is_some_and(|recv| aliases.js_regex_vars.contains(recv));
            if !aliases.has_js_child_process || regex_receiver(s, m.end() - 4) || is_known_regex_var
            {
                return false;
            }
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
    sink_matches_with_aliases(k, s, l, &JavaAliases::default())
}

fn sink_matches_with_aliases(k: &str, s: &str, l: Lang, aliases: &JavaAliases) -> bool {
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
                "prepareCall",
                "prepareStatement",
                "addBatch",
                "batchUpdate",
                "queryForObject",
                "queryForList",
                "queryForMap",
                "queryForRowSet",
                "queryForInt",
                "queryForLong",
            ]) || (l == Lang::Java && s.contains("JDBCtemplate") && exact(&["update"]))
                || s.contains("SqlCommand(")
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
            Lang::Js => js_command_call(s, aliases),
            Lang::Php => function(&["exec", "system", "shell_exec", "passthru"]) || s.contains('`'),
            Lang::Java => {
                let runtime_exec = (s.contains("Runtime.getRuntime")
                    || aliases
                        .runtime_vars
                        .iter()
                        .any(|v| s.contains(&format!("{v}.exec("))))
                    && !direct("exec(");
                let pb_cmd = (s.contains("ProcessBuilder(") && !direct("ProcessBuilder("))
                    || (aliases
                        .pb_vars
                        .iter()
                        .any(|v| s.contains(&format!("{v}.command(")))
                        && !direct("command("));
                runtime_exec || pb_cmd
            }
            Lang::Cs => s.contains("Process.Start(") && !direct("Process.Start("),
            Lang::Go => s.contains("exec.Command(") && !direct("exec.Command("),
            Lang::Rust => false,
        },
        "path" => {
            function(&[
                "readFile",
                "readFileSync",
                "open",
                "File",
                "FileInputStream",
                "FileOutputStream",
                "FileReader",
                "FileWriter",
                "RandomAccessFile",
                "createReadStream",
                "ReadAllBytes",
                "ReadAllText",
                "OpenRead",
            ]) || (l == Lang::Java
                && (s.contains("Paths.get(")
                    || s.contains("Path.of(")
                    || s.contains("Files.read")
                    || s.contains("Files.write")
                    || s.contains("Files.newInputStream(")
                    || s.contains("Files.newOutputStream(")))
                || php_reader(&["file_get_contents", "readfile"]) == Some(true)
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
                let gw = s.contains("getWriter()")
                    && [
                        ".write(",
                        ".print(",
                        ".println(",
                        ".format(",
                        ".printf(",
                        ".append(",
                    ]
                    .iter()
                    .any(|m| s.contains(m));
                let wv = aliases.writer_vars.iter().any(|v| {
                    [
                        ".write(",
                        ".print(",
                        ".println(",
                        ".format(",
                        ".printf(",
                        ".append(",
                    ]
                    .iter()
                    .any(|m| s.contains(&format!("{v}{m}")))
                });
                gw || wv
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
            Lang::Rust => false,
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
                && (s.contains("filter")
                    || s.contains("uid=")
                    || s.contains("cn=")
                    || s.contains("SearchControls")
                    || aliases
                        .dirctx_vars
                        .iter()
                        .any(|v| s.contains(&format!("{v}.search("))))
        }
        "xpath" => {
            let sl = s.to_ascii_lowercase();
            l == Lang::Java
                && (s.contains(".evaluate(") || s.contains(".compile("))
                && (sl.contains("xpath") || sl.contains("xp.") || sl.contains("expression"))
        }
        "trustbound" => {
            l == Lang::Java
                && s.contains(".setAttribute(")
                && (s.contains("getSession()")
                    || aliases
                        .session_vars
                        .iter()
                        .any(|v| s.contains(&format!("{v}.setAttribute("))))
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
    if k == "xss" && l == Lang::Java {
        for call in [
            ".println(",
            ".printf(",
            ".format(",
            ".append(",
            ".write(",
            ".print(",
        ] {
            if let Some(i) = s.find(call) {
                return balanced_args(s, i + call.len() - 1);
            }
        }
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
            "prepareCall",
            "prepareStatement",
            "addBatch",
            "batchUpdate",
            "queryForObject",
            "queryForList",
            "queryForMap",
            "queryForRowSet",
            "queryForInt",
            "queryForLong",
            "update",
            "SqlCommand",
        ][..],
        "command" => match l {
            Lang::Py => PY_COMMAND,
            Lang::Js => JS_COMMAND,
            _ => &[
                "exec",
                "command",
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
            "FileInputStream",
            "FileOutputStream",
            "FileReader",
            "FileWriter",
            "RandomAccessFile",
            "Paths.get",
            "Path.of",
            "newInputStream",
            "newOutputStream",
            "readAllBytes",
            "readString",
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
    if l == Lang::Java && (full.contains("prepareStatement(") || full.contains("prepareCall(")) {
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

// ============================================================================
// Rust intra-procedural taint analysis (`Lang::Rust`)
// ============================================================================

struct RustFile<'a> {
    raw_lines: Vec<&'a str>,
    cleaned: String,
    strings: Vec<(usize, usize, bool)>,
    chars: Vec<(usize, usize)>,
    line_starts: Vec<usize>,
}

impl<'a> RustFile<'a> {
    fn parse(text: &'a str) -> Self {
        let raw_lines: Vec<&'a str> = text.lines().map(|l| l.trim_end_matches('\r')).collect();
        let bytes = text.as_bytes();
        let mut line_starts = vec![0usize];
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'\n' {
                line_starts.push(i + 1);
            }
        }
        let mut out = vec![b' '; bytes.len()];
        let mut strings = Vec::new();
        let mut chars = Vec::new();
        let mut i = 0usize;

        while i < bytes.len() {
            let b = bytes[i];
            // Line comment `// ...`
            if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
                while i < bytes.len() && bytes[i] != b'\n' {
                    out[i] = b' ';
                    i += 1;
                }
                if i < bytes.len() {
                    out[i] = b'\n';
                    i += 1;
                }
                continue;
            }
            // Nested block comment `/* ... */`
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                let mut depth = 1usize;
                out[i] = b' ';
                out[i + 1] = b' ';
                i += 2;
                while i < bytes.len() && depth > 0 {
                    if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                        depth += 1;
                        out[i] = b' ';
                        out[i + 1] = b' ';
                        i += 2;
                    } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                        depth -= 1;
                        out[i] = b' ';
                        out[i + 1] = b' ';
                        i += 2;
                    } else {
                        out[i] = if bytes[i] == b'\n' { b'\n' } else { b' ' };
                        i += 1;
                    }
                }
                continue;
            }
            // Raw string literal `r"..."`, `r#"..."#`, `br"..."`, `br#"..."#`
            let is_raw_start = (b == b'r' || (b == b'b' && bytes.get(i + 1) == Some(&b'r')))
                && (i == 0 || !is_rust_ident_byte(bytes[i - 1]));
            if is_raw_start {
                let r_pos = if b == b'b' { i + 1 } else { i };
                let mut j = r_pos + 1;
                let mut hashes = 0usize;
                while j < bytes.len() && bytes[j] == b'#' {
                    hashes += 1;
                    j += 1;
                }
                if bytes.get(j) == Some(&b'"') {
                    let start = i;
                    j += 1;
                    while j < bytes.len() {
                        if bytes[j] == b'"' {
                            let mut matched = 0usize;
                            while matched < hashes && bytes.get(j + 1 + matched) == Some(&b'#') {
                                matched += 1;
                            }
                            if matched == hashes {
                                j += 1 + hashes;
                                break;
                            }
                        }
                        j += 1;
                    }
                    out[start..j].copy_from_slice(&bytes[start..j]);
                    strings.push((start, j, true));
                    i = j;
                    continue;
                }
            }
            // Byte or regular string literal `"..."` / `b"..."`
            if b == b'"'
                || (b == b'b'
                    && bytes.get(i + 1) == Some(&b'"')
                    && (i == 0 || !is_rust_ident_byte(bytes[i - 1])))
            {
                let start = i;
                let mut j = if b == b'b' { i + 2 } else { i + 1 };
                while j < bytes.len() {
                    if bytes[j] == b'\\' {
                        j = (j + 2).min(bytes.len());
                        continue;
                    }
                    if bytes[j] == b'"' {
                        j += 1;
                        break;
                    }
                    j += 1;
                }
                out[start..j].copy_from_slice(&bytes[start..j]);
                strings.push((start, j, false));
                i = j;
                continue;
            }
            // Char literal `'x'`, `'\n'`, `'\''`, `b'x'` (distinguished from lifetimes `'a`)
            if b == b'\''
                && let Some(end) = rust_char_literal_end(text, i)
            {
                out[i..end].copy_from_slice(&bytes[i..end]);
                chars.push((i, end));
                i = end;
                continue;
            }
            out[i] = b;
            i += 1;
        }

        // Safety: every byte copied from `text` preserves UTF-8 boundaries, and
        // comments were replaced byte-for-byte with ASCII space/newline.
        let cleaned = String::from_utf8(out).unwrap_or_else(|_| text.to_string());
        Self {
            raw_lines,
            cleaned,
            strings,
            chars,
            line_starts,
        }
    }

    fn line_of(&self, byte_pos: usize) -> usize {
        let idx = self.line_starts.partition_point(|&s| s <= byte_pos);
        idx.max(1)
    }

    fn line_ignored(&self, line_no: usize) -> bool {
        self.raw_lines
            .get(line_no.saturating_sub(1))
            .is_some_and(|l| l.contains("reddog:ignore"))
    }

    fn literal_end_at(&self, pos: usize) -> Option<usize> {
        let si = self.strings.partition_point(|&(s, _, _)| s <= pos);
        if si > 0 {
            let (s, e, _) = self.strings[si - 1];
            if pos >= s && pos < e {
                return Some(e);
            }
        }
        let ci = self.chars.partition_point(|&(s, _)| s <= pos);
        if ci > 0 {
            let (s, e) = self.chars[ci - 1];
            if pos >= s && pos < e {
                return Some(e);
            }
        }
        None
    }

    fn string_literal_at(&self, pos: usize) -> Option<(usize, usize, bool)> {
        let si = self.strings.partition_point(|&(s, _, _)| s <= pos);
        if si > 0 {
            let entry = self.strings[si - 1];
            if pos >= entry.0 && pos < entry.1 {
                return Some(entry);
            }
        }
        None
    }

    fn find_matching(
        &self,
        open_pos: usize,
        open_ch: u8,
        close_ch: u8,
        limit: usize,
    ) -> Option<usize> {
        let bytes = self.cleaned.as_bytes();
        if bytes.get(open_pos) != Some(&open_ch) {
            return None;
        }
        let mut depth = 0usize;
        let mut i = open_pos;
        let end = limit.min(bytes.len());
        while i < end {
            if let Some(lit_end) = self.literal_end_at(i) {
                i = lit_end;
                continue;
            }
            let b = bytes[i];
            if b == open_ch {
                depth += 1;
            } else if b == close_ch {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            i += 1;
        }
        None
    }
}

fn is_rust_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_rust_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn rust_char_literal_end(text: &str, i: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes.get(i) != Some(&b'\'') {
        return None;
    }
    let next = *bytes.get(i + 1)?;
    if next == b'\'' || next == b'\n' || next == b'\r' {
        return None;
    }
    if next == b'\\' {
        let mut j = i + 2;
        if j < bytes.len() {
            // Skip escaped char (handles `\'`, `\\`, `\n`, `\x7f`, `\u{...}`)
            j += 1;
            while j < bytes.len() && bytes[j] != b'\'' && bytes[j] != b'\n' {
                j += 1;
            }
            if bytes.get(j) == Some(&b'\'') {
                return Some(j + 1);
            }
        }
        return None;
    }
    let ch = text[i + 1..].chars().next()?;
    let close = i + 1 + ch.len_utf8();
    if bytes.get(close) == Some(&b'\'') {
        Some(close + 1)
    } else {
        None
    }
}

struct RustFn {
    attrs: Vec<String>,
    header_line: usize,
    params_range: (usize, usize),
    ret_range: (usize, usize),
    body_range: (usize, usize),
}

fn is_test_attr(attrs: &[String]) -> bool {
    attrs.iter().any(|a| {
        let compact: String = a.chars().filter(|c| !c.is_whitespace()).collect();
        compact == "test"
            || compact.ends_with("::test")
            || compact == "rstest"
            || compact.contains("cfg(test)")
            || (compact.starts_with("cfg(")
                && (compact.contains("(test,")
                    || compact.contains(",test,")
                    || compact.contains(",test)")))
    })
}

fn has_route_attr(attrs: &[String]) -> bool {
    attrs.iter().any(|a| {
        let t = a.trim();
        let head = t.split('(').next().unwrap_or("").trim();
        let tail = head.rsplit("::").next().unwrap_or(head);
        matches!(
            tail,
            "get" | "post" | "put" | "delete" | "patch" | "head" | "options" | "route"
        ) && t.contains('(')
    })
}

fn skip_rust_ws(bytes: &[u8], mut i: usize, limit: usize) -> usize {
    while i < limit && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn read_rust_word(s: &str, start: usize, limit: usize) -> Option<(&str, usize)> {
    let bytes = s.as_bytes();
    if start >= limit || !is_rust_ident_start(bytes[start]) {
        return None;
    }
    let mut j = start + 1;
    while j < limit && is_rust_ident_byte(bytes[j]) {
        j += 1;
    }
    Some((&s[start..j], j))
}

fn parse_rust_functions(rf: &RustFile<'_>) -> Vec<RustFn> {
    let mut fns = Vec::new();
    let s = &rf.cleaned;
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut pending_attrs: Vec<String> = Vec::new();

    while i < len {
        i = skip_rust_ws(bytes, i, len);
        if i >= len {
            break;
        }
        if let Some(lit_end) = rf.literal_end_at(i) {
            i = lit_end;
            continue;
        }
        // Outer attribute `#[...]`
        if bytes[i] == b'#'
            && bytes.get(i + 1) == Some(&b'[')
            && let Some(close) = rf.find_matching(i + 1, b'[', b']', len)
        {
            pending_attrs.push(s[i + 2..close].trim().to_string());
            i = close + 1;
            continue;
        }
        // Inner attribute `#![...]`
        if bytes[i] == b'#'
            && bytes.get(i + 1) == Some(&b'!')
            && bytes.get(i + 2) == Some(&b'[')
            && let Some(close) = rf.find_matching(i + 2, b'[', b']', len)
        {
            i = close + 1;
            continue;
        }

        if let Some((word, next)) = read_rust_word(s, i, len) {
            match word {
                "pub" => {
                    let after = skip_rust_ws(bytes, next, len);
                    if bytes.get(after) == Some(&b'(')
                        && let Some(close) = rf.find_matching(after, b'(', b')', len)
                    {
                        i = close + 1;
                        continue;
                    }
                    i = next;
                    continue;
                }
                "async" | "unsafe" | "default" => {
                    i = next;
                    continue;
                }
                "const" => {
                    let after = skip_rust_ws(bytes, next, len);
                    if let Some((nw, _)) = read_rust_word(s, after, len)
                        && matches!(nw, "fn" | "unsafe")
                    {
                        i = next;
                        continue;
                    }
                    pending_attrs.clear();
                    i = next;
                    continue;
                }
                "extern" => {
                    let after = skip_rust_ws(bytes, next, len);
                    if let Some(lit_end) = rf.literal_end_at(after) {
                        i = lit_end;
                        continue;
                    }
                    i = next;
                    continue;
                }
                "mod" => {
                    let after = skip_rust_ws(bytes, next, len);
                    let (mod_name, mut k) = read_rust_word(s, after, len).unwrap_or(("", after));
                    let skip_mod =
                        is_test_attr(&pending_attrs) || matches!(mod_name, "tests" | "test");
                    pending_attrs.clear();
                    k = skip_rust_ws(bytes, k, len);
                    if bytes.get(k) == Some(&b'{') {
                        if skip_mod && let Some(close) = rf.find_matching(k, b'{', b'}', len) {
                            i = close + 1;
                            continue;
                        }
                        i = k + 1;
                        continue;
                    }
                    i = k;
                    continue;
                }
                "macro_rules" => {
                    pending_attrs.clear();
                    let mut k = skip_rust_ws(bytes, next, len);
                    while k < len && !matches!(bytes[k], b'{' | b'(' | b'[' | b';') {
                        k += 1;
                    }
                    if let Some(&open) = bytes.get(k) {
                        let close_ch = match open {
                            b'{' => Some(b'}'),
                            b'(' => Some(b')'),
                            b'[' => Some(b']'),
                            _ => None,
                        };
                        if let Some(cc) = close_ch
                            && let Some(close) = rf.find_matching(k, open, cc, len)
                        {
                            i = close + 1;
                            continue;
                        }
                    }
                    i = next;
                    continue;
                }
                "struct" | "enum" => {
                    let skip_item = is_test_attr(&pending_attrs);
                    pending_attrs.clear();
                    if skip_item {
                        let mut k = next;
                        while k < len {
                            if let Some(le) = rf.literal_end_at(k) {
                                k = le;
                                continue;
                            }
                            if bytes[k] == b';' {
                                k += 1;
                                break;
                            }
                            if bytes[k] == b'{' {
                                if let Some(close) = rf.find_matching(k, b'{', b'}', len) {
                                    k = close + 1;
                                }
                                break;
                            }
                            k += 1;
                        }
                        i = k;
                        continue;
                    }
                    i = next;
                    continue;
                }
                "impl" => {
                    let skip_item = is_test_attr(&pending_attrs);
                    pending_attrs.clear();
                    if skip_item {
                        let mut k = next;
                        while k < len && bytes[k] != b'{' {
                            if let Some(le) = rf.literal_end_at(k) {
                                k = le;
                            } else {
                                k += 1;
                            }
                        }
                        if bytes.get(k) == Some(&b'{')
                            && let Some(close) = rf.find_matching(k, b'{', b'}', len)
                        {
                            i = close + 1;
                            continue;
                        }
                    }
                    i = next;
                    continue;
                }
                "fn" => {
                    let header_line = rf.line_of(i);
                    let after = skip_rust_ws(bytes, next, len);
                    let Some((_fn_name, mut k)) = read_rust_word(s, after, len) else {
                        pending_attrs.clear();
                        i = next;
                        continue;
                    };
                    k = skip_rust_ws(bytes, k, len);
                    // Optional generics `<...>`
                    if bytes.get(k) == Some(&b'<') {
                        let mut gd = 0usize;
                        while k < len {
                            if let Some(le) = rf.literal_end_at(k) {
                                k = le;
                                continue;
                            }
                            if bytes[k] == b'<' {
                                gd += 1;
                            } else if bytes[k] == b'>' {
                                gd = gd.saturating_sub(1);
                                if gd == 0 {
                                    k += 1;
                                    break;
                                }
                            }
                            k += 1;
                        }
                        k = skip_rust_ws(bytes, k, len);
                    }
                    let Some(params_close) = rf.find_matching(k, b'(', b')', len) else {
                        pending_attrs.clear();
                        i = next;
                        continue;
                    };
                    let params_range = (k + 1, params_close);
                    let ret_start = params_close + 1;
                    // Scan to `{` or `;` at bracket depth 0
                    let mut m = ret_start;
                    let mut pdepth = 0usize;
                    let mut bdepth = 0usize;
                    let mut body_open = None;
                    while m < len {
                        if let Some(le) = rf.literal_end_at(m) {
                            m = le;
                            continue;
                        }
                        match bytes[m] {
                            b'(' => pdepth += 1,
                            b')' => pdepth = pdepth.saturating_sub(1),
                            b'[' => bdepth += 1,
                            b']' => bdepth = bdepth.saturating_sub(1),
                            b'{' if pdepth == 0 && bdepth == 0 => {
                                body_open = Some(m);
                                break;
                            }
                            b';' if pdepth == 0 && bdepth == 0 => {
                                m += 1;
                                break;
                            }
                            _ => {}
                        }
                        m += 1;
                    }
                    let attrs = std::mem::take(&mut pending_attrs);
                    let Some(open_brace) = body_open else {
                        i = m;
                        continue;
                    };
                    let Some(close_brace) = rf.find_matching(open_brace, b'{', b'}', len) else {
                        i = open_brace + 1;
                        continue;
                    };
                    if !is_test_attr(&attrs) {
                        fns.push(RustFn {
                            attrs,
                            header_line,
                            params_range,
                            ret_range: (ret_start, open_brace),
                            body_range: (open_brace + 1, close_brace),
                        });
                    }
                    i = close_brace + 1;
                    continue;
                }
                _ => {
                    pending_attrs.clear();
                    i = next;
                    continue;
                }
            }
        }

        if matches!(bytes[i], b';' | b'}' | b'{') {
            pending_attrs.clear();
        }
        i += 1;
    }

    fns
}

fn split_rust_top_level(
    rf: &RustFile<'_>,
    start: usize,
    end: usize,
    sep: u8,
) -> Vec<(usize, usize)> {
    let bytes = rf.cleaned.as_bytes();
    let mut out = Vec::new();
    let mut cur = start;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut angle = 0usize;
    let mut i = start;
    while i < end {
        if let Some(le) = rf.literal_end_at(i) {
            i = le.min(end);
            continue;
        }
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b'<' if sep == b',' => {
                // Only treat `<` as generic angle when not preceded by whitespace + comparison
                // or in type position; balanced inside parameter lists.
                if bytes.get(i + 1) != Some(&b'=') && bytes.get(i + 1) != Some(&b'<') {
                    angle += 1;
                }
            }
            b'>' if sep == b',' && angle > 0 => {
                // Ignore `->` and `=>`
                if i == 0 || !matches!(bytes[i - 1], b'-' | b'=') {
                    angle = angle.saturating_sub(1);
                }
            }
            b if b == sep && paren == 0 && bracket == 0 && brace == 0 && angle == 0 => {
                out.push((cur, i));
                cur = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if cur < end {
        out.push((cur, end));
    }
    out
}

fn split_rust_top_level_str(s: &str, sep: u8) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut cur = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut angle = 0usize;
    let mut in_str = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b'<' if sep == b',' && bytes.get(i + 1) != Some(&b'=') => angle += 1,
            b'>' if sep == b',' && angle > 0 => {
                if i == 0 || !matches!(bytes[i - 1], b'-' | b'=') {
                    angle = angle.saturating_sub(1);
                }
            }
            c if c == sep && paren == 0 && bracket == 0 && brace == 0 && angle == 0 => {
                out.push(s[cur..i].trim());
                cur = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let tail = s[cur..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

/// Find the top-level `:` (not `::`) splitting `pattern: Type`.
fn split_rust_param_colon(param: &str) -> Option<(&str, &str)> {
    let bytes = param.as_bytes();
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b':' if paren == 0 && bracket == 0 && brace == 0 => {
                if bytes.get(i + 1) == Some(&b':') {
                    i += 2;
                    continue;
                }
                return Some((param[..i].trim(), param[i + 1..].trim()));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn is_rust_keyword(w: &str) -> bool {
    matches!(
        w,
        "let"
            | "mut"
            | "ref"
            | "if"
            | "else"
            | "match"
            | "for"
            | "while"
            | "loop"
            | "in"
            | "return"
            | "break"
            | "continue"
            | "fn"
            | "pub"
            | "async"
            | "await"
            | "move"
            | "true"
            | "false"
            | "self"
            | "Self"
            | "Some"
            | "None"
            | "Ok"
            | "Err"
            | "as"
            | "where"
            | "struct"
            | "enum"
            | "impl"
            | "trait"
            | "type"
            | "const"
            | "static"
            | "use"
            | "mod"
            | "crate"
            | "super"
    )
}

/// Extract bound variable names from a Rust pattern (`Query(q)`, `Query(Params { q, .. })`, `(a, b)`, `mut mp`).
fn extract_rust_pattern_idents(pat: &str) -> Vec<String> {
    let mut p = pat.trim();
    loop {
        if let Some(rest) = p.strip_prefix("&mut ") {
            p = rest.trim();
        } else if let Some(rest) = p.strip_prefix('&') {
            p = rest.trim();
        } else if let Some(rest) = p.strip_prefix("ref mut ") {
            p = rest.trim();
        } else if let Some(rest) = p.strip_prefix("ref ") {
            p = rest.trim();
        } else if let Some(rest) = p.strip_prefix("mut ") {
            p = rest.trim();
        } else {
            break;
        }
    }
    if p.is_empty() || p == "_" || p == ".." {
        return Vec::new();
    }
    // Simple binding `ident` (excluding PascalCase enum/unit variants unless lowercase)
    if p.bytes().all(is_rust_ident_byte) && is_rust_ident_start(p.as_bytes()[0]) {
        if !is_rust_keyword(p) && p.as_bytes()[0].is_ascii_lowercase() && p != "_" {
            return vec![p.to_string()];
        }
        return Vec::new();
    }
    // Tuple pattern `(a, b)`
    if p.starts_with('(') && p.ends_with(')') {
        let inner = &p[1..p.len() - 1];
        return split_rust_top_level_str(inner, b',')
            .into_iter()
            .flat_map(extract_rust_pattern_idents)
            .collect();
    }
    // Tuple struct / extractor pattern `Query(inner)` / `Ok(Some(field))`
    if let Some(open) = p.find('(')
        && p.ends_with(')')
    {
        let head = p[..open].trim();
        if head.bytes().all(|b| is_rust_ident_byte(b) || b == b':') {
            let inner = &p[open + 1..p.len() - 1];
            return split_rust_top_level_str(inner, b',')
                .into_iter()
                .flat_map(extract_rust_pattern_idents)
                .collect();
        }
    }
    // Struct destructuring `Params { q, host: my_host, .. }`
    if let Some(open) = p.find('{')
        && p.ends_with('}')
    {
        let inner = &p[open + 1..p.len() - 1];
        let mut out = Vec::new();
        for field in split_rust_top_level_str(inner, b',') {
            let f = field.trim();
            if f.is_empty() || f == ".." {
                continue;
            }
            if let Some((_, subpat)) = split_rust_param_colon(f) {
                out.extend(extract_rust_pattern_idents(subpat));
            } else {
                out.extend(extract_rust_pattern_idents(f));
            }
        }
        return out;
    }
    Vec::new()
}

fn is_rust_scalar_numeric_or_bool_type(ty: &str) -> bool {
    let mut t = ty.trim();
    while let Some(rest) = t.strip_prefix('&') {
        t = rest.trim();
        if let Some(m) = t.strip_prefix("mut ") {
            t = m.trim();
        }
    }
    // Unwrap Option<T>
    if let Some(inner) = t.strip_prefix("Option<").and_then(|s| s.strip_suffix('>')) {
        t = inner.trim();
    }
    matches!(
        t,
        "i8" | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "f32"
            | "f64"
            | "bool"
    )
}

fn extractor_inner_type<'a>(ty: &'a str, wrapper: &str) -> Option<&'a str> {
    let t = ty.trim();
    // Match `Query<T>`, `extract::Query<T>`, `web::Query<T>`, `axum::extract::Query<T>`
    let needle = format!("{wrapper}<");
    let idx = t.find(&needle)?;
    if idx > 0 {
        let prev = t.as_bytes()[idx - 1];
        if prev != b':' && !prev.is_ascii_whitespace() && prev != b'&' {
            return None;
        }
    }
    let after = &t[idx + needle.len()..];
    let close = after.rfind('>')?;
    Some(after[..close].trim())
}

fn rust_extractor_source(pat: &str, ty: &str) -> Option<String> {
    let t = ty.trim();
    // Explicit generic extractors (Axum & Actix-web): Query<T>, Path<T>, Form<T>, Json<T>, RawQuery<T>, TypedHeader<T>
    // Note: requiring `<` for `Path<T>` ensures `&std::path::Path` is NEVER misclassified as an HTTP extractor.
    for ext in ["Query", "Path", "Form", "Json", "TypedHeader"] {
        if let Some(inner) = extractor_inner_type(t, ext) {
            if is_rust_scalar_numeric_or_bool_type(inner) {
                return None;
            }
            return Some(format!("{ext}({pat})"));
        }
    }
    let tail = t
        .trim_start_matches('&')
        .trim_start_matches("mut ")
        .trim()
        .split('<')
        .next()
        .unwrap_or("")
        .trim()
        .rsplit("::")
        .next()
        .unwrap_or("");
    if matches!(tail, "Multipart" | "HeaderMap" | "RawQuery" | "HttpRequest") {
        return Some(format!("{tail}({pat})"));
    }
    None
}

fn is_non_tainted_route_param_type(ty: &str) -> bool {
    let t = ty.trim();
    if is_rust_scalar_numeric_or_bool_type(t) {
        return true;
    }
    for safe_kw in [
        "State<",
        "Data<",
        "Extension<",
        "ConnectInfo<",
        "Pool",
        "Connection",
        "Client",
        "AppState",
        "Method",
        "StatusCode",
        "SocketAddr",
        "IpAddr",
    ] {
        if t.contains(safe_kw) {
            return true;
        }
    }
    false
}

fn is_reqwest_client_type(ty: &str, file_uses_reqwest: bool) -> bool {
    let t = ty.trim();
    t.contains("reqwest::Client")
        || t.contains("reqwest::blocking::Client")
        || (file_uses_reqwest
            && t.trim_start_matches('&')
                .trim_start_matches("mut ")
                .trim()
                .rsplit("::")
                .next()
                == Some("Client"))
}

struct RustFnCtx<'a> {
    path: &'a str,
    rf: &'a RustFile<'a>,
    file_uses_reqwest: bool,
    file_uses_askama: bool,
    returns_html: bool,
    vars: BTreeMap<String, Taint>,
    reqwest_clients: BTreeSet<String>,
    cmd_vars: BTreeSet<String>,
    open_options_vars: BTreeSet<String>,
    canonicalized: BTreeSet<String>,
    path_guarded: bool,
    ssrf_guarded: bool,
    findings: Vec<Finding>,
    emitted: BTreeSet<(String, usize)>,
}

impl<'a> RustFnCtx<'a> {
    fn emit(&mut self, sink_key: &'static str, line_no: usize, taint: &Taint, sink_expr: String) {
        if self.rf.line_ignored(line_no) {
            return;
        }
        let sink = SINKS
            .iter()
            .find(|s| s.key == sink_key)
            .expect("known sink key");
        let rule = if sink_key == "command" {
            "cmdi"
        } else {
            sink.rule
        };
        let rule_id = format!("taint.rs.{rule}");
        if !self.emitted.insert((rule_id.clone(), line_no)) {
            return;
        }
        let mut f = Finding::new(
            "sast",
            rule_id.clone(),
            Category::CodeWeakness,
            sink.severity,
            sink.title,
            Location::File {
                path: self.path.to_string(),
                line: Some(line_no as u32),
            },
        )
        .description(format!(
            "{}; {} data flow: {} (line {}) -> {}",
            sink.cwe, sink.key, taint.source, taint.source_line, sink_expr
        ))
        .remediation(sink.remediation);
        f.fingerprint = fingerprint(&[self.path, &rule_id, &sink_expr, &taint.source]);
        self.findings.push(f);
    }
}

fn analyze_rust(path: &str, text: &str) -> Vec<Finding> {
    let rf = RustFile::parse(text);
    let file_uses_reqwest = rf.cleaned.contains("reqwest");
    let file_uses_askama = rf.cleaned.contains("askama");
    let fns = parse_rust_functions(&rf);
    let mut all_findings = Vec::new();

    for f in fns {
        let params_str = &rf.cleaned[f.params_range.0..f.params_range.1];
        let ret_str = &rf.cleaned[f.ret_range.0..f.ret_range.1];
        let route_attr = has_route_attr(&f.attrs);
        let returns_html = ret_str.contains("Html")
            || ret_str.contains("RawHtml")
            || rf.cleaned[f.body_range.0..f.body_range.1].contains("Html(")
            || rf.cleaned[f.body_range.0..f.body_range.1].contains("RawHtml(");

        let mut vars = BTreeMap::new();
        let mut reqwest_clients = BTreeSet::new();

        for raw_param in split_rust_top_level_str(params_str, b',') {
            let p = raw_param.trim();
            if p.is_empty() || p == "self" || p == "&self" || p == "&mut self" {
                continue;
            }
            let Some((pat, ty)) = split_rust_param_colon(p) else {
                continue;
            };
            if is_reqwest_client_type(ty, file_uses_reqwest) {
                for id in extract_rust_pattern_idents(pat) {
                    reqwest_clients.insert(id);
                }
                continue;
            }
            if let Some(source) = rust_extractor_source(pat, ty) {
                for id in extract_rust_pattern_idents(pat) {
                    vars.insert(
                        id,
                        Taint {
                            source: source.clone(),
                            source_line: f.header_line,
                            safe_for: BTreeSet::new(),
                        },
                    );
                }
            } else if route_attr && !is_non_tainted_route_param_type(ty) {
                for id in extract_rust_pattern_idents(pat) {
                    vars.insert(
                        id.clone(),
                        Taint {
                            source: format!("route param `{id}`"),
                            source_line: f.header_line,
                            safe_for: BTreeSet::new(),
                        },
                    );
                }
            }
        }

        // Fast-path skip: if the function has no web sources, no warp filters, and does not
        // return HTML with DB query_map/fetch_all, it cannot have an intra-procedural flow.
        let body_str = &rf.cleaned[f.body_range.0..f.body_range.1];
        let has_warp_source = body_str.contains("warp::query")
            || body_str.contains("warp::path::param")
            || body_str.contains("warp::body::form")
            || body_str.contains("warp::body::json");
        let has_stored_xss_candidate = returns_html
            && (body_str.contains(".query_map(")
                || body_str.contains(".fetch_all(")
                || body_str.contains(".fetch_one("));
        if vars.is_empty() && !has_warp_source && !has_stored_xss_candidate {
            continue;
        }

        let mut ctx = RustFnCtx {
            path,
            rf: &rf,
            file_uses_reqwest,
            file_uses_askama,
            returns_html,
            vars,
            reqwest_clients,
            cmd_vars: BTreeSet::new(),
            open_options_vars: BTreeSet::new(),
            canonicalized: BTreeSet::new(),
            path_guarded: false,
            ssrf_guarded: false,
            findings: Vec::new(),
            emitted: BTreeSet::new(),
        };

        walk_rust_block(&mut ctx, f.body_range.0, f.body_range.1);
        all_findings.extend(ctx.findings);
    }

    all_findings
}

fn split_rust_block_stmts(rf: &RustFile<'_>, start: usize, end: usize) -> Vec<(usize, usize)> {
    let s = &rf.cleaned;
    let bytes = s.as_bytes();
    let mut stmts = Vec::new();
    let mut i = skip_rust_ws(bytes, start, end);
    let mut stmt_start = i;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;

    while i < end {
        if let Some(le) = rf.literal_end_at(i) {
            i = le.min(end);
            continue;
        }
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => {
                brace = brace.saturating_sub(1);
                if paren == 0 && bracket == 0 && brace == 0 {
                    let prefix = s[stmt_start..i].trim_start();
                    let is_let = prefix.starts_with("let ") || prefix.starts_with("let\t");
                    let next = skip_rust_ws(bytes, i + 1, end);
                    let continues = is_let
                        || bytes.get(next).is_some_and(|&nb| {
                            matches!(
                                nb,
                                b';' | b'.' | b'?' | b',' | b')' | b']' | b'+' | b'|' | b'&'
                            )
                        })
                        || read_rust_word(s, next, end).is_some_and(|(w, _)| w == "else");
                    if !continues {
                        stmts.push((stmt_start, i + 1));
                        i = skip_rust_ws(bytes, i + 1, end);
                        stmt_start = i;
                        continue;
                    }
                }
            }
            b';' if paren == 0 && bracket == 0 && brace == 0 => {
                stmts.push((stmt_start, i + 1));
                i = skip_rust_ws(bytes, i + 1, end);
                stmt_start = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    let tail_start = skip_rust_ws(bytes, stmt_start, end);
    if tail_start < end {
        stmts.push((tail_start, end));
    }
    stmts
}

fn trim_rust_range(rf: &RustFile<'_>, mut start: usize, mut end: usize) -> (usize, usize) {
    let bytes = rf.cleaned.as_bytes();
    while start < end && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    (start, end)
}

fn find_top_level_byte(rf: &RustFile<'_>, start: usize, end: usize, target: u8) -> Option<usize> {
    let bytes = rf.cleaned.as_bytes();
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut i = start;
    while i < end {
        if let Some(le) = rf.literal_end_at(i) {
            i = le.min(end);
            continue;
        }
        let b = bytes[i];
        if b == target && paren == 0 && bracket == 0 && brace == 0 {
            return Some(i);
        }
        match b {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    None
}

/// Find a top-level `=` assignment (excluding `==`, `!=`, `<=`, `>=`, `=>`).
fn find_top_level_assign(rf: &RustFile<'_>, start: usize, end: usize) -> Option<usize> {
    let bytes = rf.cleaned.as_bytes();
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut i = start;
    while i < end {
        if let Some(le) = rf.literal_end_at(i) {
            i = le.min(end);
            continue;
        }
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b'=' if paren == 0 && bracket == 0 && brace == 0 => {
                let prev = i.checked_sub(1).and_then(|p| bytes.get(p)).copied();
                let next = bytes.get(i + 1).copied();
                if !matches!(prev, Some(b'=' | b'!' | b'<' | b'>'))
                    && !matches!(next, Some(b'=' | b'>'))
                {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn rust_block_rejects(rf: &RustFile<'_>, start: usize, end: usize) -> bool {
    let body = &rf.cleaned[start..end];
    body.contains("return")
        || body.contains("bail!")
        || body.contains("panic!")
        || body.contains("Err(")
        || body.contains("StatusCode::BAD_REQUEST")
        || body.contains("StatusCode::FORBIDDEN")
        || body.contains("StatusCode::UNAUTHORIZED")
        || body.contains("StatusCode::NOT_FOUND")
        || body.contains("continue")
        || body.contains("break")
}

/// Check if an `if` condition acts as a path-traversal guard (returning `Some((negated, vars))`).
fn check_rust_path_guard(ctx: &RustFnCtx<'_>, cond: &str) -> Option<(bool, Vec<String>)> {
    // 1. Canonicalized `.starts_with(...)` check
    if cond.contains(".starts_with(") {
        let mut matched = Vec::new();
        for v in &ctx.canonicalized {
            if cond.contains(&format!("{v}.starts_with(")) {
                matched.push(v.clone());
            }
        }
        if !matched.is_empty() {
            let negated = cond.trim_start().starts_with('!')
                || matched
                    .iter()
                    .any(|v| cond.contains(&format!("!{v}.starts_with(")));
            return Some((negated, matched));
        }
    }
    // 2. Explicit `Component::ParentDir` or `.contains("..")` check
    if cond.contains("Component::ParentDir") || cond.contains(".contains(\"..\")") {
        let negated = cond.trim_start().starts_with('!');
        // `if path.contains("..") { return Err(...); }` rejects when true (negated == false -> rejects in then-branch)
        return Some((!negated, Vec::new()));
    }
    None
}

/// Check if an `if` condition acts as an SSRF allowlist/host check.
fn check_rust_ssrf_guard(cond: &str) -> Option<bool> {
    let lower = cond.to_ascii_lowercase();
    let is_allowlist =
        (lower.contains("allow") || lower.contains("whitelist") || lower.contains("trusted"))
            && (cond.contains(".contains(") || cond.contains("matches!(") || cond.contains('('));
    let is_host_check = (cond.contains("host_str()") || cond.contains(".host()"))
        && (cond.contains("==")
            || cond.contains("!=")
            || cond.contains(".contains(")
            || cond.contains("matches!("));
    if !is_allowlist && !is_host_check {
        return None;
    }
    let rejects_in_then = cond.trim_start().starts_with('!') || cond.contains("!=");
    Some(rejects_in_then)
}

fn walk_rust_block(ctx: &mut RustFnCtx<'_>, start: usize, end: usize) -> Option<Taint> {
    let stmts = split_rust_block_stmts(ctx.rf, start, end);
    let mut last_val: Option<Taint> = None;
    for (s_start, s_end) in stmts {
        let (ts, te) = trim_rust_range(ctx.rf, s_start, s_end);
        if ts >= te {
            continue;
        }
        let has_semi = ctx.rf.cleaned.as_bytes()[te - 1] == b';';
        let val = walk_rust_stmt(ctx, ts, te);
        if !has_semi {
            last_val = val;
        } else {
            last_val = None;
        }
    }
    last_val
}

fn walk_rust_stmt(ctx: &mut RustFnCtx<'_>, start: usize, end: usize) -> Option<Taint> {
    let (ts, te) = trim_rust_range(ctx.rf, start, end);
    if ts >= te {
        return None;
    }
    let s = &ctx.rf.cleaned;
    let bytes = s.as_bytes();
    let stmt_str = &s[ts..te];

    // Bare block `{ ... }`
    if bytes[ts] == b'{' && bytes[te - 1] == b'}' {
        return walk_rust_block(ctx, ts + 1, te - 1);
    }

    // `let ... = ...;`
    if stmt_str.starts_with("let ") || stmt_str.starts_with("let\t") {
        let content_end = if bytes[te - 1] == b';' { te - 1 } else { te };
        if let Some(eq) = find_top_level_assign(ctx.rf, ts + 3, content_end) {
            let lhs = s[ts + 3..eq].trim();
            let (pat_str, ty_opt) = match split_rust_param_colon(lhs) {
                Some((p, t)) => (p, Some(t)),
                None => (lhs, None),
            };
            let (rhs_s, mut rhs_e) = trim_rust_range(ctx.rf, eq + 1, content_end);
            // Strip trailing `else { ... }` for `let Some(x) = expr else { ... };`
            if let Some(else_pos) = find_top_level_keyword(ctx.rf, rhs_s, rhs_e, "else") {
                let (_, e_end) = (else_pos, rhs_e);
                if let Some(ob) = find_top_level_byte(ctx.rf, else_pos + 4, e_end, b'{')
                    && let Some(cb) = ctx.rf.find_matching(ob, b'{', b'}', e_end)
                {
                    let _ = walk_rust_block(ctx, ob + 1, cb);
                }
                let (ns, ne) = trim_rust_range(ctx.rf, rhs_s, else_pos);
                rhs_e = ne;
                let _ = ns;
            }
            let bound = extract_rust_pattern_idents(pat_str);
            handle_rust_binding(ctx, &bound, ty_opt, rhs_s, rhs_e);
        }
        return None;
    }

    // `while let <pat> = <expr> { <body> }`
    if (stmt_str.starts_with("while ") || stmt_str.starts_with("while\t"))
        && let Some(ob) = find_top_level_byte(ctx.rf, ts + 5, te, b'{')
        && let Some(cb) = ctx.rf.find_matching(ob, b'{', b'}', te)
    {
        let cond_str = s[ts + 5..ob].trim();
        if let Some(rest) = cond_str.strip_prefix("let ")
            && let Some(eq_rel) = find_top_level_assign(ctx.rf, ts + 5, ob)
        {
            let pat = s[ts + 5..eq_rel]
                .trim()
                .strip_prefix("let ")
                .unwrap_or("")
                .trim();
            let (expr_s, expr_e) = trim_rust_range(ctx.rf, eq_rel + 1, ob);
            check_rust_sinks(ctx, expr_s, expr_e);
            if let Some(t) = rust_expr_taint(ctx, expr_s, expr_e, None) {
                for id in extract_rust_pattern_idents(pat) {
                    ctx.vars.insert(id, t.clone());
                }
            }
            let _ = rest;
        } else {
            check_rust_sinks(ctx, ts + 5, ob);
        }
        walk_rust_block(ctx, ob + 1, cb);
        return None;
    }

    // `for <pat> in <iter> { <body> }`
    if (stmt_str.starts_with("for ") || stmt_str.starts_with("for\t"))
        && let Some(ob) = find_top_level_byte(ctx.rf, ts + 3, te, b'{')
        && let Some(cb) = ctx.rf.find_matching(ob, b'{', b'}', te)
    {
        if let Some(in_pos) = find_top_level_keyword(ctx.rf, ts + 3, ob, "in") {
            let pat = s[ts + 3..in_pos].trim();
            let (iter_s, iter_e) = trim_rust_range(ctx.rf, in_pos + 2, ob);
            check_rust_sinks(ctx, iter_s, iter_e);
            if let Some(t) = rust_expr_taint(ctx, iter_s, iter_e, None) {
                for id in extract_rust_pattern_idents(pat) {
                    ctx.vars.insert(id, t.clone());
                }
            }
        }
        walk_rust_block(ctx, ob + 1, cb);
        return None;
    }

    // `if ... { ... } [else ...]`
    if stmt_str.starts_with("if ") || stmt_str.starts_with("if\t") || stmt_str.starts_with("if(") {
        return walk_rust_if(ctx, ts, te);
    }

    // `match <scrutinee> { <arms> }`
    if stmt_str.starts_with("match ") || stmt_str.starts_with("match\t") {
        return walk_rust_match(ctx, ts, te);
    }

    // `loop { ... }`
    if (stmt_str.starts_with("loop ") || stmt_str.starts_with("loop{"))
        && let Some(ob) = find_top_level_byte(ctx.rf, ts + 4, te, b'{')
        && let Some(cb) = ctx.rf.find_matching(ob, b'{', b'}', te)
    {
        walk_rust_block(ctx, ob + 1, cb);
        return None;
    }

    // Strip trailing `;`
    let expr_end = if bytes[te - 1] == b';' { te - 1 } else { te };

    // `return <expr>`
    if stmt_str.starts_with("return ") || stmt_str.starts_with("return\t") {
        let (rs, re) = trim_rust_range(ctx.rf, ts + 6, expr_end);
        check_rust_sinks(ctx, rs, re);
        return rust_expr_taint(ctx, rs, re, None);
    }

    // Assignment `var = rhs` or `var += rhs`
    if let Some(eq) = find_top_level_assign(ctx.rf, ts, expr_end) {
        let is_plus_eq = eq > ts && bytes[eq - 1] == b'+';
        let lhs_end = if is_plus_eq { eq - 1 } else { eq };
        let lhs = s[ts..lhs_end].trim();
        if lhs.bytes().all(is_rust_ident_byte) && !lhs.is_empty() && !is_rust_keyword(lhs) {
            let (rhs_s, rhs_e) = trim_rust_range(ctx.rf, eq + 1, expr_end);
            if is_plus_eq {
                check_rust_sinks(ctx, rhs_s, rhs_e);
                if let Some(t) = rust_expr_taint(ctx, rhs_s, rhs_e, None) {
                    merge_var_taint(&mut ctx.vars, lhs.to_string(), t);
                }
            } else {
                handle_rust_binding(ctx, &[lhs.to_string()], None, rhs_s, rhs_e);
            }
            return None;
        }
    }

    // Mutating `.push_str(arg)` / `.push(arg)` on a local variable
    if let Some((recv, arg_s, arg_e)) = rust_mutating_push(ctx.rf, ts, expr_end) {
        check_rust_sinks(ctx, arg_s, arg_e);
        if let Some(t) = rust_expr_taint(ctx, arg_s, arg_e, None) {
            merge_var_taint(&mut ctx.vars, recv, t);
        }
        return None;
    }

    // Warp filter closure: `warp::query...map(|q| ...)` or `.and_then(|q| ...)`
    check_rust_warp_closures(ctx, ts, expr_end);

    // Regular expression statement / tail expression
    check_rust_sinks(ctx, ts, expr_end);
    rust_expr_taint(ctx, ts, expr_end, None)
}

fn merge_var_taint(vars: &mut BTreeMap<String, Taint>, name: String, incoming: Taint) {
    if let Some(existing) = vars.get_mut(&name) {
        // Intersect safe_for so any unsanitized flow keeps the sink unsafe.
        existing.safe_for.retain(|k| incoming.safe_for.contains(k));
        if existing.source.starts_with("db query") && !incoming.source.starts_with("db query") {
            existing.source = incoming.source;
            existing.source_line = incoming.source_line;
        }
    } else {
        vars.insert(name, incoming);
    }
}

fn rust_mutating_push(
    rf: &RustFile<'_>,
    start: usize,
    end: usize,
) -> Option<(String, usize, usize)> {
    let s = &rf.cleaned[start..end];
    let trim = s.trim();
    for meth in [".push_str(", ".push("] {
        if let Some(pos) = trim.find(meth) {
            let recv = trim[..pos].trim();
            if recv.bytes().all(is_rust_ident_byte) && !recv.is_empty() && !is_rust_keyword(recv) {
                let abs_open = start + (s.find(meth)? + meth.len() - 1);
                if let Some(close) = rf.find_matching(abs_open, b'(', b')', end) {
                    return Some((recv.to_string(), abs_open + 1, close));
                }
            }
        }
    }
    None
}

fn find_top_level_keyword(rf: &RustFile<'_>, start: usize, end: usize, kw: &str) -> Option<usize> {
    let s = &rf.cleaned;
    let bytes = s.as_bytes();
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut i = start;
    while i < end {
        if let Some(le) = rf.literal_end_at(i) {
            i = le.min(end);
            continue;
        }
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            _ if paren == 0 && bracket == 0 && brace == 0 && is_rust_ident_start(bytes[i]) => {
                if let Some((w, next)) = read_rust_word(s, i, end) {
                    if w == kw {
                        return Some(i);
                    }
                    i = next;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn walk_rust_if(ctx: &mut RustFnCtx<'_>, start: usize, end: usize) -> Option<Taint> {
    let s = &ctx.rf.cleaned;
    let Some(ob) = find_top_level_byte(ctx.rf, start + 2, end, b'{') else {
        check_rust_sinks(ctx, start, end);
        return None;
    };
    let Some(cb) = ctx.rf.find_matching(ob, b'{', b'}', end) else {
        check_rust_sinks(ctx, start, end);
        return None;
    };

    let cond_str = s[start + 2..ob].trim();
    // `if let <pat> = <expr> { ... }`
    let is_if_let = cond_str.starts_with("let ") || cond_str.starts_with("let\t");
    if is_if_let {
        if let Some(eq_pos) = find_top_level_assign(ctx.rf, start + 2, ob) {
            let pat = s[start + 2..eq_pos]
                .trim()
                .strip_prefix("let")
                .unwrap_or("")
                .trim();
            let (expr_s, expr_e) = trim_rust_range(ctx.rf, eq_pos + 1, ob);
            check_rust_sinks(ctx, expr_s, expr_e);
            if let Some(t) = rust_expr_taint(ctx, expr_s, expr_e, None) {
                for id in extract_rust_pattern_idents(pat) {
                    ctx.vars.insert(id, t.clone());
                }
            }
        }
    } else {
        check_rust_sinks(ctx, start + 2, ob);
    }

    let then_rejects = rust_block_rejects(ctx.rf, ob + 1, cb);

    // Check path-traversal guard
    let prev_path_guarded = ctx.path_guarded;
    let mut guard_after_path: Option<Vec<String>> = None;
    let mut guard_in_then_path = false;
    if let Some((rejects_on_true, guarded_vars)) = check_rust_path_guard(ctx, cond_str) {
        if rejects_on_true && then_rejects {
            guard_after_path = Some(guarded_vars);
        } else if !rejects_on_true {
            guard_in_then_path = true;
        }
    }

    // Check SSRF allowlist/host guard
    let prev_ssrf_guarded = ctx.ssrf_guarded;
    let mut guard_after_ssrf = false;
    let mut guard_in_then_ssrf = false;
    if let Some(rejects_on_true) = check_rust_ssrf_guard(cond_str) {
        if rejects_on_true && then_rejects {
            guard_after_ssrf = true;
        } else if !rejects_on_true {
            guard_in_then_ssrf = true;
        }
    }

    if guard_in_then_path {
        ctx.path_guarded = true;
    }
    if guard_in_then_ssrf {
        ctx.ssrf_guarded = true;
    }
    let then_val = walk_rust_block(ctx, ob + 1, cb);
    ctx.path_guarded = prev_path_guarded;
    ctx.ssrf_guarded = prev_ssrf_guarded;

    // Handle optional `else { ... }` / `else if ...`
    let after_cb = skip_rust_ws(s.as_bytes(), cb + 1, end);
    let mut else_val = None;
    if let Some(("else", next)) = read_rust_word(s, after_cb, end) {
        let (es, ee) = trim_rust_range(ctx.rf, next, end);
        if es < ee {
            if s.as_bytes()[es] == b'{'
                && let Some(ecb) = ctx.rf.find_matching(es, b'{', b'}', ee)
            {
                else_val = walk_rust_block(ctx, es + 1, ecb);
            } else if s[es..ee].starts_with("if ") || s[es..ee].starts_with("if(") {
                else_val = walk_rust_if(ctx, es, ee);
            }
        }
    }

    // Apply post-guard sanitizations (when the `if` early-returns/rejects bad input)
    if let Some(guarded_vars) = guard_after_path {
        if guarded_vars.is_empty() {
            ctx.path_guarded = true;
        } else {
            for v in guarded_vars {
                if let Some(t) = ctx.vars.get_mut(&v) {
                    t.safe_for.insert("path");
                }
            }
        }
    }
    if guard_after_ssrf {
        ctx.ssrf_guarded = true;
    }

    combine_rust_taints([then_val, else_val].into_iter().flatten().collect(), None)
}

fn walk_rust_match(ctx: &mut RustFnCtx<'_>, start: usize, end: usize) -> Option<Taint> {
    let s = &ctx.rf.cleaned;
    let Some(ob) = find_top_level_byte(ctx.rf, start + 5, end, b'{') else {
        check_rust_sinks(ctx, start, end);
        return None;
    };
    let Some(cb) = ctx.rf.find_matching(ob, b'{', b'}', end) else {
        check_rust_sinks(ctx, start, end);
        return None;
    };
    let (scrut_s, scrut_e) = trim_rust_range(ctx.rf, start + 5, ob);
    check_rust_sinks(ctx, scrut_s, scrut_e);

    // Scrutinee taint propagates to match arm bindings ONLY when the scrutinee is NOT
    // itself a sink call (e.g., `match q.next { Some(url) => ... }` propagates, whereas
    // `match client.get(&q.url).send().await { Ok(resp) => ... }` does not taint `resp`).
    let scrut_taint = if is_rust_sink_call(&s[scrut_s..scrut_e]) {
        None
    } else {
        rust_expr_taint(ctx, scrut_s, scrut_e, None)
    };

    let arms = split_rust_match_arms(ctx.rf, ob + 1, cb);
    let mut arm_taints = Vec::new();
    for (pat_s, pat_e, body_s, body_e) in arms {
        let saved_vars = ctx.vars.clone();
        let pat = s[pat_s..pat_e].trim();
        let arm_pat_idents = extract_rust_pattern_idents(pat);
        if let Some(ref st) = scrut_taint {
            for id in &arm_pat_idents {
                ctx.vars.insert(id.clone(), st.clone());
            }
        }
        let (bs, be) = trim_rust_range(ctx.rf, body_s, body_e);
        if bs < be {
            let t = if s.as_bytes()[bs] == b'{' && s.as_bytes()[be - 1] == b'}' {
                walk_rust_block(ctx, bs + 1, be - 1)
            } else {
                walk_rust_stmt(ctx, bs, be)
            };
            if let Some(tv) = t {
                arm_taints.push(tv);
            }
        }
        // Remove arm-pattern bindings (restoring shadowed outer vars) while preserving
        // outer variable mutations (e.g., `buf.push_str(...)`) made inside the arm.
        for id in arm_pat_idents {
            if let Some(prev) = saved_vars.get(&id) {
                ctx.vars.insert(id, prev.clone());
            } else {
                ctx.vars.remove(&id);
            }
        }
    }

    combine_rust_taints(arm_taints, None)
}

fn split_rust_match_arms(
    rf: &RustFile<'_>,
    start: usize,
    end: usize,
) -> Vec<(usize, usize, usize, usize)> {
    let bytes = rf.cleaned.as_bytes();
    let mut arms = Vec::new();
    let mut i = skip_rust_ws(bytes, start, end);

    while i < end {
        let pat_start = i;
        let mut paren = 0usize;
        let mut bracket = 0usize;
        let mut brace = 0usize;
        let mut arrow = None;
        while i < end {
            if let Some(le) = rf.literal_end_at(i) {
                i = le.min(end);
                continue;
            }
            match bytes[i] {
                b'(' => paren += 1,
                b')' => paren = paren.saturating_sub(1),
                b'[' => bracket += 1,
                b']' => bracket = bracket.saturating_sub(1),
                b'{' => brace += 1,
                b'}' => brace = brace.saturating_sub(1),
                b'=' if paren == 0
                    && bracket == 0
                    && brace == 0
                    && bytes.get(i + 1) == Some(&b'>') =>
                {
                    arrow = Some(i);
                    break;
                }
                _ => {}
            }
            i += 1;
        }
        let Some(arrow_pos) = arrow else { break };
        let body_start = skip_rust_ws(bytes, arrow_pos + 2, end);
        if body_start >= end {
            break;
        }
        let body_end = if bytes[body_start] == b'{' {
            if let Some(cb) = rf.find_matching(body_start, b'{', b'}', end) {
                i = skip_rust_ws(bytes, cb + 1, end);
                if bytes.get(i) == Some(&b',') {
                    i = skip_rust_ws(bytes, i + 1, end);
                }
                cb + 1
            } else {
                break;
            }
        } else {
            let mut k = body_start;
            let mut p = 0usize;
            let mut br = 0usize;
            let mut bc = 0usize;
            while k < end {
                if let Some(le) = rf.literal_end_at(k) {
                    k = le.min(end);
                    continue;
                }
                match bytes[k] {
                    b'(' => p += 1,
                    b')' => p = p.saturating_sub(1),
                    b'[' => br += 1,
                    b']' => br = br.saturating_sub(1),
                    b'{' => bc += 1,
                    b'}' => bc = bc.saturating_sub(1),
                    b',' if p == 0 && br == 0 && bc == 0 => break,
                    _ => {}
                }
                k += 1;
            }
            i = if k < end && bytes[k] == b',' {
                skip_rust_ws(bytes, k + 1, end)
            } else {
                k
            };
            k
        };
        arms.push((pat_start, arrow_pos, body_start, body_end));
    }

    arms
}

fn handle_rust_binding(
    ctx: &mut RustFnCtx<'_>,
    bound: &[String],
    ty_opt: Option<&str>,
    rhs_s: usize,
    rhs_e: usize,
) {
    if rhs_s >= rhs_e {
        return;
    }
    let rhs = &ctx.rf.cleaned[rhs_s..rhs_e];
    let rhs_trim = rhs.trim();

    // Track `reqwest::Client`, `Command`, `OpenOptions`, and `.canonicalize()` bindings
    if rhs_trim.contains("reqwest::Client::")
        || rhs_trim.contains("reqwest::blocking::Client::")
        || (ctx.file_uses_reqwest && rhs_trim.contains("Client::builder("))
        || (ctx.file_uses_reqwest && rhs_trim.contains("Client::new("))
    {
        for id in bound {
            ctx.reqwest_clients.insert(id.clone());
        }
    }
    if rhs_trim.contains("Command::new(")
        && !rhs_trim.contains(".output(")
        && !rhs_trim.contains(".status(")
        && !rhs_trim.contains(".spawn(")
    {
        for id in bound {
            ctx.cmd_vars.insert(id.clone());
        }
    }
    if rhs_trim.contains("OpenOptions::new(") && !rhs_trim.contains(".open(") {
        for id in bound {
            ctx.open_options_vars.insert(id.clone());
        }
    }
    if rhs_trim.contains(".canonicalize(") {
        for id in bound {
            ctx.canonicalized.insert(id.clone());
        }
    } else {
        for id in bound {
            ctx.canonicalized.remove(id);
        }
    }

    // Explicit scalar numeric/bool type annotation clears taint
    if ty_opt.is_some_and(is_rust_scalar_numeric_or_bool_type) {
        check_rust_sinks(ctx, rhs_s, rhs_e);
        for id in bound {
            ctx.vars.remove(id);
        }
        return;
    }

    // Control-flow RHS: `match ... { ... }` or `if ... { ... } else { ... }`
    let rhs_taint = if rhs_trim.starts_with("match ") || rhs_trim.starts_with("match\t") {
        walk_rust_match(ctx, rhs_s, rhs_e)
    } else if rhs_trim.starts_with("if ")
        || rhs_trim.starts_with("if\t")
        || rhs_trim.starts_with("if(")
    {
        walk_rust_if(ctx, rhs_s, rhs_e)
    } else if rhs_trim.starts_with("({")
        || rhs_trim.starts_with("(||")
        || rhs_trim.starts_with("(move ||")
    {
        // IIFE closure `(|| { ... })()` (like `search.rs`)
        if let Some(ob) = ctx.rf.cleaned[rhs_s..rhs_e].find('{').map(|o| rhs_s + o)
            && let Some(cb) = ctx.rf.find_matching(ob, b'{', b'}', rhs_e)
        {
            walk_rust_block(ctx, ob + 1, cb)
        } else {
            check_rust_sinks(ctx, rhs_s, rhs_e);
            rust_expr_taint(ctx, rhs_s, rhs_e, None)
        }
    } else if rhs_trim.starts_with('{') && rhs_trim.ends_with('}') {
        walk_rust_block(ctx, rhs_s + 1, rhs_e - 1)
    } else {
        check_rust_sinks(ctx, rhs_s, rhs_e);
        check_rust_warp_closures(ctx, rhs_s, rhs_e);

        // Stored XSS source: DB multi-row reads inside an HTML-returning handler
        if ctx.returns_html
            && (rhs_trim.contains(".query_map(")
                || rhs_trim.contains(".fetch_all(")
                || rhs_trim.contains(".fetch_one("))
        {
            let mut safe_for = BTreeSet::new();
            safe_for.extend(["sqli", "command", "path", "ssrf"]);
            Some(Taint {
                source: "db query rows".to_string(),
                source_line: ctx.rf.line_of(rhs_s),
                safe_for,
            })
        } else if is_rust_sink_call(rhs_trim) {
            None
        } else {
            rust_expr_taint(ctx, rhs_s, rhs_e, None)
        }
    };

    for id in bound {
        if let Some(t) = rhs_taint.clone() {
            ctx.vars.insert(id.clone(), t);
        } else {
            ctx.vars.remove(id);
        }
    }
}

fn is_rust_sink_call(expr: &str) -> bool {
    expr.contains("Command::new(")
        || expr.contains("fs::read(")
        || expr.contains("fs::read_to_string(")
        || expr.contains("fs::write(")
        || expr.contains("File::open(")
        || expr.contains("File::create(")
        || expr.contains("reqwest::get(")
        || expr.contains(".send().await")
        || expr.contains(".query_row(")
        || expr.contains(".execute(")
        || expr.contains(".execute_batch(")
        || expr.contains(".prepare(")
}

fn check_rust_warp_closures(ctx: &mut RustFnCtx<'_>, start: usize, end: usize) {
    let slice = &ctx.rf.cleaned[start..end];
    let has_warp = slice.contains("warp::query")
        || slice.contains("warp::path::param")
        || slice.contains("warp::body::form")
        || slice.contains("warp::body::json");
    if !has_warp {
        return;
    }
    for meth in [".map(", ".and_then("] {
        let mut search = start;
        while let Some(rel) = ctx.rf.cleaned[search..end].find(meth) {
            let open = search + rel + meth.len() - 1;
            let Some(close) = ctx.rf.find_matching(open, b'(', b')', end) else {
                break;
            };
            let inner = ctx.rf.cleaned[open + 1..close].trim();
            let inner_s = skip_rust_ws(ctx.rf.cleaned.as_bytes(), open + 1, close);
            let after_move = inner
                .strip_prefix("move")
                .map(str::trim_start)
                .unwrap_or(inner);
            if after_move.starts_with('|')
                && let Some(pipe1) = ctx.rf.cleaned[inner_s..close]
                    .find('|')
                    .map(|o| inner_s + o)
                && let Some(pipe2) = ctx.rf.cleaned[pipe1 + 1..close]
                    .find('|')
                    .map(|o| pipe1 + 1 + o)
            {
                let saved = ctx.vars.clone();
                let params = &ctx.rf.cleaned[pipe1 + 1..pipe2];
                for raw_p in split_rust_top_level_str(params, b',') {
                    let pat = split_rust_param_colon(raw_p).map_or(raw_p.trim(), |(p, _)| p);
                    for id in extract_rust_pattern_idents(pat) {
                        ctx.vars.insert(
                            id.clone(),
                            Taint {
                                source: format!("warp filter `{id}`"),
                                source_line: ctx.rf.line_of(pipe1),
                                safe_for: BTreeSet::new(),
                            },
                        );
                    }
                }
                let (bs, be) = trim_rust_range(ctx.rf, pipe2 + 1, close);
                if bs < be {
                    if ctx.rf.cleaned.as_bytes()[bs] == b'{'
                        && ctx.rf.cleaned.as_bytes()[be - 1] == b'}'
                    {
                        walk_rust_block(ctx, bs + 1, be - 1);
                    } else {
                        walk_rust_stmt(ctx, bs, be);
                    }
                }
                ctx.vars = saved;
            }
            search = close + 1;
        }
    }
}

fn is_static_rust_string_expr(rf: &RustFile<'_>, start: usize, end: usize) -> bool {
    let (mut ts, mut te) = trim_rust_range(rf, start, end);
    if ts >= te {
        return false;
    }
    let bytes = rf.cleaned.as_bytes();
    while ts < te && bytes[ts] == b'&' {
        ts = skip_rust_ws(bytes, ts + 1, te);
    }
    // Strip trailing `.as_str()` / `.to_string()` / `.to_owned()` / `.into()`
    let slice = &rf.cleaned[ts..te];
    for suffix in [".as_str()", ".to_string()", ".to_owned()", ".into()"] {
        if slice.ends_with(suffix) {
            te -= suffix.len();
            let (ns, ne) = trim_rust_range(rf, ts, te);
            ts = ns;
            te = ne;
            break;
        }
    }
    rf.string_literal_at(ts)
        .is_some_and(|(s, e, _)| s == ts && e == te)
}

fn extract_rust_str_content(lit: &str) -> Option<String> {
    let t = lit.trim();
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        return Some(t[1..t.len() - 1].to_string());
    }
    if let Some(rest) = t.strip_prefix('r') {
        let hashes = rest.bytes().take_while(|&b| b == b'#').count();
        let after = &rest[hashes..];
        if after.starts_with('"') && after.len() >= 2 + hashes {
            let end_pat_len = 1 + hashes;
            if after[1..].ends_with(&format!("\"{}", "#".repeat(hashes))) {
                return Some(after[1..after.len() - end_pat_len].to_string());
            }
        }
    }
    None
}

/// Extract inline format capture variable names (`{var}`, `{var:?}`, `{var:.2}`) from a Rust format template.
fn extract_format_capture_idents(template: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '{' {
            if chars.peek() == Some(&'{') {
                chars.next();
                continue;
            }
            let mut inner = String::new();
            for ch in chars.by_ref() {
                if ch == '}' {
                    break;
                }
                inner.push(ch);
            }
            let name = inner.split(':').next().unwrap_or("").trim();
            if !name.is_empty()
                && is_rust_ident_start(name.as_bytes()[0])
                && name.bytes().all(is_rust_ident_byte)
            {
                out.push(name.to_string());
            }
        } else if c == '}' && chars.peek() == Some(&'}') {
            chars.next();
        }
    }
    out
}

fn combine_rust_taints(taints: Vec<Taint>, target_sink: Option<&'static str>) -> Option<Taint> {
    let filtered: Vec<Taint> = taints
        .into_iter()
        .filter(|t| target_sink.is_none_or(|sk| !t.safe_for.contains(sk)))
        .collect();
    if filtered.is_empty() {
        return None;
    }
    // Prefer direct HTTP sources over DB-row stored XSS sources when multiple flow together.
    let primary = filtered
        .iter()
        .find(|t| !t.source.starts_with("db query"))
        .unwrap_or(&filtered[0]);
    let mut safe_for = filtered[0].safe_for.clone();
    for t in &filtered[1..] {
        safe_for.retain(|k| t.safe_for.contains(k));
    }
    Some(Taint {
        source: primary.source.clone(),
        source_line: primary.source_line,
        safe_for,
    })
}

fn is_rust_xss_sanitizer_name(name: &str) -> bool {
    let tail = name.rsplit("::").next().unwrap_or(name);
    let lower = tail.to_ascii_lowercase();
    name.contains("html_escape::encode_")
        || name.contains("ammonia::clean")
        || name.contains("v_htmlescape::escape")
        || name.contains("htmlescape::encode_")
        || name.contains("tera::escape_html")
        || matches!(
            lower.as_str(),
            "html_escape"
                | "escape_html"
                | "encode_html"
                | "escape_text"
                | "encode_text"
                | "encode_safe"
                | "encode_double_quoted_attribute"
                | "encode_single_quoted_attribute"
                | "encode_quoted_attribute"
                | "encode_unquoted_attribute"
                | "esc_html"
        )
}

fn is_rust_numeric_conversion_expr(expr: &str) -> bool {
    let t = expr.trim();
    if [
        ".len()",
        ".is_empty()",
        ".count()",
        ".as_u16()",
        ".as_u32()",
        ".as_u64()",
        ".as_i64()",
        ".as_usize()",
    ]
    .iter()
    .any(|suf| t.ends_with(suf))
    {
        return true;
    }
    for num_ty in [
        "i8", "i16", "i32", "i64", "i128", "isize", "u8", "u16", "u32", "u64", "u128", "usize",
        "f32", "f64", "bool",
    ] {
        if t.contains(&format!(".parse::<{num_ty}>()"))
            || t.starts_with(&format!("{num_ty}::from("))
        {
            return true;
        }
    }
    false
}

fn rust_expr_taint(
    ctx: &RustFnCtx<'_>,
    start: usize,
    end: usize,
    target_sink: Option<&'static str>,
) -> Option<Taint> {
    let (mut ts, mut te) = trim_rust_range(ctx.rf, start, end);
    if ts >= te {
        return None;
    }
    let s = &ctx.rf.cleaned;
    let bytes = s.as_bytes();

    // Strip leading `&`, `&mut `, `*` and outer balanced `(...)`
    loop {
        if ts < te && bytes[ts] == b'&' {
            ts = skip_rust_ws(bytes, ts + 1, te);
            if s[ts..te].starts_with("mut ") {
                ts = skip_rust_ws(bytes, ts + 4, te);
            }
            continue;
        }
        if ts < te && bytes[ts] == b'*' {
            ts = skip_rust_ws(bytes, ts + 1, te);
            continue;
        }
        if ts < te && bytes[ts] == b'(' && ctx.rf.find_matching(ts, b'(', b')', te) == Some(te - 1)
        {
            let (ns, ne) = trim_rust_range(ctx.rf, ts + 1, te - 1);
            ts = ns;
            te = ne;
            continue;
        }
        break;
    }
    if ts >= te || is_static_rust_string_expr(ctx.rf, ts, te) {
        return None;
    }

    let expr = &s[ts..te];
    if is_rust_numeric_conversion_expr(expr) {
        return None;
    }

    // Check if the expression is a `format!(...)` macro call (optionally with trailing `.as_str()` etc.)
    if expr.starts_with("format!")
        && let Some(open_rel) = expr.find('(')
    {
        let open = ts + open_rel;
        if let Some(close) = ctx.rf.find_matching(open, b'(', b')', te) {
            let tail = s[close + 1..te].trim();
            let is_whole = tail.is_empty() || tail.starts_with('.') || tail == "?";
            if is_whole {
                return rust_format_taint(ctx, open + 1, close, target_sink);
            }
        }
    }

    // Check if expression is an auto-escaped template macro/render (`maud::html!`, `askama` `.render()`)
    if (expr.starts_with("html!")
        || expr.starts_with("maud::html!")
        || (ctx.file_uses_askama && expr.contains(".render(")))
        && target_sink == Some("xss")
    {
        return None;
    }

    // Check if the entire expression is a call to an XSS sanitizer (`html_escape(...)`, `ammonia::clean(...)`, etc.)
    if let Some(open_rel) = expr.find('(') {
        let head = expr[..open_rel].trim();
        let open = ts + open_rel;
        if head.bytes().all(|b| is_rust_ident_byte(b) || b == b':')
            && !head.is_empty()
            && let Some(close) = ctx.rf.find_matching(open, b'(', b')', te)
        {
            let tail = s[close + 1..te].trim();
            let simple_tail = tail.is_empty()
                || tail.split('.').skip(1).all(|seg| {
                    !seg.contains('(') || seg.ends_with("()") || seg.starts_with("unwrap")
                });
            if simple_tail && is_rust_xss_sanitizer_name(head) {
                if target_sink == Some("xss") {
                    return None;
                }
                let mut t = rust_expr_taint(ctx, open + 1, close, target_sink)?;
                t.safe_for.insert("xss");
                return Some(t);
            }
            // General function call like `super::layout("Search", &body)` or `Html(...)`:
            // recurse on arguments so mixed sanitized/unsanitized `format!` args are resolved cleanly.
            if simple_tail && !head.ends_with("Path::new") && !head.ends_with("PathBuf::from") {
                let args = split_rust_top_level(ctx.rf, open + 1, close, b',');
                let mut found = Vec::new();
                for (as_, ae) in args {
                    if let Some(t) = rust_expr_taint(ctx, as_, ae, target_sink) {
                        found.push(t);
                    }
                }
                return combine_rust_taints(found, target_sink);
            }
        }
    }

    // Fixed collection lookup `MAP.get(&k)` / `MAP[&k]` where `MAP` is NOT tainted
    if let Some(recv) = rust_collection_lookup_receiver(expr)
        && !ctx.vars.contains_key(recv)
    {
        return None;
    }

    // Path basename sanitizer: `Path::new(x).file_name()` / `PathBuf::from(x).file_name()`
    let has_path_file_name = (expr.contains("Path::new(") || expr.contains("PathBuf::from("))
        && expr.contains(".file_name()");

    // Collect taints from identifiers (and any nested `format!(...)` calls) in this expression.
    let mut found = Vec::new();
    let mut format_spans: Vec<(usize, usize)> = Vec::new();
    let mut scan = ts;
    while let Some(rel) = s[scan..te].find("format!") {
        let abs = scan + rel;
        if ctx.rf.literal_end_at(abs).is_some() {
            scan = abs + 7;
            continue;
        }
        if let Some(open_rel) = s[abs + 7..te].find('(') {
            let open = abs + 7 + open_rel;
            if let Some(close) = ctx.rf.find_matching(open, b'(', b')', te) {
                if let Some(t) = rust_format_taint(ctx, open + 1, close, target_sink) {
                    found.push(t);
                }
                format_spans.push((abs, close + 1));
                scan = close + 1;
                continue;
            }
        }
        scan = abs + 7;
    }

    // Check remaining identifier references outside literals and outside already-processed `format!` spans.
    let mut i = ts;
    while i < te {
        if let Some(le) = ctx.rf.literal_end_at(i) {
            i = le.min(te);
            continue;
        }
        if let Some(&(_, fe)) = format_spans.iter().find(|&&(fs, fe)| i >= fs && i < fe) {
            i = fe;
            continue;
        }
        if is_rust_ident_start(bytes[i]) {
            let preceded_by_dot = i > ts && bytes[i - 1] == b'.';
            let preceded_by_colon = i >= ts + 2 && bytes[i - 1] == b':' && bytes[i - 2] == b':';
            if let Some((word, next)) = read_rust_word(s, i, te) {
                // Check full `a::b::c(...)` path calls for XSS sanitizers inside compound expressions
                let mut path_end = next;
                while path_end + 2 < te && bytes[path_end] == b':' && bytes[path_end + 1] == b':' {
                    if let Some((_, seg_end)) = read_rust_word(s, path_end + 2, te) {
                        path_end = seg_end;
                    } else {
                        break;
                    }
                }
                let path_str = &s[i..path_end];
                let path_ws = skip_rust_ws(bytes, path_end, te);
                if !preceded_by_dot
                    && !preceded_by_colon
                    && bytes.get(path_ws) == Some(&b'(')
                    && is_rust_xss_sanitizer_name(path_str)
                    && let Some(close) = ctx.rf.find_matching(path_ws, b'(', b')', te)
                {
                    if target_sink != Some("xss")
                        && let Some(mut t) = rust_expr_taint(ctx, path_ws + 1, close, target_sink)
                    {
                        t.safe_for.insert("xss");
                        found.push(t);
                    }
                    i = close + 1;
                    continue;
                }
                let next_ws = skip_rust_ws(bytes, next, te);
                let is_call = bytes.get(next_ws) == Some(&b'(');
                if !preceded_by_dot
                    && !preceded_by_colon
                    && !is_call
                    && let Some(mut t) = ctx.vars.get(word).cloned()
                {
                    if has_path_file_name {
                        t.safe_for.insert("path");
                    }
                    found.push(t);
                }
                i = next;
                continue;
            }
        }
        i += 1;
    }

    combine_rust_taints(found, target_sink)
}

fn rust_format_taint(
    ctx: &RustFnCtx<'_>,
    args_start: usize,
    args_end: usize,
    target_sink: Option<&'static str>,
) -> Option<Taint> {
    let args = split_rust_top_level(ctx.rf, args_start, args_end, b',');
    if args.is_empty() {
        return None;
    }
    let mut found = Vec::new();
    let mut named_keys = BTreeSet::new();

    for &(as_, ae) in &args[1..] {
        let (ts, te) = trim_rust_range(ctx.rf, as_, ae);
        if ts >= te {
            continue;
        }
        // Check named argument `key = expr`
        let (val_s, val_e) = if let Some(eq) = find_top_level_assign(ctx.rf, ts, te) {
            let key = ctx.rf.cleaned[ts..eq].trim();
            if key.bytes().all(is_rust_ident_byte) && !key.is_empty() {
                named_keys.insert(key.to_string());
                (eq + 1, te)
            } else {
                (ts, te)
            }
        } else {
            (ts, te)
        };
        if let Some(t) = rust_expr_taint(ctx, val_s, val_e, target_sink) {
            found.push(t);
        }
    }

    // Inspect inline `{var}` captures in template string `args[0]`
    let (t0s, t0e) = trim_rust_range(ctx.rf, args[0].0, args[0].1);
    if let Some(tmpl) = extract_rust_str_content(&ctx.rf.cleaned[t0s..t0e]) {
        for cap in extract_format_capture_idents(&tmpl) {
            if !named_keys.contains(&cap)
                && let Some(t) = ctx.vars.get(&cap)
            {
                found.push(t.clone());
            }
        }
    }

    combine_rust_taints(found, target_sink)
}

fn rust_collection_lookup_receiver(expr: &str) -> Option<&str> {
    let t = expr.trim();
    if let Some(pos) = t.find(".get(") {
        let recv = t[..pos].trim();
        if recv.bytes().all(is_rust_ident_byte)
            && !recv.is_empty()
            && !matches!(recv, "client" | "http" | "http_client" | "reqwest")
        {
            return Some(recv);
        }
    }
    if let Some(pos) = t.find('[') {
        let recv = t[..pos].trim();
        if recv.bytes().all(is_rust_ident_byte) && !recv.is_empty() {
            return Some(recv);
        }
    }
    None
}

fn check_rust_sinks(ctx: &mut RustFnCtx<'_>, start: usize, end: usize) {
    if start >= end {
        return;
    }
    check_rust_sqli_sinks(ctx, start, end);
    check_rust_cmdi_sinks(ctx, start, end);
    check_rust_path_sinks(ctx, start, end);
    check_rust_ssrf_sinks(ctx, start, end);
    check_rust_xss_sinks(ctx, start, end);
}

fn find_rust_calls(
    rf: &RustFile<'_>,
    start: usize,
    end: usize,
    needle: &str,
) -> Vec<(usize, usize, usize)> {
    let s = &rf.cleaned;
    let bytes = s.as_bytes();
    let nb = needle.as_bytes();
    let mut out = Vec::new();
    let mut i = start;
    while i + nb.len() <= end {
        if let Some(le) = rf.literal_end_at(i) {
            i = le.min(end);
            continue;
        }
        if &bytes[i..i + nb.len()] == nb {
            // Word boundary check when needle starts with an identifier char
            let left_ok = !is_rust_ident_byte(nb[0]) || i == 0 || !is_rust_ident_byte(bytes[i - 1]);
            if left_ok {
                let open = i + nb.len() - 1;
                if let Some(close) = rf.find_matching(open, b'(', b')', end) {
                    out.push((i, open, close));
                }
            }
        }
        i += 1;
    }
    out
}

fn check_rust_sqli_sinks(ctx: &mut RustFnCtx<'_>, start: usize, end: usize) {
    const SQL_CALLS: &[&str] = &[
        ".execute(",
        ".execute_batch(",
        ".query_row(",
        ".query_row_and_then(",
        ".prepare(",
        ".prepare_cached(",
        "sqlx::query(",
        "sqlx::query_as(",
        "sqlx::query_scalar(",
        "sql_query(",
    ];
    for &needle in SQL_CALLS {
        for (pos, open, close) in find_rust_calls(ctx.rf, start, end, needle) {
            let args = split_rust_top_level(ctx.rf, open + 1, close, b',');
            let Some(&(arg0_s, arg0_e)) = args.first() else {
                continue;
            };
            // Static SQL string literals (parameterized queries with `?1`, `$1`, `params![...]`) are safe.
            if is_static_rust_string_expr(ctx.rf, arg0_s, arg0_e) {
                continue;
            }
            if let Some(t) = rust_expr_taint(ctx, arg0_s, arg0_e, Some("sqli")) {
                let line = ctx.rf.line_of(pos);
                let arg_text = ctx.rf.cleaned[arg0_s..arg0_e]
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                let cname = needle.trim_start_matches('.').trim_end_matches('(');
                ctx.emit("sqli", line, &t, format!("sqli:{cname}({arg_text})"));
            }
        }
    }
}

fn check_rust_cmdi_sinks(ctx: &mut RustFnCtx<'_>, start: usize, end: usize) {
    // 1. `Command::new(prog)...arg(x)...args(y)`
    for (pos, open, close) in find_rust_calls(ctx.rf, start, end, "Command::new(") {
        let line = ctx.rf.line_of(pos);
        // Check program argument
        if let Some(t) = rust_expr_taint(ctx, open + 1, close, Some("command")) {
            let arg_text = ctx.rf.cleaned[open + 1..close]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            ctx.emit(
                "command",
                line,
                &t,
                format!("command:Command::new({arg_text})"),
            );
            continue;
        }
        // Check chained `.arg(...)` / `.args(...)` following `Command::new(...)`
        for meth in [".arg(", ".args("] {
            for (_mpos, mopen, mclose) in find_rust_calls(ctx.rf, close + 1, end, meth) {
                if let Some(t) = rust_expr_taint(ctx, mopen + 1, mclose, Some("command")) {
                    let arg_text = ctx.rf.cleaned[mopen + 1..mclose]
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ");
                    let mname = meth.trim_start_matches('.').trim_end_matches('(');
                    ctx.emit(
                        "command",
                        line,
                        &t,
                        format!("command:Command::{mname}({arg_text})"),
                    );
                    break;
                }
            }
        }
    }

    // 2. Separate-statement `cmd_var.arg(...)` / `cmd_var.args(...)` (including chained `.arg("-c").arg(&input)`)
    let cmd_vars: Vec<String> = ctx.cmd_vars.iter().cloned().collect();
    let stmt_slice = &ctx.rf.cleaned[start..end];
    for var in cmd_vars {
        let prefix = format!("{var}.");
        if let Some(rel) = stmt_slice.find(&prefix) {
            let abs = start + rel;
            let left_ok = abs == 0 || !is_rust_ident_byte(ctx.rf.cleaned.as_bytes()[abs - 1]);
            if left_ok {
                for meth in [".arg(", ".args("] {
                    for (pos, open, close) in find_rust_calls(ctx.rf, abs + var.len(), end, meth) {
                        if let Some(t) = rust_expr_taint(ctx, open + 1, close, Some("command")) {
                            let line = ctx.rf.line_of(pos);
                            let arg_text = ctx.rf.cleaned[open + 1..close]
                                .split_whitespace()
                                .collect::<Vec<_>>()
                                .join(" ");
                            let mname = meth.trim_start_matches('.').trim_end_matches('(');
                            ctx.emit(
                                "command",
                                line,
                                &t,
                                format!("command:Command::{mname}({arg_text})"),
                            );
                        }
                    }
                }
            }
        }
    }
}

fn check_rust_path_sinks(ctx: &mut RustFnCtx<'_>, start: usize, end: usize) {
    if ctx.path_guarded {
        return;
    }
    const PATH_CALLS: &[&str] = &[
        "fs::read(",
        "fs::read_to_string(",
        "fs::write(",
        "fs::remove_file(",
        "fs::remove_dir_all(",
        "fs::copy(",
        "fs::rename(",
        "fs::metadata(",
        "File::open(",
        "File::create(",
    ];
    for &needle in PATH_CALLS {
        for (pos, open, close) in find_rust_calls(ctx.rf, start, end, needle) {
            let args = split_rust_top_level(ctx.rf, open + 1, close, b',');
            let check_count = if needle == "fs::copy(" || needle == "fs::rename(" {
                args.len().min(2)
            } else {
                args.len().min(1)
            };
            for &(as_, ae) in &args[..check_count] {
                if is_static_rust_string_expr(ctx.rf, as_, ae) {
                    continue;
                }
                if let Some(t) = rust_expr_taint(ctx, as_, ae, Some("path")) {
                    let line = ctx.rf.line_of(pos);
                    let arg_text = ctx.rf.cleaned[as_..ae]
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ");
                    let cname = needle.trim_end_matches('(');
                    ctx.emit("path", line, &t, format!("path:{cname}({arg_text})"));
                }
            }
        }
    }

    // `OpenOptions::new()...open(path)`
    for (pos, _open, close) in find_rust_calls(ctx.rf, start, end, "OpenOptions::new(") {
        for (_opos, oopen, oclose) in find_rust_calls(ctx.rf, close + 1, end, ".open(") {
            if let Some(t) = rust_expr_taint(ctx, oopen + 1, oclose, Some("path")) {
                let line = ctx.rf.line_of(pos);
                let arg_text = ctx.rf.cleaned[oopen + 1..oclose]
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                ctx.emit(
                    "path",
                    line,
                    &t,
                    format!("path:OpenOptions::open({arg_text})"),
                );
            }
        }
    }

    // Bound `OpenOptions` variable: `opts.open(path)`
    let oo_vars: Vec<String> = ctx.open_options_vars.iter().cloned().collect();
    for var in oo_vars {
        let needle = format!("{var}.open(");
        for (pos, open, close) in find_rust_calls(ctx.rf, start, end, &needle) {
            if let Some(t) = rust_expr_taint(ctx, open + 1, close, Some("path")) {
                let line = ctx.rf.line_of(pos);
                let arg_text = ctx.rf.cleaned[open + 1..close]
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                ctx.emit(
                    "path",
                    line,
                    &t,
                    format!("path:OpenOptions::open({arg_text})"),
                );
            }
        }
    }
}

fn check_rust_ssrf_sinks(ctx: &mut RustFnCtx<'_>, start: usize, end: usize) {
    if ctx.ssrf_guarded {
        return;
    }
    // 1. Direct `reqwest::get(url)` / `reqwest::blocking::get(url)`
    for needle in ["reqwest::get(", "reqwest::blocking::get("] {
        for (pos, open, close) in find_rust_calls(ctx.rf, start, end, needle) {
            if is_static_rust_string_expr(ctx.rf, open + 1, close) {
                continue;
            }
            if let Some(t) = rust_expr_taint(ctx, open + 1, close, Some("ssrf")) {
                let line = ctx.rf.line_of(pos);
                let arg_text = ctx.rf.cleaned[open + 1..close]
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                ctx.emit("ssrf", line, &t, format!("ssrf:reqwest::get({arg_text})"));
            }
        }
    }

    // 2. Method calls `.get(url)`, `.post(url)`, `.put(url)`, `.delete(url)`, `.patch(url)`, `.head(url)`, `.request(method, url)`
    const HTTP_METHODS: &[(&str, usize)] = &[
        (".get(", 0),
        (".post(", 0),
        (".put(", 0),
        (".delete(", 0),
        (".patch(", 0),
        (".head(", 0),
        (".request(", 1),
    ];
    let slice = &ctx.rf.cleaned[start..end];
    let has_reqwest_client_expr =
        slice.contains("reqwest::Client::") || slice.contains("reqwest::blocking::Client::");
    for &(meth, url_idx) in HTTP_METHODS {
        for (pos, open, close) in find_rust_calls(ctx.rf, start, end, meth) {
            // Verify receiver is a reqwest client (to avoid false positives on `headers.get(...)`, `map.get(...)`, `r.get(...)`).
            let before = ctx.rf.cleaned[start..pos].trim_end();
            let recv_ident = before
                .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .next()
                .unwrap_or("");
            let after_tail = &ctx.rf.cleaned[close + 1..end];
            let is_known_client = ctx.reqwest_clients.contains(recv_ident);
            let is_chained_send = ctx.file_uses_reqwest
                && after_tail.contains(".send(")
                && !ctx.vars.contains_key(recv_ident);
            if !is_known_client && !has_reqwest_client_expr && !is_chained_send {
                continue;
            }
            let args = split_rust_top_level(ctx.rf, open + 1, close, b',');
            let Some(&(url_s, url_e)) = args.get(url_idx) else {
                continue;
            };
            if is_static_rust_string_expr(ctx.rf, url_s, url_e) {
                continue;
            }
            if let Some(t) = rust_expr_taint(ctx, url_s, url_e, Some("ssrf")) {
                let line = ctx.rf.line_of(pos);
                let arg_text = ctx.rf.cleaned[url_s..url_e]
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                let mname = meth.trim_start_matches('.').trim_end_matches('(');
                ctx.emit(
                    "ssrf",
                    line,
                    &t,
                    format!("ssrf:reqwest::{mname}({arg_text})"),
                );
            }
        }
    }
}

fn check_rust_xss_sinks(ctx: &mut RustFnCtx<'_>, start: usize, end: usize) {
    // 1. Axum `Html(...)` / `axum::response::Html(...)`, Rocket `RawHtml(...)`, Warp `warp::reply::html(...)`
    for needle in ["Html(", "RawHtml(", "warp::reply::html("] {
        for (pos, open, close) in find_rust_calls(ctx.rf, start, end, needle) {
            if is_static_rust_string_expr(ctx.rf, open + 1, close) {
                continue;
            }
            if let Some(t) = rust_expr_taint(ctx, open + 1, close, Some("xss")) {
                let line = ctx.rf.line_of(pos);
                let arg_text = ctx.rf.cleaned[open + 1..close]
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                let cname = needle.trim_end_matches('(');
                ctx.emit("xss", line, &t, format!("xss:{cname}({arg_text})"));
            }
        }
    }

    // 2. Actix-web `HttpResponse::Ok().content_type("text/html").body(...)`
    let slice = &ctx.rf.cleaned[start..end];
    if slice.contains("HttpResponse::")
        && (slice.contains("text/html") || slice.contains("ContentType::html"))
    {
        for (pos, open, close) in find_rust_calls(ctx.rf, start, end, ".body(") {
            if is_static_rust_string_expr(ctx.rf, open + 1, close) {
                continue;
            }
            if let Some(t) = rust_expr_taint(ctx, open + 1, close, Some("xss")) {
                let line = ctx.rf.line_of(pos);
                let arg_text = ctx.rf.cleaned[open + 1..close]
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                ctx.emit(
                    "xss",
                    line,
                    &t,
                    format!("xss:HttpResponse::body({arg_text})"),
                );
            }
        }
    }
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
        let reg_var = "const { exec } = require('child_process');
const CREDENTIALS_REGEXP = /^Basic +(.+)$/;
app.get('/x', (req, res) => {
  const h = req.headers.get('Authorization');
  CREDENTIALS_REGEXP.exec(h);
});
";
        assert!(
            analyze("a.ts", reg_var).is_empty(),
            "{:?}",
            analyze("a.ts", reg_var)
        );
        let no_cp = "const RE = /^Basic +(.+)$/;
export const auth = (req) => RE.exec(req.headers.get('Authorization') || '');
";
        assert!(
            analyze("a.ts", no_cp).is_empty(),
            "{:?}",
            analyze("a.ts", no_cp)
        );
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

    #[test]
    fn prunes_dead_constant_branches_and_ternary() {
        let safe_code = r#"
class S {
    void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String param = request.getParameter("q");
        if (param == null) param = "";
        int num = 86;
        String bar;
        if ((7 * 42) - num > 200) bar = "safe_const";
        else bar = param;
        Runtime r = Runtime.getRuntime();
        r.exec("echo " + bar);
    }
}
"#;
        assert!(
            ids("Safe.java", safe_code).is_empty(),
            "dead else branch should not taint bar"
        );

        let vuln_code = r#"
class V {
    void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String param = request.getParameter("q");
        if (param == null) param = "";
        int num = 106;
        String bar = (7 * 42) - num > 200 ? "safe" : param;
        Runtime r = Runtime.getRuntime();
        r.exec("echo " + bar);
    }
}
"#;
        // (7 * 42) - 106 == 188 <= 200 -> false branch (`param`) is live!
        assert!(
            ids("Vuln.java", vuln_code).contains(&"taint.java.command-injection".to_string()),
            "false ternary branch should propagate taint"
        );

        let vuln_live = r#"
class V2 {
    void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String param = request.getParameter("q");
        if (param == null) param = "";
        int num = 106;
        String bar = (7 * 18) + num < 200 ? "safe" : param;
        Runtime r = Runtime.getRuntime();
        r.exec("echo " + bar);
    }
}
"#;
        assert!(
            ids("Vuln2.java", vuln_live).contains(&"taint.java.command-injection".to_string()),
            "live ternary branch should propagate taint"
        );
    }

    #[test]
    fn tracks_index_sensitive_list_and_key_sensitive_map() {
        let code = r#"
class Coll {
    void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String param = request.getParameter("q");
        java.util.List<String> list = new java.util.ArrayList<String>();
        list.add("safe");
        list.add(param);
        list.add("moresafe");
        list.remove(0);
        String safeItem = list.get(1);
        response.getWriter().println(safeItem);

        java.util.HashMap<String, Object> m = new java.util.HashMap<String, Object>();
        m.put("a", "const");
        m.put("b", param);
        String safeVal = (String) m.get("a");
        response.getWriter().println(safeVal);
    }
}
"#;
        assert!(
            ids("Coll.java", code).is_empty(),
            "safe list index and safe map key must not trigger XSS"
        );
    }

    #[test]
    fn summarizes_intra_file_helper_return_values() {
        let code = r#"
class HelperFlow {
    void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String param = request.getParameter("q");
        String bar = new Inner().sanitize(request, param);
        java.sql.Statement st = db.createStatement();
        st.executeUpdate("SELECT * FROM t WHERE x='" + bar + "'");
    }
    private class Inner {
        public String sanitize(HttpServletRequest request, String param) {
            int n = 86;
            String out;
            if ((7 * 42) - n > 200) out = "const";
            else out = param;
            return out;
        }
    }
}
"#;
        assert!(
            ids("HelperFlow.java", code).is_empty(),
            "helper returning constant must not taint caller"
        );
    }

    #[test]
    fn tracks_spring_mvc_annotated_parameter_taint_sources() {
        let vuln = r#"
import org.springframework.web.bind.annotation.*;

@RestController
public class PingController {
    @GetMapping("/ping")
    public void runTool(@RequestParam(value = "host", defaultValue = "localhost") String host) throws Exception {
        Runtime.getRuntime().exec("sh -c ping " + host);
    }

    @GetMapping("/user/{id}")
    public void getUser(@PathVariable String id, java.sql.Connection conn) throws Exception {
        java.sql.Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM users WHERE id = '" + id + "'");
    }
}
"#;
        let found = ids("PingController.java", vuln);
        assert!(
            found.contains(&"taint.java.command-injection".to_string()),
            "@RequestParam should taint command sink, got {found:?}"
        );
        assert!(
            found.contains(&"taint.java.sqli".to_string()),
            "@PathVariable should taint SQL sink, got {found:?}"
        );

        let safe = r#"
import org.springframework.web.bind.annotation.*;

@RestController
public class SafePingController {
    @GetMapping("/user/{id}")
    public void getUser(@PathVariable String id, java.sql.Connection conn, String internalTag) throws Exception {
        java.sql.PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
        ps.setString(1, id);
        ps.executeQuery();
        java.sql.Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM tags WHERE name = '" + internalTag + "'");
    }
}
"#;
        let safe_found = ids("SafePingController.java", safe);
        assert!(
            safe_found.is_empty(),
            "PreparedStatement and unannotated internal parameter must be safe, got {safe_found:?}"
        );
    }

    #[test]
    fn ignores_tainted_variable_names_inside_java_string_literals() {
        let safe_literal = r#"
public class Demo extends HttpServlet {
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String input = req.getParameter("q");
        if (input == null) {
            resp.getWriter().println("This input source is missing.");
            return;
        }
    }
}
"#;
        assert!(
            !ids("Demo.java", safe_literal).contains(&"taint.java.xss".to_string()),
            "static string literal containing variable name must not trigger XSS"
        );
    }

    #[test]
    fn rust_axum_and_actix_sqli_true_positives_and_parameterized_safe() {
        let axum_sqli = concat!(
            "use axum::extract::{Form, Query};\n\n",
            "pub async fn login(Form(f): Form<LoginForm>) {\n",
            "    let sql = format",
            r#"!("SELECT id FROM users WHERE username='{}'", f.username);"#,
            "\n",
            "    let _ = conn.query_row(&sql, [], |r| r.get::<_, i64>(0));\n",
            "}\n\n",
            "pub async fn search(Query(Params { q, .. }): Query<Params>) {\n",
            "    let sql = format",
            r#"!("SELECT * FROM products WHERE name LIKE '%{}%'", q);"#,
            "\n",
            "    let _ = (|| -> Result<(), ()> {\n",
            "        let mut stmt = conn.prepare(&sql)?;\n",
            "        Ok(())\n",
            "    })();\n",
            "}\n",
        );
        let findings = analyze("src/routes/auth.rs", axum_sqli);
        assert_eq!(
            findings.len(),
            2,
            "expected 2 Axum SQLi findings, got {findings:?}"
        );
        for f in &findings {
            assert_eq!(f.rule_id, "taint.rs.sqli");
            assert_eq!(f.severity, Severity::High);
            assert!(
                f.description.contains("CWE-89"),
                "missing CWE-89 in {}",
                f.description
            );
        }

        let actix_sqli = concat!(
            "use actix_web::web;\n\n",
            "async fn lookup(q: web::Query<Search>) {\n",
            "    let stmt = format",
            r#"!("DELETE FROM items WHERE name = '{}'", q.name.trim());"#,
            "\n",
            "    let _ = conn.execute(&stmt, []);\n",
            "    let _ = sqlx::query(&stmt).execute(&pool).await;\n",
            "    let _ = diesel::sql_query(stmt).execute(&mut pg);\n",
            "}\n",
        );
        let actix_findings = analyze("src/handlers.rs", actix_sqli);
        assert_eq!(
            actix_findings.len(),
            3,
            "expected 3 Actix/sqlx/diesel SQLi findings, got {actix_findings:?}"
        );
        assert!(actix_findings.iter().all(|f| f.rule_id == "taint.rs.sqli"));

        // Parameterized queries MUST NOT be flagged
        let safe_sql = r#"
use axum::extract::{Form, Path, Query};

pub async fn safe_queries(
    Query(q): Query<SearchQ>,
    Form(f): Form<ReviewForm>,
    Path(id): Path<i64>,
) {
    let _ = conn.query_row("SELECT * FROM users WHERE name = ?1", params![q.name], |r| r.get::<_, String>(0));
    let _ = conn.execute("INSERT INTO reviews (author, body) VALUES (?1, ?2)", rusqlite::params![f.author, f.body]);
    let _ = conn.query_row("SELECT * FROM users WHERE id = ?1", [id], |r| r.get::<_, String>(0));
    let _ = sqlx::query("SELECT * FROM items WHERE q = $1").bind(&q.name).fetch_all(&pool).await;
}
"#;
        let safe = analyze("src/routes/safe.rs", safe_sql);
        assert!(
            safe.is_empty(),
            "parameterized SQL queries must not be flagged, got {safe:?}"
        );
    }

    #[test]
    fn rust_cmdi_true_positives_and_static_command_safe() {
        let vuln = concat!(
            "use axum::extract::Query;\n",
            "use std::process::Command;\n\n",
            "pub async fn ping(Query(q): Query<PingQ>) {\n",
            r#"    let cmd = format!("ping -c 1 {}", q.host);"#,
            "\n",
            "    let _ = Command",
            r#"::new("sh").arg("-c").arg(&cmd).output();"#,
            "\n",
            "}\n\n",
            r#"#[get("/run?<tool>")]"#,
            "\n",
            "fn rocket_run(tool: String) {\n",
            "    let mut c = Command",
            r#"::new("sh");"#,
            "\n",
            r#"    c.arg("-c").arg(tool.as_str());"#,
            "\n",
            "    let _ = c.output();\n",
            "}\n\n",
            "async fn actix_exec(form: web::Form<RunForm>) {\n",
            "    let _ = Command",
            r#"::new("bash").args(["-c", &form.script]).status();"#,
            "\n",
            "}\n",
        );
        let findings = analyze("src/routes/ping.rs", vuln);
        assert_eq!(
            findings.len(),
            3,
            "expected 3 CMDi findings, got {findings:?}"
        );
        for f in &findings {
            assert_eq!(f.rule_id, "taint.rs.cmdi");
            assert_eq!(f.severity, Severity::High);
            assert!(
                f.description.contains("CWE-78"),
                "missing CWE-78 in {}",
                f.description
            );
        }

        let safe = r#"
use axum::extract::Query;
use std::process::Command;

pub async fn safe_cmd(Query(_q): Query<PingQ>) {
    let _ = Command::new("uname").arg("-a").output();
}
"#;
        assert!(
            analyze("src/routes/safe_cmd.rs", safe).is_empty(),
            "static Command::new must not trigger CMDi"
        );
    }

    #[test]
    fn rust_path_traversal_true_positives_and_sanitizers_safe() {
        let vuln = r#"
use axum::extract::{Multipart, Query};
use std::fs::{self, File, OpenOptions};
use std::path::PathBuf;

pub async fn download(Query(q): Query<DownloadQ>) {
    let target = PathBuf::from("/srv/files").join(&q.file);
    let _ = fs::read(&target);
}

pub async fn upload(mut mp: Multipart) {
    while let Ok(Some(field)) = mp.next_field().await {
        let name = field.file_name().unwrap_or("upload.bin").to_string();
        let dest = PathBuf::from("/tmp/uploads").join(&name);
        let _ = fs::write(&dest, b"data");
    }
}

async fn actix_open(path: web::Path<String>) {
    let p = format!("/var/data/{}", path);
    let _ = File::open(&p);
    let _ = OpenOptions::new().read(true).open(&p);
}
"#;
        let findings = analyze("src/routes/files.rs", vuln);
        assert_eq!(
            findings.len(),
            4,
            "expected 4 path traversal findings, got {findings:?}"
        );
        for f in &findings {
            assert_eq!(f.rule_id, "taint.rs.path-traversal");
            assert_eq!(f.severity, Severity::High);
            assert!(
                f.description.contains("CWE-22"),
                "missing CWE-22 in {}",
                f.description
            );
        }

        let safe = r#"
use axum::extract::Query;
use std::fs;
use std::path::{Component, Path, PathBuf};

pub async fn safe_canonicalize(Query(q): Query<DownloadQ>) -> Result<Vec<u8>, ()> {
    let base = PathBuf::from("/srv/files").canonicalize().unwrap();
    let cand = base.join(&q.file).canonicalize().unwrap();
    if !cand.starts_with(&base) {
        return Err(());
    }
    Ok(fs::read(&cand).unwrap())
}

pub async fn safe_file_name(Query(q): Query<DownloadQ>) {
    let safe = Path::new(&q.file).file_name().unwrap();
    let dest = PathBuf::from("/srv/files").join(safe);
    let _ = fs::read(&dest);
}

pub async fn safe_parent_dir(Query(q): Query<DownloadQ>) -> Result<String, ()> {
    if Path::new(&q.file).components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(());
    }
    Ok(fs::read_to_string(PathBuf::from("/srv").join(&q.file)).unwrap())
}

pub async fn safe_dotdot(Query(q): Query<DownloadQ>) -> Result<String, ()> {
    if q.file.contains("..") {
        return Err(());
    }
    Ok(fs::read_to_string(PathBuf::from("/srv").join(&q.file)).unwrap())
}
"#;
        let safe_findings = analyze("src/routes/safe_files.rs", safe);
        assert!(
            safe_findings.is_empty(),
            "sanitized path traversal handlers must not be flagged, got {safe_findings:?}"
        );
    }

    #[test]
    fn rust_ssrf_true_positives_and_allowlist_safe() {
        let vuln = r#"
use axum::extract::Query;
use actix_web::web;

pub async fn fetch(Query(q): Query<FetchQ>) {
    let client = reqwest::Client::builder().build().unwrap();
    let _ = client.get(&q.url).send().await;
}

async fn proxy(body: web::Json<ProxyReq>) {
    let _ = reqwest::get(&body.target).await;
    let client = reqwest::Client::new();
    let _ = client.post(body.target.clone()).send().await;
}
"#;
        let findings = analyze("src/routes/fetch.rs", vuln);
        assert_eq!(
            findings.len(),
            3,
            "expected 3 SSRF findings, got {findings:?}"
        );
        for f in &findings {
            assert_eq!(f.rule_id, "taint.rs.ssrf");
            assert_eq!(f.severity, Severity::High);
            assert!(
                f.description.contains("CWE-918"),
                "missing CWE-918 in {}",
                f.description
            );
        }

        let safe = r#"
use axum::extract::Query;

pub async fn safe_fetch(Query(q): Query<FetchQ>) -> Result<(), ()> {
    let allowed = ["api.example.com"];
    if !allowed.contains(&q.host.as_str()) {
        return Err(());
    }
    let client = reqwest::Client::new();
    let url = format!("https://{}/status", q.host);
    let _ = client.get(&url).send().await;
    Ok(())
}

pub async fn static_fetch(Query(_q): Query<FetchQ>) {
    let _ = reqwest::get("https://status.example.com/health").await;
}
"#;
        let safe_findings = analyze("src/routes/safe_fetch.rs", safe);
        assert!(
            safe_findings.is_empty(),
            "allowlisted and static URLs must not trigger SSRF, got {safe_findings:?}"
        );
    }

    #[test]
    fn rust_xss_true_positives_and_sanitizers_safe() {
        let vuln = r#"
use axum::extract::Query;
use axum::response::Html;

pub async fn search(Query(sq): Query<SearchQ>) -> Html<String> {
    let body = format!("<h1>Results for {}</h1>", sq.q);
    Html(body)
}

#[get("/greet?<name>")]
fn rocket_greet(name: String) -> RawHtml<String> {
    RawHtml(format!("<p>Hello {name}</p>"))
}

async fn actix_greet(q: web::Query<NameQ>) -> HttpResponse {
    HttpResponse::Ok()
        .content_type("text/html")
        .body(format!("<div>{}</div>", q.name))
}

pub async fn reviews(State(st): State<AppState>) -> Html<String> {
    let rows = stmt.query_map([], |r| Ok(r.get::<_, String>(0)?)).unwrap();
    let mut items = String::new();
    for row in rows.flatten() {
        items.push_str(&format!("<li>{}</li>", row));
    }
    Html(format!("<ul>{items}</ul>"))
}
"#;
        let findings = analyze("src/routes/xss.rs", vuln);
        assert_eq!(
            findings.len(),
            4,
            "expected 4 XSS findings (Axum, Rocket, Actix, stored DB rows), got {findings:?}"
        );
        for f in &findings {
            assert_eq!(f.rule_id, "taint.rs.xss");
            assert_eq!(f.severity, Severity::High);
            assert!(
                f.description.contains("CWE-79"),
                "missing CWE-79 in {}",
                f.description
            );
        }

        let safe = r#"
use axum::extract::Query;
use axum::response::Html;

pub async fn safe_xss(Query(q): Query<SearchQ>) -> Html<String> {
    let escaped = html_escape::encode_text(&q.q);
    let cleaned = ammonia::clean(&q.q);
    Html(format!("<p>{escaped}</p><div>{cleaned}</div>"))
}
"#;
        let safe_findings = analyze("src/routes/safe_xss.rs", safe);
        assert!(
            safe_findings.is_empty(),
            "html_escape and ammonia::clean must clear XSS taint, got {safe_findings:?}"
        );
    }

    #[test]
    fn rust_skips_non_handlers_std_path_and_cfg_test() {
        let code = concat!(
            "use std::fs;\n",
            "use std::path::Path;\n",
            "use std::process::Command;\n",
            "use axum::http::HeaderMap;\n\n",
            "pub fn utility_read(p: &Path, sql: &str, cmd: &str) {\n",
            "    let _ = fs::read_to_string(p);\n",
            "    let _ = conn.execute(sql, []);\n",
            "    let _ = Command",
            r#"::new("sh").arg("-c").arg(cmd).output();"#,
            "\n",
            "}\n\n",
            "pub async fn telemetry(headers: HeaderMap) {\n",
            r#"    let _ = headers.get("x-request-id");"#,
            "\n",
            "}\n\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    use axum::extract::Query;\n",
            "    async fn fake_vuln(Query(q): Query<Q>) {\n",
            "        let sql = format",
            r#"!("SELECT * FROM t WHERE x = '{}'", q.x);"#,
            "\n",
            "        let _ = conn.execute(&sql, []);\n",
            "        let _ = std::fs::read(&q.x);\n",
            "        let _ = std::process::Command",
            r#"::new("sh").arg("-c").arg(&q.x).output();"#,
            "\n",
            "    }\n",
            "}\n",
        );
        let findings = analyze("src/util.rs", code);
        assert!(
            findings.is_empty(),
            "non-handler utilities, HeaderMap::get, and #[cfg(test)] must produce 0 findings, got {findings:?}"
        );
    }
}
