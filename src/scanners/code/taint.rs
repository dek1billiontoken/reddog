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
    Regex::new(r"\b(?:getParameter|getHeader|getQueryString)\s*\(|@RequestParam").unwrap()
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
    Regex::new(r"(?i)(?:^|[^\w$])(?:int|parseInt|Number|Atoi|ParseInt|strconv\.Atoi)\s*\(").unwrap()
});
static XSS_SAN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[^\w$])(?:encodeURIComponent|htmlspecialchars|escapeHtml|escape)\s*\(")
        .unwrap()
});
static CMD_SAN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|[^\w$])(?:escapeshellarg|shlex\.quote)\s*\(").unwrap());
static PATH_SAN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|[^\w$])basename\s*\(").unwrap());

/// Analyze one source file. Dotted assignment targets are tracked as full names (for example `obj.field`).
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
    let mut vars: BTreeMap<String, Taint> = BTreeMap::new();
    let mut findings = Vec::new();
    let mut brace_depth = 0isize;
    let mut py_indent = 0usize;
    for (line_no, raw, code) in statements {
        let trim = code.trim();
        let indent = code.len() - code.trim_start().len();
        let boundary = match lang {
            Lang::Py => trim.starts_with("def ") && indent <= py_indent,
            Lang::Js => (trim.starts_with("function ") || trim.contains("=>")) && brace_depth == 0,
            _ => is_decl(trim, lang) && brace_depth <= 1,
        };
        if boundary {
            vars.clear();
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
            if let Some(t) = flow.clone() {
                vars.insert(name, t);
            } else {
                vars.remove(&name);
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
            let taint = vars
                .iter()
                .find(|(n, t)| {
                    !t.safe_for.contains(sink.key) && contains_identifier(&args, n, lang)
                })
                .map(|(_, t)| t)
                .or_else(|| {
                    flow.as_ref().filter(|t| {
                        !t.safe_for.contains(sink.key)
                            && contains_identifier(&args, &t.source, lang)
                    })
                })
                .or_else(|| {
                    vars.values().find(|t| {
                        !t.safe_for.contains(sink.key)
                            && contains_identifier(&args, &t.source, lang)
                    })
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
        brace_depth = (brace_depth + brace_delta(&code)).max(0);
    }
    findings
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
        return c.get(1).map(|n| n.as_str().to_string());
    }
    None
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
        !(tail_is_exec && regex_receiver(s, m.end() - 4))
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
    match k {
        "sqli" => {
            function(&[
                "query",
                "Query",
                "execute",
                "executeQuery",
                "executeUpdate",
                "prepare",
            ]) || s.contains("SqlCommand(")
        }
        "command" => match l {
            Lang::Py => function(PY_COMMAND),
            Lang::Js => js_command_call(s),
            Lang::Php => function(&["exec", "system", "shell_exec", "passthru"]) || s.contains('`'),
            Lang::Java => s.contains("Runtime.getRuntime") || s.contains("ProcessBuilder("),
            Lang::Cs => s.contains("Process.Start("),
            Lang::Go => false,
        },
        "path" => function(&[
            "readFile",
            "readFileSync",
            "open",
            "File",
            "createReadStream",
        ]),
        "ssrf" => {
            function(&["fetch"])
                || ["axios.get(", "requests.get(", "http.Get(", "client.Get("]
                    .iter()
                    .any(|call| s.contains(call))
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
            Lang::Go => false,
        },
        "eval" => match l {
            Lang::Py => function(&["eval", "exec"]),
            Lang::Js => function(&["eval", "Function"]),
            Lang::Php => function(&["eval"]),
            _ => false,
        },
        "redirect" => function(&["redirect", "sendRedirect"]),
        "deserialize" => function(&[
            "pickle.loads",
            "unserialize",
            "ObjectInputStream",
            "gob.NewDecoder",
        ]),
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
            ][..],
        },
        "path" => &[
            "readFile",
            "readFileSync",
            "open",
            "File",
            "createReadStream",
        ][..],
        "ssrf" => &["fetch", "get", "Get"][..],
        "eval" => &["eval", "exec", "Function"][..],
        "redirect" => &["redirect", "sendRedirect"][..],
        "deserialize" => &["loads", "unserialize", "ObjectInputStream", "NewDecoder"][..],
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
    let bytes = s.as_bytes();
    if bytes.get(open) != Some(&b'(') {
        return String::new();
    }
    let mut d = 0i32;
    for i in open..bytes.len() {
        if bytes[i] == b'(' {
            d += 1
        } else if bytes[i] == b')' {
            d -= 1;
            if d == 0 {
                return s[open + 1..i].to_string();
            }
        }
    }
    String::new()
}
fn parameterized(full: &str, args: &str, l: Lang) -> bool {
    if l == Lang::Php && full.contains("prepare(") {
        return plain_first_arg(args);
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
}
