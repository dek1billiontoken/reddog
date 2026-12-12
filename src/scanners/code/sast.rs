//! Built-in static analysis (SAST) rule pack.
//!
//! Line-based regex rules scoped by file extension so no third-party scanner
//! binary (such as Semgrep) is required.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;

use super::walk;
use crate::model::{Category, Finding, Location, Severity};

const SCANNER: &str = "sast";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Language {
    Python,
    JavaScript,
    Go,
    Rust,
    Java,
    Php,
    CSharp,
    Shell,
}

impl Language {
    fn from_path(path: &str) -> Option<Self> {
        let ext = Path::new(path).extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "py" | "pyw" => Some(Self::Python),
            "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" => Some(Self::JavaScript),
            "go" => Some(Self::Go),
            "rs" => Some(Self::Rust),
            "java" => Some(Self::Java),
            "php" | "phtml" => Some(Self::Php),
            "cs" => Some(Self::CSharp),
            "sh" | "bash" | "zsh" => Some(Self::Shell),
            _ => None,
        }
    }
}

struct Rule {
    id: &'static str,
    languages: &'static [Language],
    re: Regex,
    exclude: Option<Regex>,
    severity: Severity,
    cwe: &'static str,
    title: &'static str,
    remediation: &'static str,
}

impl Rule {
    fn new(
        id: &'static str,
        languages: &'static [Language],
        pattern: &str,
        severity: Severity,
        cwe: &'static str,
        title: &'static str,
        remediation: &'static str,
    ) -> Self {
        Self {
            id,
            languages,
            re: Regex::new(pattern).expect("valid SAST rule regex"),
            exclude: None,
            severity,
            cwe,
            title,
            remediation,
        }
    }

    fn excluding(mut self, pattern: &str) -> Self {
        self.exclude = Some(Regex::new(pattern).expect("valid SAST exclude regex"));
        self
    }

    fn matches_language(&self, lang: Language) -> bool {
        self.languages.contains(&lang)
    }
}

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    use Language::*;
    vec![
        // Code execution: JS / Python
        Rule::new(
            "sast.js-eval",
            &[JavaScript],
            r"(?:^|[^.\w$])eval\s*\(",
            Severity::High,
            "CWE-95",
            "Dynamic code evaluation via eval()",
            "Avoid eval(); parse structured data with JSON.parse() or use explicit dispatch tables.",
        ),
        Rule::new(
            "sast.js-new-function",
            &[JavaScript],
            r"\bnew\s+Function\s*\(",
            Severity::High,
            "CWE-95",
            "Dynamic code compilation via new Function()",
            "Replace new Function() with static functions or a safe expression evaluator.",
        ),
        Rule::new(
            "sast.py-eval-exec",
            &[Python],
            r"(?:^|[^.\w])(?:eval|exec)\s*\(",
            Severity::High,
            "CWE-95",
            "Dynamic code execution via eval() or exec()",
            "Replace eval()/exec() with ast.literal_eval() for data literals or explicit dispatch.",
        ),
        // Command injection: Python / Node / Java / PHP / C#
        Rule::new(
            "sast.py-shell-true",
            &[Python],
            r"\b(?:subprocess\.\w+|Popen)\s*\([^#\n]*\bshell\s*=\s*True\b",
            Severity::High,
            "CWE-78",
            "Subprocess invoked with shell=True",
            "Pass arguments as a list and set shell=False (the default) to avoid shell injection.",
        ),
        Rule::new(
            "sast.py-os-system",
            &[Python],
            r"\bos\.(?:system|popen)\s*\(",
            Severity::High,
            "CWE-78",
            "OS command execution via os.system/os.popen",
            "Use subprocess.run([...], shell=False) with an explicit argument list instead.",
        ),
        Rule::new(
            "sast.js-child-process-exec",
            &[JavaScript],
            r"(?:(?:^|[^.\w$])exec(?:Sync)?|child_process\.exec(?:Sync)?)\s*\(\s*(?:`[^`]*\$\{|[^,)\n]*\+)",
            Severity::High,
            "CWE-78",
            "Shell command built dynamically in child_process.exec",
            "Use execFile/execFileSync or spawn with an argument array and shell: false.",
        ),
        Rule::new(
            "sast.java-runtime-exec",
            &[Java],
            r"(?:\bRuntime\.getRuntime\s*\(\s*\)|\bruntime)\.exec\s*\([^)\n]*\+",
            Severity::High,
            "CWE-78",
            "OS command built with string concatenation in Runtime.exec",
            "Use ProcessBuilder with a discrete argument list instead of concatenating command strings.",
        ),
        Rule::new(
            "sast.php-rce",
            &[Php],
            r"\b(?:eval|system|shell_exec|exec|passthru|proc_open)\s*\([^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)\b",
            Severity::Critical,
            "CWE-94",
            "Untrusted HTTP input passed directly to code or command execution",
            "Never pass superglobals to eval/shell functions; validate against an allowlist and use escapeshellarg().",
        ),
        Rule::new(
            "sast.cs-process-start",
            &[CSharp],
            r#"\bProcess\.Start\s*\([^)\n]*(?:\+|\$["'])"#,
            Severity::High,
            "CWE-78",
            "OS command built dynamically in Process.Start",
            "Pass arguments via ProcessStartInfo.ArgumentList rather than string concatenation or interpolation.",
        ),
        // SQL injection
        Rule::new(
            "sast.py-sql-injection",
            &[Python],
            r#"\.(?:execute|executemany|raw)\s*\(\s*(?:f["']|(?:"[^"]*"|'[^']*')\s*(?:\+|%|\.format\s*\())"#,
            Severity::High,
            "CWE-89",
            "SQL query built via string formatting or concatenation",
            "Use parameterized queries (placeholders such as %s or ? with a parameter tuple).",
        ),
        Rule::new(
            "sast.js-sql-injection",
            &[JavaScript],
            r#"\.(?:query|execute|raw)\s*\(\s*(?:`[^`]*\$\{|(?:"[^"]*"|'[^']*')\s*\+)"#,
            Severity::High,
            "CWE-89",
            "SQL query built via template literal or concatenation",
            "Use parameterized queries or prepared statements with bound parameters.",
        ),
        Rule::new(
            "sast.java-sql-injection",
            &[Java],
            r#"\.(?:executeQuery|executeUpdate|execute|createNativeQuery)\s*\(\s*"[^"]*"\s*\+"#,
            Severity::High,
            "CWE-89",
            "SQL query built via string concatenation",
            "Use PreparedStatement with parameter placeholders (?) instead of concatenating values.",
        ),
        Rule::new(
            "sast.go-sql-injection",
            &[Go],
            r#"\.(?:Query|QueryRow|Exec)(?:Context)?\s*\(\s*(?:[^,\n]*,\s*)?(?:"[^"]*"\s*\+|fmt\.Sprintf\s*\()"#,
            Severity::High,
            "CWE-89",
            "SQL query built via string formatting or concatenation",
            "Pass query parameters as arguments to Query/Exec using driver placeholders ($1 or ?).",
        ),
        Rule::new(
            "sast.cs-sql-injection",
            &[CSharp],
            r#"(?:\bSqlCommand|\.(?:ExecuteReader|ExecuteNonQuery|ExecuteScalar|FromSqlRaw))\s*\(\s*(?:\$"|"[^"]*"\s*\+|string\.Format\s*\()"#,
            Severity::High,
            "CWE-89",
            "SQL query built via string interpolation or concatenation",
            "Use SqlParameter bindings or EF Core FromSqlInterpolated with FormattableString.",
        ),
        Rule::new(
            "sast.php-sql-injection",
            &[Php],
            r#"(?:->query|->exec|mysqli_query|pg_query)\s*\(\s*(?:[^,\n]*,\s*)?(?:"[^"]*(?:\$|"\s*\.)|\x27[^\x27]*\x27\s*\.)"#,
            Severity::High,
            "CWE-89",
            "SQL query built with interpolated or concatenated variables",
            "Use PDO or mysqli prepared statements with bound parameters.",
        ),
        // DOM XSS
        Rule::new(
            "sast.js-dom-xss",
            &[JavaScript],
            r#"\.(?:innerHTML|outerHTML)\s*\+?=\s*(?:[^"'\s;]|["'][^"']|`[^`])|\bdocument\.write(?:ln)?\s*\(|\bdangerouslySetInnerHTML\b"#,
            Severity::Medium,
            "CWE-79",
            "Unsafe DOM HTML injection sink",
            "Use textContent/innerText for plain text or sanitize HTML with DOMPurify before rendering.",
        ),
        // Unsafe deserialization
        Rule::new(
            "sast.py-unsafe-yaml",
            &[Python],
            r"\byaml\.load(?:_all)?\s*\(",
            Severity::High,
            "CWE-502",
            "Unsafe YAML deserialization with yaml.load",
            "Use yaml.safe_load() or pass Loader=yaml.SafeLoader explicitly.",
        )
        .excluding(r"\b(?:C?SafeLoader|BaseLoader)\b"),
        Rule::new(
            "sast.py-unsafe-deserialization",
            &[Python],
            r"\b(?:(?:c|_)?pickle\.(?:loads?|Unpickler)|marshal\.loads?)\s*\(",
            Severity::Critical,
            "CWE-502",
            "Arbitrary code execution risk in pickle/marshal deserialization",
            "Never deserialize untrusted data with pickle or marshal; use JSON or a signed schema format.",
        ),
        // Weak cryptographic hashes
        Rule::new(
            "sast.py-weak-hash",
            &[Python],
            r#"\bhashlib\.(?:md5|sha1)\s*\(|\bhashlib\.new\s*\(\s*["'](?:md5|sha1)["']"#,
            Severity::Medium,
            "CWE-328",
            "Weak cryptographic hash algorithm (MD5/SHA-1)",
            "Use SHA-256 or stronger for integrity checks, or Argon2/bcrypt for passwords; pass usedforsecurity=False for non-security checksums.",
        )
        .excluding(r"\busedforsecurity\s*=\s*False\b"),
        Rule::new(
            "sast.js-weak-hash",
            &[JavaScript],
            r#"crypto\.createHash\s*\(\s*["'](?:md5|sha1)["']\s*\)"#,
            Severity::Medium,
            "CWE-328",
            "Weak cryptographic hash algorithm (MD5/SHA-1)",
            "Use sha256 or sha512 in crypto.createHash(), or scrypt/argon2 for password hashing.",
        ),
        Rule::new(
            "sast.go-weak-hash",
            &[Go],
            r"\b(?:md5|sha1)\.(?:New|Sum)\s*\(",
            Severity::Medium,
            "CWE-328",
            "Weak cryptographic hash algorithm (MD5/SHA-1)",
            "Replace crypto/md5 and crypto/sha1 with crypto/sha256 or golang.org/x/crypto/argon2 for passwords.",
        ),
        Rule::new(
            "sast.java-weak-hash",
            &[Java],
            r#"(?i)(?:MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']|DigestUtils\.(?:md5|sha1|sha)\w*\s*\()"#,
            Severity::Medium,
            "CWE-328",
            "Weak cryptographic hash algorithm (MD5/SHA-1)",
            "Use SHA-256 or SHA-512 in MessageDigest.getInstance().",
        ),
        Rule::new(
            "sast.java-weak-cipher",
            &[Java],
            r#"(?i)Cipher\.getInstance\s*\(\s*["'](?:DES(?:ede)?|RC[24]|Blowfish|AES/ECB)[^"']*["']"#,
            Severity::High,
            "CWE-327",
            "Weak or broken symmetric cipher / ECB mode",
            "Use AES/GCM/NoPadding with a 256-bit key and unique IV.",
        ),
        Rule::new(
            "sast.java-weak-random",
            &[Java],
            r"\bnew\s+(?:java\.util\.)?Random\s*\(|\bMath\.random\s*\(",
            Severity::Medium,
            "CWE-330",
            "Predictable pseudorandom number generator (java.util.Random / Math.random)",
            "Use java.security.SecureRandom for tokens, cookies, nonces, and security decisions.",
        ),
        Rule::new(
            "sast.java-insecure-cookie",
            &[Java],
            r"\.setSecure\s*\(\s*false\s*\)",
            Severity::Medium,
            "CWE-614",
            "Cookie created without the Secure flag (setSecure(false))",
            "Call cookie.setSecure(true) so cookies are only transmitted over HTTPS.",
        ),
        Rule::new(
            "sast.cs-weak-hash",
            &[CSharp],
            r"\b(?:MD5|SHA1)(?:CryptoServiceProvider)?\.(?:Create|HashData)\s*\(|\bnew\s+(?:MD5|SHA1)CryptoServiceProvider\b",
            Severity::Medium,
            "CWE-328",
            "Weak cryptographic hash algorithm (MD5/SHA-1)",
            "Use SHA256.Create() / SHA256.HashData() or Rfc2898DeriveBytes for passwords.",
        ),
        Rule::new(
            "sast.php-weak-hash",
            &[Php],
            r"\b(?:md5|sha1)\s*\(",
            Severity::Medium,
            "CWE-328",
            "Weak hash function md5()/sha1()",
            "Use hash('sha256', ...) for digests and password_hash() for passwords.",
        ),
        Rule::new(
            "sast.rs-weak-hash",
            &[Rust],
            r"\b(?:Md5|Sha1)::(?:new|digest|default|from)\s*\(|\bmd5::(?:compute\s*\(|Context\b)|\bsha1::(?:Sha1\b|Digest\b|new\s*\(|digest\s*\(|compute\s*\(|from\s*\()",
            Severity::Medium,
            "CWE-328",
            "Weak cryptographic hash algorithm (MD5/SHA-1)",
            "Use Sha256 or Blake3 for cryptographic digests, or Argon2/bcrypt for passwords.",
        ),
        // TLS verification disabled
        Rule::new(
            "sast.py-tls-verify-disabled",
            &[Python],
            r"\bverify\s*=\s*False\b|\bssl\._create_unverified_context\s*\(",
            Severity::High,
            "CWE-295",
            "TLS certificate verification disabled",
            "Enable TLS verification (verify=True) and configure a trusted CA bundle instead.",
        ),
        Rule::new(
            "sast.js-tls-reject-unauthorized",
            &[JavaScript],
            r"\brejectUnauthorized\s*:\s*false\b",
            Severity::High,
            "CWE-295",
            "TLS certificate validation disabled via rejectUnauthorized: false",
            "Remove rejectUnauthorized: false and supply the required CA certificate via the ca option.",
        ),
        Rule::new(
            "sast.js-node-tls-reject-unauthorized-env",
            &[JavaScript, Shell],
            r#"\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0["']?"#,
            Severity::High,
            "CWE-295",
            "Node.js TLS verification disabled globally via NODE_TLS_REJECT_UNAUTHORIZED=0",
            "Remove NODE_TLS_REJECT_UNAUTHORIZED=0 and configure NODE_EXTRA_CA_CERTS instead.",
        ),
        Rule::new(
            "sast.go-tls-insecure-skip-verify",
            &[Go],
            r"\bInsecureSkipVerify\s*:\s*true\b",
            Severity::High,
            "CWE-295",
            "TLS certificate verification disabled via InsecureSkipVerify: true",
            "Remove InsecureSkipVerify: true and load custom CAs into tls.Config.RootCAs.",
        ),
        Rule::new(
            "sast.rs-tls-danger-accept-invalid-certs",
            &[Rust],
            r"\.danger_accept_invalid_certs\s*\(\s*true\s*\)",
            Severity::High,
            "CWE-295",
            "TLS certificate verification disabled via danger_accept_invalid_certs(true)",
            "Remove danger_accept_invalid_certs(true) and add custom root certificates with add_root_certificate().",
        ),
        Rule::new(
            "sast.java-tls-trust-all",
            &[Java],
            r"\bTrustAllCerts\b|(?:HostnameVerifier|setHostnameVerifier)\b.*(?:->\s*true\b|return\s+true\b)|\bpublic\s+boolean\s+verify\s*\([^)]*SSLSession[^)]*\)\s*\{\s*return\s+true\s*;",
            Severity::High,
            "CWE-295",
            "TLS trust manager or HostnameVerifier accepts all certificates/hosts",
            "Use the platform default TrustManager and HttpsURLConnection.getDefaultHostnameVerifier().",
        ),
        // Debug mode & CORS & Weak PRNG
        Rule::new(
            "sast.py-django-debug",
            &[Python],
            r"^\s*DEBUG\s*=\s*True\b",
            Severity::Medium,
            "CWE-489",
            "Hardcoded Django DEBUG = True",
            "Read DEBUG from environment configuration and default it to False in production.",
        ),
        Rule::new(
            "sast.py-flask-debug",
            &[Python],
            r"\.run\s*\([^)\n]*\bdebug\s*=\s*True\b",
            Severity::High,
            "CWE-489",
            "Flask development debugger enabled (debug=True)",
            "Disable debug=True in production and serve the application via a WSGI/ASGI server.",
        ),
        Rule::new(
            "sast.js-cors-wildcard-credentials",
            &[JavaScript],
            r#"(?:origin\s*:\s*(?:["']\*["']|true)\s*,\s*[^}\n]*credentials\s*:\s*true|credentials\s*:\s*true\s*,\s*[^}\n]*origin\s*:\s*(?:["']\*["']|true))"#,
            Severity::High,
            "CWE-942",
            "Permissive CORS origin combined with credentials: true",
            "Specify an explicit allowlist of trusted origins when credentials: true is enabled.",
        ),
        Rule::new(
            "sast.py-cors-wildcard-credentials",
            &[Python],
            r#"(?:allow_origins\s*=\s*\[\s*["']\*["']\s*\][^\n]*allow_credentials\s*=\s*True|allow_credentials\s*=\s*True[^\n]*allow_origins\s*=\s*\[\s*["']\*["']\s*\])"#,
            Severity::High,
            "CWE-942",
            "Wildcard CORS origin combined with allow_credentials=True",
            "Replace wildcard '*' with an explicit list of trusted origins.",
        ),
        Rule::new(
            "sast.js-math-random-token",
            &[JavaScript],
            r"(?i)(?:token|secret|key|password|passwd|session|csrf|nonce|auth|otp|pin|salt|api[_-]?key)[^\n]*\bMath\.random\s*\(|\bMath\.random\s*\([^\n]*(?:token|secret|key|password|session|csrf|nonce|auth|otp|pin|salt)",
            Severity::Medium,
            "CWE-338",
            "Insecure Math.random() used for security token or secret generation",
            "Use crypto.randomBytes() or crypto.getRandomValues() for cryptographic randomness.",
        ),
    ]
});

#[allow(dead_code)]
pub fn scan(roots: &[PathBuf], include_ignored: bool) -> anyhow::Result<Vec<Finding>> {
    let mut source_files: Vec<(String, String)> = Vec::new();
    for root in roots {
        for path in walk::files(root, include_ignored) {
            let display = walk::display(root, &path);
            if Language::from_path(&display).is_none() {
                continue;
            }
            if let Some(text) = walk::read_text(&path) {
                source_files.push((display, text));
            }
        }
    }
    // Cross-file interprocedural source-to-sink data flow complements line rules.
    let all_flows = super::taint::analyze_project(&source_files);
    let mut findings = Vec::new();
    for (display, text) in &source_files {
        let file_flows: Vec<&Finding> = all_flows
            .iter()
            .filter(|f| matches!(&f.location, Location::File { path, .. } if path == display))
            .collect();
        let owned_flows: Vec<Finding> = file_flows.into_iter().cloned().collect();
        findings.extend(drop_confirmed(scan_text(display, text), &owned_flows));
    }
    findings.extend(all_flows);
    Ok(findings)
}

/// CWE family named in a finding description (`... (CWE-78)` or `CWE-78; ...`).
/// CWE-95 (eval injection) is reported with its parent CWE-94.
fn cwe_family(description: &str) -> Option<&str> {
    let start = description.find("CWE-")?;
    let digits = description[start + 4..]
        .find(|c: char| !c.is_ascii_digit())
        .map_or(description.len(), |end| start + 4 + end);
    let cwe = &description[start..digits];
    Some(if cwe == "CWE-95" { "CWE-94" } else { cwe })
}

/// A line rule and a taint flow that flag the same weakness on the same line
/// describe one bug; keep the flow, which names its source.
fn drop_confirmed(line_rules: Vec<Finding>, flows: &[Finding]) -> Vec<Finding> {
    line_rules
        .into_iter()
        .filter(|rule| {
            !flows.iter().any(|flow| {
                flow.location == rule.location
                    && cwe_family(&flow.description).is_some()
                    && cwe_family(&flow.description) == cwe_family(&rule.description)
            })
        })
        .collect()
}

#[allow(dead_code)]
pub fn scan_text(path: &str, text: &str) -> Vec<Finding> {
    let Some(lang) = Language::from_path(path) else {
        return Vec::new();
    };
    let active_rules: Vec<&Rule> = RULES.iter().filter(|r| r.matches_language(lang)).collect();
    if active_rules.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut in_py_docstring: Option<&'static str> = None;
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim_start();
        if lang == Language::Python {
            if let Some(delim) = in_py_docstring {
                if line.contains(delim) {
                    in_py_docstring = None;
                }
                continue;
            }
            let doc_body = trimmed.strip_prefix('r').unwrap_or(trimmed);
            let py_delim = if doc_body.starts_with("\"\"\"") {
                Some("\"\"\"")
            } else if doc_body.starts_with("'''") {
                Some("'''")
            } else {
                None
            };
            if let Some(delim) = py_delim {
                if doc_body.matches(delim).count() == 1 {
                    in_py_docstring = Some(delim);
                }
                continue;
            }
        }
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        if line.contains("reddog:ignore") {
            continue;
        }
        let line_num = idx as u32 + 1;
        for rule in &active_rules {
            if !rule.re.is_match(line) {
                continue;
            }
            if rule.exclude.as_ref().is_some_and(|ex| ex.is_match(line)) {
                continue;
            }
            out.push(
                Finding::new(
                    SCANNER,
                    rule.id,
                    Category::CodeWeakness,
                    rule.severity,
                    rule.title,
                    Location::File {
                        path: path.to_string(),
                        line: Some(line_num),
                    },
                )
                .description(format!("{} ({})", rule.title, rule.cwe))
                .remediation(rule.remediation),
            );
        }
    }
    if lang == Language::Rust {
        scan_rust_structured(path, text, &mut out);
    }
    out
}

fn rust_finding(
    path: &str,
    line_num: u32,
    rule_id: &'static str,
    severity: Severity,
    cwe: &'static str,
    title: &'static str,
    remediation: &'static str,
) -> Finding {
    Finding::new(
        SCANNER,
        rule_id,
        Category::CodeWeakness,
        severity,
        title,
        Location::File {
            path: path.to_string(),
            line: Some(line_num),
        },
    )
    .description(format!("{title} ({cwe})"))
    .remediation(remediation)
}

/// Strip a trailing `//` comment outside string literals.
fn strip_rust_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_str = false;
    let mut i = 0;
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
        } else if b == b'"' {
            in_str = true;
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

/// Extract a leading Rust regular or raw string literal (`"..."`, `r"..."`, `r#"..."#`).
/// Returns `(content, end_byte_index)` where `end_byte_index` is immediately after the closing delimiter.
fn extract_rust_string_literal(s: &str) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    if bytes[i] == b'"' {
        i += 1;
        let mut out = String::new();
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'\\' {
                if i + 1 >= bytes.len() {
                    return None;
                }
                let next = bytes[i + 1];
                if next == b'\n' || next == b'\r' {
                    // Rust string line continuation skips backslash, newline, and leading spaces.
                    i += 2;
                    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
                        i += 1;
                    }
                    continue;
                }
                if let Some(ch) = s[i + 1..].chars().next() {
                    out.push(ch);
                    i += 1 + ch.len_utf8();
                    continue;
                }
                return None;
            }
            if b == b'"' {
                return Some((out, i + 1));
            }
            let ch = s[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
        return None;
    }
    if bytes[i] == b'r' {
        let mut j = i + 1;
        let mut hashes = 0usize;
        while j < bytes.len() && bytes[j] == b'#' {
            hashes += 1;
            j += 1;
        }
        if j < bytes.len() && bytes[j] == b'"' {
            let start = j + 1;
            let mut k = start;
            while k < bytes.len() {
                if bytes[k] == b'"' {
                    let mut matched = 0usize;
                    while matched < hashes
                        && k + 1 + matched < bytes.len()
                        && bytes[k + 1 + matched] == b'#'
                    {
                        matched += 1;
                    }
                    if matched == hashes {
                        return Some((s[start..k].to_string(), k + 1 + hashes));
                    }
                }
                k += 1;
            }
        }
    }
    None
}

fn is_rust_string_literal(expr: &str) -> bool {
    let trimmed = expr.trim();
    extract_rust_string_literal(trimmed).is_some_and(|(_, end)| trimmed[end..].trim().is_empty())
}

/// True if a Rust `format!` template contains at least one unescaped `{...}` placeholder.
fn has_format_placeholder(template: &str) -> bool {
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '{' {
            if chars.peek() == Some(&'{') {
                chars.next();
                continue;
            }
            for inner in chars.by_ref() {
                if inner == '}' {
                    return true;
                }
                if inner == '{' {
                    break;
                }
            }
        } else if c == '}' && chars.peek() == Some(&'}') {
            chars.next();
        }
    }
    false
}

/// True if a formatted string begins with a SQL DML statement (SELECT/INSERT/UPDATE/DELETE).
fn is_sql_dml_template(sql: &str) -> bool {
    static SELECT_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?is)^\s*SELECT\s+.+?\s+FROM\s+(?:[A-Za-z_"`\[]|\{)"#).unwrap()
    });
    static SELECT_UPPER_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*SELECT\b").unwrap());
    static SQL_MARKER_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(?:WHERE|JOIN|ORDER\s+BY|GROUP\s+BY|LIMIT|HAVING|UNION)\b|[=*]").unwrap()
    });
    static DML_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?is)^\s*(?:INSERT\s+(?:OR\s+\w+\s+|IGNORE\s+)?INTO\s+(?:[A-Za-z_"`\[]|\{)|UPDATE\s+(?:[A-Za-z_"`\[\].]+|\{[^}]*\})\s+SET\s+(?:[A-Za-z_"`\[]|\{)|DELETE\s+FROM\s+(?:[A-Za-z_"`\[]|\{))"#,
        )
        .unwrap()
    });

    if DML_RE.is_match(sql) {
        return true;
    }
    SELECT_RE.is_match(sql) && (SELECT_UPPER_RE.is_match(sql) || SQL_MARKER_RE.is_match(sql))
}

/// Extract balanced parenthesized arguments for every occurrence of `needle` (e.g. `.arg(`)
/// outside string literals.
fn extract_method_calls(code: &str, needle: &str) -> Vec<String> {
    let bytes = code.as_bytes();
    let needle_bytes = needle.as_bytes();
    let mut results = Vec::new();
    let mut in_str = false;
    let mut i = 0;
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
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(needle_bytes) {
            let arg_start = i + needle_bytes.len();
            let mut j = arg_start;
            let mut depth = 1usize;
            let mut arg_in_str = false;
            while j < bytes.len() && depth > 0 {
                let c = bytes[j];
                if arg_in_str {
                    if c == b'\\' {
                        j += 2;
                        continue;
                    }
                    if c == b'"' {
                        arg_in_str = false;
                    }
                } else if c == b'"' {
                    arg_in_str = true;
                } else if c == b'(' {
                    depth += 1;
                } else if c == b')' {
                    depth -= 1;
                    if depth == 0 {
                        results.push(code[arg_start..j].to_string());
                        break;
                    }
                }
                j += 1;
            }
            i = j.max(arg_start);
            continue;
        }
        i += 1;
    }
    results
}

/// Split top-level comma-separated elements inside a slice/vec literal (`[a, b]`).
fn split_top_level_commas(inner: &str) -> Vec<&str> {
    let bytes = inner.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut i = 0;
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
        } else if b == b'"' {
            in_str = true;
        } else if matches!(b, b'(' | b'[' | b'{') {
            depth += 1;
        } else if matches!(b, b')' | b']' | b'}') {
            depth = depth.saturating_sub(1);
        } else if b == b',' && depth == 0 {
            parts.push(&inner[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    if start <= inner.len() {
        parts.push(&inner[start..]);
    }
    parts
}

fn args_expr_has_dynamic_arg(expr: &str) -> bool {
    let mut trimmed = expr.trim();
    while let Some(rest) = trimmed.strip_prefix('&') {
        trimmed = rest.trim();
    }
    if let Some(rest) = trimmed.strip_prefix("vec!") {
        trimmed = rest.trim();
    }
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return true;
    };
    let items: Vec<&str> = split_top_level_commas(inner)
        .into_iter()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if items.is_empty() {
        return false;
    }
    items.iter().any(|item| !is_rust_string_literal(item))
}

fn contains_ident(haystack: &str, ident: &str) -> bool {
    let bytes = haystack.as_bytes();
    let ib = ident.as_bytes();
    if ib.is_empty() || ib.len() > bytes.len() {
        return false;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut i = 0;
    while i + ib.len() <= bytes.len() {
        if &bytes[i..i + ib.len()] == ib {
            let left_ok = i == 0 || !is_word(bytes[i - 1]);
            let right_ok = i + ib.len() == bytes.len() || !is_word(bytes[i + ib.len()]);
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Multi-line / structured Rust SAST rules that cannot be expressed cleanly as
/// single-line regexes (multi-line `format!`, chained `Command::new`, and
/// HTTP-extractor path joins).
fn scan_rust_structured(path: &str, text: &str, out: &mut Vec<Finding>) {
    let lines: Vec<&str> = text.lines().map(|l| l.trim_end_matches('\r')).collect();
    scan_rust_sql_format(path, &lines, out);
    scan_rust_cmd_shell(path, &lines, out);
    scan_rust_path_traversal(path, &lines, out);
}

fn scan_rust_sql_format(path: &str, lines: &[&str], out: &mut Vec<Finding>) {
    static FORMAT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bformat!\s*\(").unwrap());
    static CONCAT_SQL_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?:\.to_string\s*\(\s*\)\s*\+|\bString::from\s*\(\s*"[^"]+"\s*\)\s*\+)"#)
            .unwrap()
    });

    for (idx, raw_line) in lines.iter().enumerate() {
        let trimmed = raw_line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with("//") || raw_line.contains("reddog:ignore") {
            continue;
        }
        let code = strip_rust_line_comment(raw_line);
        let mut flagged = false;
        if let Some(m) = FORMAT_RE.find(code) {
            let mut window = String::from(&code[m.end()..]);
            let mut ignored = false;
            let end = (idx + 10).min(lines.len());
            for next_line in &lines[idx + 1..end] {
                if next_line.contains("reddog:ignore") {
                    ignored = true;
                    break;
                }
                let nt = next_line.trim_start();
                if nt.starts_with("//") {
                    continue;
                }
                window.push('\n');
                window.push_str(strip_rust_line_comment(next_line));
                if window.contains(')') {
                    break;
                }
            }
            if !ignored
                && let Some((fmt_str, _)) = extract_rust_string_literal(&window)
                && has_format_placeholder(&fmt_str)
                && is_sql_dml_template(&fmt_str)
            {
                flagged = true;
            }
        }
        if !flagged
            && CONCAT_SQL_RE.is_match(code)
            && let Some(q) = code.find('"')
            && let Some((lit, _)) = extract_rust_string_literal(&code[q..])
            && is_sql_dml_template(&lit)
        {
            flagged = true;
        }
        if flagged {
            out.push(rust_finding(
                path,
                idx as u32 + 1,
                "sast.rs-sql-format",
                Severity::High,
                "CWE-89",
                "SQL query built via string formatting or concatenation",
                "Use parameterized queries with bound placeholders (?1, $1, or ?) instead of formatting values into SQL.",
            ));
        }
    }
}

fn scan_rust_cmd_shell(path: &str, lines: &[&str], out: &mut Vec<Finding>) {
    static SHELL_CMD_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?i)\bCommand::new\s*\(\s*"(?:(?:/usr)?/bin/(?:sh|bash|zsh|dash)|sh|bash|zsh|dash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)"\s*\)"#,
        )
        .unwrap()
    });
    static LET_BIND_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\blet\s+(?:mut\s+)?([a-z_][a-z0-9_]*)\s*(?::[^=]+)?=").unwrap()
    });

    for (idx, raw_line) in lines.iter().enumerate() {
        let trimmed = raw_line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with("//") || raw_line.contains("reddog:ignore") {
            continue;
        }
        let code = strip_rust_line_comment(raw_line);
        let Some(m) = SHELL_CMD_RE.find(code) else {
            continue;
        };

        // Gather the chained expression starting at Command::new(...) up to `;`.
        let mut stmt = String::from(&code[m.end()..]);
        let mut ignored = false;
        let mut last_stmt_idx = idx;
        if !stmt.contains(';') {
            let end = (idx + 10).min(lines.len());
            for (offset, next_line) in lines[idx + 1..end].iter().enumerate() {
                if next_line.contains("reddog:ignore") {
                    ignored = true;
                    break;
                }
                let nt = next_line.trim_start();
                if nt.starts_with("//") {
                    continue;
                }
                let nc = strip_rust_line_comment(next_line);
                stmt.push('\n');
                stmt.push_str(nc);
                last_stmt_idx = idx + 1 + offset;
                if nc.contains(';') {
                    break;
                }
            }
        }
        if ignored {
            continue;
        }

        // If bound to a local variable (`let mut cmd = Command::new("sh");`),
        // also inspect subsequent `cmd.arg(...)` / `cmd.args(...)` lines.
        if let Some(cap) = LET_BIND_RE.captures(&code[..m.start()]) {
            let var = &cap[1];
            let end = (last_stmt_idx + 9).min(lines.len());
            for next_line in &lines[last_stmt_idx + 1..end] {
                if next_line.contains("reddog:ignore") {
                    ignored = true;
                    break;
                }
                let nt = next_line.trim_start();
                if nt.starts_with("//") {
                    continue;
                }
                let nc = strip_rust_line_comment(next_line);
                if nc.trim() == "}" {
                    break;
                }
                if contains_ident(nc, var) && (nc.contains(".arg(") || nc.contains(".args(")) {
                    stmt.push('\n');
                    stmt.push_str(nc);
                }
            }
        }
        if ignored {
            continue;
        }

        let has_dynamic = extract_method_calls(&stmt, ".arg(")
            .iter()
            .any(|arg| !is_rust_string_literal(arg))
            || extract_method_calls(&stmt, ".args(")
                .iter()
                .any(|args| args_expr_has_dynamic_arg(args));

        if has_dynamic {
            out.push(rust_finding(
                path,
                idx as u32 + 1,
                "sast.rs-cmd-shell",
                Severity::High,
                "CWE-78",
                "Shell command invoked with dynamic arguments",
                "Invoke the target executable directly with Command::new(program).arg(...) without a shell interpreter, and validate all arguments.",
            ));
        }
    }
}

fn scan_rust_path_traversal(path: &str, lines: &[&str], out: &mut Vec<Finding>) {
    static FN_START_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\bfn\s+[a-z_][a-z0-9_]*\s*(?:<[^>]*>)?\s*\(").unwrap());
    static EXTRACTOR_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b(?:Query|Path|Form|Json)\s*\(\s*(?:mut\s+)?([a-z_][a-z0-9_]*)\s*\)").unwrap()
    });
    static MULTIPART_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r":\s*(?:[A-Za-z0-9_:]+::)?Multipart\b").unwrap());
    static LET_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\blet\s+(?:mut\s+)?([a-z_][a-z0-9_]*)\s*(?::[^=]+)?=\s*(.+)").unwrap()
    });
    static FS_SINK_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"\b(?:fs::(?:read(?:_to_string)?|write|remove_file|copy|rename|metadata|OpenOptions)|File::(?:open|create))\b",
        )
        .unwrap()
    });

    let mut i = 0;
    while i < lines.len() {
        let raw = lines[i];
        let trimmed = raw.trim_start();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            i += 1;
            continue;
        }
        let code = strip_rust_line_comment(raw);
        if !FN_START_RE.is_match(code) {
            i += 1;
            continue;
        }

        // Collect function signature through its opening `{`.
        let mut sig = String::from(code);
        let mut sig_end = i;
        while !sig.contains('{') && sig_end + 1 < lines.len() && sig_end - i < 12 {
            sig_end += 1;
            let nl = strip_rust_line_comment(lines[sig_end]);
            sig.push(' ');
            sig.push_str(nl);
            if nl.contains(';') && !nl.contains('{') {
                break;
            }
        }
        let Some(open_pos) = sig.find('{') else {
            i = sig_end + 1;
            continue;
        };
        let header = &sig[..open_pos];

        let mut tainted: HashSet<String> = EXTRACTOR_RE
            .captures_iter(header)
            .map(|c| c[1].to_string())
            .collect();
        let has_multipart = MULTIPART_RE.is_match(header);

        // Locate matching closing `}` of the function body.
        let mut depth: i32 = 0;
        let mut body_end = sig_end;
        let mut started = false;
        for (k, line) in lines.iter().enumerate().skip(sig_end) {
            let c = strip_rust_line_comment(line);
            for ch in c.chars() {
                if ch == '{' {
                    depth += 1;
                    started = true;
                } else if ch == '}' {
                    depth -= 1;
                }
            }
            body_end = k;
            if started && depth <= 0 {
                break;
            }
        }

        if tainted.is_empty() && !has_multipart {
            i = body_end + 1;
            continue;
        }

        let body_slice = &lines[sig_end..=body_end];
        let body_joined = body_slice
            .iter()
            .map(|l| strip_rust_line_comment(l))
            .collect::<Vec<_>>()
            .join("\n");

        // Skip functions that already validate traversal via canonicalize+starts_with,
        // ParentDir inspection, or explicit ".." rejection.
        let has_guard = (body_joined.contains(".canonicalize(")
            && body_joined.contains(".starts_with("))
            || body_joined.contains("Component::ParentDir")
            || body_joined.contains(".contains(\"..\")");
        if has_guard {
            i = body_end + 1;
            continue;
        }

        let mut joined_vars: Vec<(u32, String)> = Vec::new();
        let mut reported_lines: HashSet<u32> = HashSet::new();

        for (offset, raw_body_line) in body_slice.iter().enumerate() {
            if raw_body_line.contains("reddog:ignore") {
                continue;
            }
            let bt = raw_body_line.trim_start();
            if bt.is_empty() || bt.starts_with("//") {
                continue;
            }
            let bc = strip_rust_line_comment(raw_body_line);
            let line_num = (sig_end + offset) as u32 + 1;

            if let Some(cap) = LET_RE.captures(bc) {
                let var = cap[1].to_string();
                let rhs = &cap[2];
                // Client-supplied multipart filename (`field.file_name()`) is untrusted
                // unless sanitized through `Path::new(...).file_name()`.
                if has_multipart
                    && rhs.contains(".file_name()")
                    && !rhs.contains("Path::new(")
                    && !rhs.contains("PathBuf::from(")
                {
                    tainted.insert(var.clone());
                }
                let join_args = extract_method_calls(rhs, ".join(");
                let rhs_sanitizes = (rhs.contains("Path::new(") || rhs.contains("PathBuf::from("))
                    && rhs.contains(".file_name()");
                if !rhs_sanitizes
                    && join_args
                        .iter()
                        .any(|arg| tainted.iter().any(|t| contains_ident(arg, t)))
                {
                    joined_vars.push((line_num, var));
                }
            }

            if FS_SINK_RE.is_match(bc) {
                // Direct inline `.join(tainted)` inside a filesystem call.
                let inline_joins = extract_method_calls(bc, ".join(");
                if inline_joins
                    .iter()
                    .any(|arg| tainted.iter().any(|t| contains_ident(arg, t)))
                    && reported_lines.insert(line_num)
                {
                    out.push(rust_finding(
                        path,
                        line_num,
                        "sast.rs-path-traversal",
                        Severity::High,
                        "CWE-22",
                        "Untrusted request input joined into filesystem path without traversal validation",
                        "Extract only the basename with Path::new(input).file_name() or canonicalize and verify the resolved path starts_with() the base directory.",
                    ));
                }
                // Or a previously joined path variable flowing into this filesystem sink.
                for (join_line, var) in &joined_vars {
                    if contains_ident(bc, var) && reported_lines.insert(*join_line) {
                        out.push(rust_finding(
                            path,
                            *join_line,
                            "sast.rs-path-traversal",
                            Severity::High,
                            "CWE-22",
                            "Untrusted request input joined into filesystem path without traversal validation",
                            "Extract only the basename with Path::new(input).file_name() or canonicalize and verify the resolved path starts_with() the base directory.",
                        ));
                    }
                }
            }
        }

        i = body_end + 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule_ids(path: &str, text: &str) -> Vec<String> {
        scan_text(path, text)
            .into_iter()
            .map(|f| f.rule_id)
            .collect()
    }

    #[test]
    fn js_eval_and_new_function_positive_and_negative() {
        let pos = "const x = eval(userInput);\nconst fn1 = new Function('a', body);\n";
        let ids = rule_ids("app.js", pos);
        assert!(ids.contains(&"sast.js-eval".to_string()), "{ids:?}");
        assert!(ids.contains(&"sast.js-new-function".to_string()), "{ids:?}");

        let neg = "model.eval();\nconst data = JSON.parse(userInput);\n";
        assert!(scan_text("app.ts", neg).is_empty());
    }

    #[test]
    fn python_eval_exec_and_subprocess_and_os_system() {
        let pos = concat!(
            "eval(expr)\n",
            "exec(code)\n",
            "subprocess.run(cmd, shell=True)\n",
            "os.system('rm -rf ' + target)\n",
        );
        let ids = rule_ids("run.py", pos);
        assert!(ids.contains(&"sast.py-eval-exec".to_string()), "{ids:?}");
        assert!(ids.contains(&"sast.py-shell-true".to_string()), "{ids:?}");
        assert!(ids.contains(&"sast.py-os-system".to_string()), "{ids:?}");

        let neg = concat!(
            "val = ast.literal_eval(raw)\n",
            "tensor.eval()\n",
            "subprocess.run(['ls', '-la'], shell=False, check=True)\n",
        );
        assert!(scan_text("run.py", neg).is_empty());
    }

    #[test]
    fn node_child_process_exec_positive_and_negative() {
        let pos = concat!(
            "child_process.exec('ls ' + dir);\n",
            "execSync(`cat ${file}`);\n",
        );
        let ids = rule_ids("cli.ts", pos);
        assert_eq!(
            ids.iter()
                .filter(|id| *id == "sast.js-child-process-exec")
                .count(),
            2,
            "{ids:?}"
        );

        let neg = concat!(
            "child_process.execFile('ls', [dir]);\n",
            "pattern.exec('prefix' + suffix);\n",
            "child_process.exec('ls -la');\n",
        );
        assert!(scan_text("cli.ts", neg).is_empty());
    }

    #[test]
    fn sql_injection_across_languages() {
        assert!(
            rule_ids(
                "db.py",
                "cursor.execute(f\"SELECT * FROM users WHERE id = {uid}\")\n"
            )
            .contains(&"sast.py-sql-injection".to_string())
        );
        assert!(
            scan_text(
                "db.py",
                "cursor.execute(\"SELECT * FROM users WHERE id = %s\", (uid,))\n"
            )
            .is_empty()
        );

        assert!(
            rule_ids(
                "db.js",
                "pool.query(\"SELECT * FROM users WHERE id = \" + req.params.id);\n"
            )
            .contains(&"sast.js-sql-injection".to_string())
        );
        assert!(
            scan_text(
                "db.js",
                "pool.query(\"SELECT * FROM users WHERE id = $1\", [req.params.id]);\n"
            )
            .is_empty()
        );

        assert!(
            rule_ids(
                "Repo.java",
                "stmt.executeQuery(\"SELECT * FROM users WHERE name = '\" + name);\n"
            )
            .contains(&"sast.java-sql-injection".to_string())
        );
        assert!(
            rule_ids(
                "repo.go",
                "db.QueryContext(ctx, fmt.Sprintf(\"SELECT * FROM t WHERE id=%s\", id))\n"
            )
            .contains(&"sast.go-sql-injection".to_string())
        );
        assert!(
            rule_ids(
                "Repo.cs",
                "new SqlCommand($\"SELECT * FROM Users WHERE Id = {id}\", conn);\n"
            )
            .contains(&"sast.cs-sql-injection".to_string())
        );
        assert!(
            rule_ids(
                "repo.php",
                "$pdo->query(\"SELECT * FROM users WHERE id = $id\");\n"
            )
            .contains(&"sast.php-sql-injection".to_string())
        );
    }

    #[test]
    fn python_docstrings_do_not_trigger_django_debug() {
        let doc = r#""""
Example config:

    DEBUG = True
    SECRET_KEY = 'dev'
"""
DEBUG = False
"#;
        assert!(
            scan_text("config.py", doc).is_empty(),
            "{:?}",
            scan_text("config.py", doc)
        );
    }

    #[test]
    fn dom_xss_and_deserialization_and_weak_hashes() {
        let dom =
            "el.innerHTML = userHtml;\nreturn <div dangerouslySetInnerHTML={{ __html: raw }} />;\n";
        assert_eq!(
            rule_ids("view.tsx", dom)
                .iter()
                .filter(|id| *id == "sast.js-dom-xss")
                .count(),
            2
        );
        assert!(
            scan_text(
                "view.tsx",
                "el.textContent = userHtml;\nel.innerHTML = \"\";\n"
            )
            .is_empty()
        );

        let py = concat!(
            "cfg = yaml.load(raw)\n",
            "obj = pickle.loads(payload)\n",
            "digest = hashlib.md5(pw).hexdigest()\n",
        );
        let py_ids = rule_ids("loader.py", py);
        assert!(py_ids.contains(&"sast.py-unsafe-yaml".to_string()));
        assert!(py_ids.contains(&"sast.py-unsafe-deserialization".to_string()));
        assert!(py_ids.contains(&"sast.py-weak-hash".to_string()));

        let py_safe = concat!(
            "cfg = yaml.safe_load(raw)\n",
            "cfg2 = yaml.load(raw, Loader=yaml.SafeLoader)\n",
            "checksum = hashlib.md5(blob, usedforsecurity=False).hexdigest()\n",
        );
        assert!(scan_text("loader.py", py_safe).is_empty());

        assert!(
            rule_ids(
                "h.js",
                "crypto.createHash('sha1').update(v).digest('hex');\n"
            )
            .contains(&"sast.js-weak-hash".to_string())
        );
        assert!(
            rule_ids("h.rs", concat!("let h = Sha1", "::new();\n"))
                .contains(&"sast.rs-weak-hash".to_string())
        );
    }

    #[test]
    fn tls_verification_disabled_across_languages() {
        assert!(
            rule_ids("client.py", "requests.get(url, verify=False)\n")
                .contains(&"sast.py-tls-verify-disabled".to_string())
        );
        assert!(scan_text("client.py", "requests.get(url, verify=True)\n").is_empty());

        let js = "new https.Agent({ rejectUnauthorized: false });\nprocess.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n";
        let js_ids = rule_ids("client.js", js);
        assert!(js_ids.contains(&"sast.js-tls-reject-unauthorized".to_string()));
        assert!(js_ids.contains(&"sast.js-node-tls-reject-unauthorized-env".to_string()));

        assert!(
            rule_ids("client.go", "&tls.Config{InsecureSkipVerify: true}\n")
                .contains(&"sast.go-tls-insecure-skip-verify".to_string())
        );
        assert!(
            rule_ids(
                "client.rs",
                concat!("Client::builder().danger_accept_invalid_certs(", "true)\n")
            )
            .contains(&"sast.rs-tls-danger-accept-invalid-certs".to_string())
        );
        assert!(
            rule_ids(
                "Tls.java",
                "HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true);\n"
            )
            .contains(&"sast.java-tls-trust-all".to_string())
        );
    }

    #[test]
    fn runtime_exec_php_rce_csharp_process_debug_cors_and_random() {
        assert!(
            rule_ids(
                "Exec.java",
                "Runtime.getRuntime().exec(\"sh -c \" + cmd);\n"
            )
            .contains(&"sast.java-runtime-exec".to_string())
        );
        assert!(
            rule_ids("index.php", "system(\"ping \" . $_GET['host']);\n")
                .contains(&"sast.php-rce".to_string())
        );
        assert!(
            rule_ids("Runner.cs", "Process.Start(\"cmd.exe\", \"/c \" + arg);\n")
                .contains(&"sast.cs-process-start".to_string())
        );
        assert!(
            rule_ids("settings.py", "DEBUG = True\n").contains(&"sast.py-django-debug".to_string())
        );
        assert!(scan_text("settings.py", "DEBUG = False\n").is_empty());
        assert!(
            rule_ids("app.py", "app.run(host='0.0.0.0', debug=True)\n")
                .contains(&"sast.py-flask-debug".to_string())
        );
        assert!(
            rule_ids(
                "server.ts",
                "app.use(cors({ origin: '*', credentials: true }));\n"
            )
            .contains(&"sast.js-cors-wildcard-credentials".to_string())
        );
        assert!(
            rule_ids(
                "auth.js",
                "const csrfToken = Math.random().toString(36).slice(2);\n"
            )
            .contains(&"sast.js-math-random-token".to_string())
        );
        assert!(scan_text("ui.js", "const jitter = Math.random() * 100;\n").is_empty());
    }

    #[test]
    fn skips_comments_and_reddog_ignore_and_sets_cwe_and_metadata() {
        let code = concat!(
            "// eval(userInput)\n",
            "# eval(userInput)\n",
            "const a = eval(userInput); // reddog:ignore\n",
            "const b = eval(userInput);\n",
        );
        let findings = scan_text("app.js", code);
        assert_eq!(findings.len(), 1, "{findings:?}");
        let f = &findings[0];
        assert_eq!(f.scanner, "sast");
        assert_eq!(f.rule_id, "sast.js-eval");
        assert_eq!(f.category, Category::CodeWeakness);
        assert!(f.description.contains("CWE-95"), "{}", f.description);
        assert!(f.remediation.is_some());
        assert_eq!(
            f.location,
            Location::File {
                path: "app.js".to_string(),
                line: Some(4)
            }
        );
    }

    #[test]
    fn line_rule_confirmed_by_a_flow_on_the_same_line_is_dropped() {
        let code = "const q = req.query.code;\nconst r = eval(q);\nconst k = eval(cfg);\n";
        let flows = super::super::taint::analyze("app.js", code);
        assert!(
            flows.iter().any(|f| f.rule_id == "taint.js.code-injection"),
            "{flows:?}"
        );
        let kept = drop_confirmed(scan_text("app.js", code), &flows);
        // Line 2 is explained by the flow (CWE-95 regex vs CWE-94 flow); line 3 has no flow.
        let lines: Vec<_> = kept
            .iter()
            .map(|f| match &f.location {
                Location::File { line, .. } => *line,
                _ => None,
            })
            .collect();
        assert_eq!(lines, vec![Some(3)], "{kept:?}");
        assert_eq!(cwe_family("CWE-95; eval"), Some("CWE-94"));
        assert_eq!(cwe_family("Command (CWE-78)"), Some("CWE-78"));
        assert_eq!(cwe_family("no cwe"), None);
    }

    #[test]
    fn rust_weak_hash_expanded_positive_and_negative() {
        let pos = concat!(
            "let a = Md5",
            "::new();\n",
            "let b = Sha1",
            "::digest(pw);\n",
            "let c = format!(\"{:x}\", md5",
            "::compute(pw));\n",
            "let mut d = md5",
            "::Context::new();\n",
            "let e = sha1",
            "::Sha1",
            "::from(pw);\n",
        );
        let ids = rule_ids("hash.rs", pos);
        assert_eq!(
            ids.iter().filter(|id| *id == "sast.rs-weak-hash").count(),
            5,
            "{ids:?}"
        );

        let neg = concat!(
            "let a = Sha256::new();\n",
            "let b = blake3::hash(pw);\n",
            "let c = sha2::Sha256::digest(pw);\n",
        );
        assert!(scan_text("hash.rs", neg).is_empty());
    }

    #[test]
    fn rust_sql_format_positive_and_negative() {
        let pos = concat!(
            "let q1 = format",
            "!(\n",
            "    \"SELECT id, username FROM users WHERE username = '{}'\",\n",
            "    user\n",
            ");\n",
            "let q2 = format",
            "!(\"INSERT INTO audit (msg) VALUES ('{}')\", msg);\n",
            "let q3 = format",
            "!(\"UPDATE users SET role = '{}' WHERE id = {}\", role, id);\n",
            "let q4 = format",
            "!(\"DELETE FROM sessions WHERE token = '{}'\", tok);\n",
            "let q5 = \"SELECT * FROM items WHERE name = '\".to_string() + &name;\n",
        );
        let findings = scan_text("routes/auth.rs", pos);
        let sql_lines: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "sast.rs-sql-format")
            .map(|f| match f.location {
                Location::File { line, .. } => line,
                _ => None,
            })
            .collect();
        assert_eq!(
            sql_lines,
            vec![Some(1), Some(5), Some(6), Some(7), Some(8)],
            "{findings:?}"
        );

        let neg = concat!(
            "conn.execute(\"SELECT * FROM users WHERE id = ?1\", [id])?;\n",
            "let msg = format!(\"cargo update -p {name} --precise {to}\");\n",
            "let ui = format!(\"please select from the menu: {}\", item);\n",
            "let ui2 = format!(\"Select a file from {}\", dir);\n",
            "let escaped = format!(\"SELECT * FROM t WHERE x = '{{literal}}'\");\n",
            "let ignored = format",
            "!(\"SELECT * FROM users WHERE id = {}\", id); // reddog:ignore\n",
        );
        let neg_findings = scan_text("routes/safe.rs", neg);
        assert!(neg_findings.is_empty(), "{neg_findings:?}");
    }

    #[test]
    fn rust_cmd_shell_positive_and_negative() {
        let pos = concat!(
            "let o1 = Command",
            "::new(\"sh\").arg(\"-c\").arg(&cmd).output();\n",
            "let o2 = Command",
            "::new(\"sh\").arg(path).output();\n",
            "let o3 = Command",
            "::new(\"/bin/bash\")\n",
            "    .args([\"-c\", &script])\n",
            "    .status();\n",
            "let mut c = Command",
            "::new(\"cmd\");\n",
            "c.arg(\"/C\").arg(&user_input);\n",
        );
        let findings = scan_text("routes/ping.rs", pos);
        let lines: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "sast.rs-cmd-shell")
            .map(|f| match f.location {
                Location::File { line, .. } => line,
                _ => None,
            })
            .collect();
        assert_eq!(
            lines,
            vec![Some(1), Some(2), Some(3), Some(6)],
            "{findings:?}"
        );

        let neg = concat!(
            "let a = Command",
            "::new(\"sh\").arg(\"-c\").arg(\"echo ok\").output();\n",
            "let b = Command",
            "::new(\"bash\").args([\"-c\", \"ls -la\"]).status();\n",
            "let c = Command::new(\"docker\").arg(&image).output();\n",
            "let d = Command::new(bin).args(args).output();\n",
            "let e = Command",
            "::new(\"sh\").arg(&cmd).output(); // reddog:ignore\n",
        );
        let neg_findings = scan_text("runner.rs", neg);
        assert!(neg_findings.is_empty(), "{neg_findings:?}");
    }

    #[test]
    fn rust_path_traversal_positive_and_negative() {
        let pos = concat!(
            "pub async fn download(Query(q): Query<DownloadQ>) {\n",
            "    let base = PathBuf::from(\"public/docs\");\n",
            "    let target = base.join(&q.file);\n",
            "    let _ = std::fs::read(&target);\n",
            "}\n",
            "pub async fn upload(mut mp: Multipart) {\n",
            "    let name = field.file_name().unwrap_or(\"up.bin\").to_string();\n",
            "    let dest = PathBuf::from(\"uploads\").join(&name);\n",
            "    let _ = std::fs::write(&dest, b\"x\");\n",
            "}\n",
        );
        let findings = scan_text("routes/files.rs", pos);
        let lines: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "sast.rs-path-traversal")
            .map(|f| match f.location {
                Location::File { line, .. } => line,
                _ => None,
            })
            .collect();
        assert_eq!(lines, vec![Some(3), Some(8)], "{findings:?}");

        let neg = concat!(
            "pub async fn download_safe(Query(q): Query<DownloadQ>) {\n",
            "    let base = PathBuf::from(\"public/docs\").canonicalize().unwrap();\n",
            "    let target = base.join(&q.file).canonicalize().unwrap();\n",
            "    if !target.starts_with(&base) { return; }\n",
            "    let _ = std::fs::read(&target);\n",
            "}\n",
            "pub async fn upload_safe(mut mp: Multipart) {\n",
            "    let raw = field.file_name().unwrap_or(\"up.bin\");\n",
            "    let safe = Path::new(raw).file_name().unwrap();\n",
            "    let dest = PathBuf::from(\"uploads\").join(safe);\n",
            "    let _ = std::fs::write(&dest, b\"x\");\n",
            "}\n",
            "pub fn cli_helper(out_dir: &Path, id: &str) {\n",
            "    let p = out_dir.join(id);\n",
            "    let _ = std::fs::read(&p);\n",
            "}\n",
        );
        let neg_findings = scan_text("routes/safe.rs", neg);
        assert!(neg_findings.is_empty(), "{neg_findings:?}");
    }
}
