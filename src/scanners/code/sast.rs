//! Built-in static analysis (SAST) rule pack.
//!
//! Line-based regex rules scoped by file extension so no third-party scanner
//! binary (such as Semgrep) is required.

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
            r"\b(?:Md5|Sha1)::new\s*\(",
            Severity::Medium,
            "CWE-328",
            "Weak cryptographic hash algorithm (MD5/SHA-1)",
            "Use Sha256 or Blake3 for cryptographic digests.",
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
    out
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
}
