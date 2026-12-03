//! Native git-history secret scan. Finds credentials that were committed in
//! the past even when they no longer exist in the working tree, which a
//! filesystem-only scan cannot see.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::model::{Finding, Location};

/// One commit's added lines for a single file. Only additions are scanned:
/// a secret that was deleted in the same commit never existed in history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddedChunk {
    pub commit: String,
    pub author: String,
    pub date: String,
    pub path: String,
    pub text: String,
}

/// `--format` takes an optional value, so the format must be attached with `=`.
const LOG_FORMAT_ARG: &str = "--format=commit:%H%x09%an%x09%aI";
const MAX_OUTPUT_BYTES: usize = 64 * 1024 * 1024;
const REMEDIATION: &str = "Rotate the credential; removing it from HEAD does not remove it from \
                           history (use git filter-repo and force-push only with team agreement).";

/// Parses `git log -p --unified=0 --format=commit:%H%x09%an%x09%aI` output.
pub fn parse_log_patch(output: &str) -> Vec<AddedChunk> {
    let mut chunks = Vec::new();
    let mut commit: Option<(String, String, String)> = None;
    let mut path: Option<String> = None;
    let mut added: Vec<String> = Vec::new();

    for raw in output.lines() {
        let line = raw.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("commit:") {
            flush(&mut chunks, commit.as_ref(), path.as_ref(), &mut added);
            let mut parts = rest.split('\t');
            let hash = parts.next().unwrap_or_default().trim().to_string();
            let author = parts.next().unwrap_or_default().trim().to_string();
            let date = parts.next().unwrap_or_default().trim().to_string();
            commit = Some((hash, author, date));
            path = None;
            continue;
        }
        if let Some(rest) = line.strip_prefix("+++ ") {
            flush(&mut chunks, commit.as_ref(), path.as_ref(), &mut added);
            path = parse_patch_path(rest);
            continue;
        }
        // Hunk headers and metadata are never content.
        if line.starts_with("@@") || line.starts_with("diff --git ") {
            continue;
        }
        if let Some(text) = line.strip_prefix('+') {
            // `+++` is the file header, already handled above; a line that
            // still starts with `++` here is an added line whose content
            // begins with `++`.
            if text.starts_with("++") {
                continue;
            }
            if path.is_some() {
                added.push(text.to_string());
            }
        }
    }
    flush(&mut chunks, commit.as_ref(), path.as_ref(), &mut added);
    chunks
}

fn flush(
    out: &mut Vec<AddedChunk>,
    commit: Option<&(String, String, String)>,
    path: Option<&String>,
    added: &mut Vec<String>,
) {
    if let (Some((hash, author, date)), Some(path), false) = (commit, path, added.is_empty()) {
        out.push(AddedChunk {
            commit: hash.clone(),
            author: author.clone(),
            date: date.clone(),
            path: path.clone(),
            text: added.join("\n"),
        });
    }
    added.clear();
}

/// `+++ b/src/x.rs` becomes `src/x.rs`; `/dev/null` (deletion) yields None.
/// Git may quote paths containing spaces or non-ASCII bytes.
fn parse_patch_path(rest: &str) -> Option<String> {
    let rest = rest.trim();
    let rest = rest.strip_prefix("b/").unwrap_or(rest);
    let raw = rest.trim_matches('"');
    if raw.is_empty() || raw == "/dev/null" {
        return None;
    }
    Some(raw.to_string())
}

/// Scans the history of `root` and reports secrets that appear in added lines.
#[allow(dead_code)]
pub fn scan_repo(
    root: &Path,
    max_commits: usize,
    timeout: Duration,
) -> anyhow::Result<Vec<Finding>> {
    if !root.join(".git").exists() {
        return Ok(Vec::new());
    }
    let output = run_git_log(root, max_commits, timeout)?;
    let chunks = parse_log_patch(&String::from_utf8_lossy(&output));
    Ok(findings_from_chunks(&chunks))
}

#[allow(dead_code)]
fn findings_from_chunks(chunks: &[AddedChunk]) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    for chunk in chunks {
        let env_file = super::secrets::is_env_file(Path::new(&chunk.path));
        for finding in
            super::secrets::scan_text_as("git-history", &chunk.path, &chunk.text, env_file)
        {
            out.push(annotate(finding, chunk));
        }
    }
    // git log is newest-first, so the last occurrence of a fingerprint is the
    // oldest commit. Keeping it makes the location stable across rescans.
    let mut deduped: Vec<Finding> = Vec::new();
    for finding in out {
        match deduped
            .iter()
            .position(|f| f.fingerprint == finding.fingerprint)
        {
            Some(i) => deduped[i] = finding,
            None => deduped.push(finding),
        }
    }
    deduped
}

#[allow(dead_code)]
fn annotate(mut finding: Finding, chunk: &AddedChunk) -> Finding {
    // The location shown in reports names the commit, but identity must stay
    // the one inherited from the secret scan so baselines keep matching.
    let fingerprint = finding.fingerprint.clone();
    let short: String = chunk.commit.chars().take(8).collect();
    finding.location = Location::File {
        path: format!("{}@{short}", chunk.path),
        line: None,
    };
    finding.fingerprint = fingerprint;
    finding.description = format!(
        "{}\nCommit {} by {} at {}",
        finding.description, chunk.commit, chunk.author, chunk.date
    );
    finding.remediation = Some(REMEDIATION.to_string());
    finding
}

#[allow(dead_code)]
fn run_git_log(root: &Path, max_commits: usize, timeout: Duration) -> anyhow::Result<Vec<u8>> {
    let mut child = Command::new("git")
        .args([
            "-c",
            "core.pager=cat",
            "-c",
            "diff.external=",
            "-c",
            "core.fsmonitor=",
            "-C",
        ])
        .arg(root)
        .args([
            "log",
            "--all",
            "-p",
            "--no-color",
            "--no-ext-diff",
            "--unified=0",
            LOG_FORMAT_ARG,
            "-n",
        ])
        .arg(max_commits.to_string())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("git log produced no stdout handle"))?;
    let stderr = child.stderr.take();
    let reader = std::thread::spawn(move || read_capped(stdout));
    let err_reader = stderr.map(|e| std::thread::spawn(move || read_capped(e)));

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            if let Some(h) = err_reader {
                let _ = h.join();
            }
            anyhow::bail!("git log timed out after {timeout:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    };

    let (stdout, truncated) = reader
        .join()
        .map_err(|_| anyhow::anyhow!("git log stdout reader panicked"))??;
    if truncated {
        eprintln!(
            "warning: git history output exceeded {} MiB and was truncated",
            MAX_OUTPUT_BYTES / (1024 * 1024)
        );
    }
    if !status.success() {
        let stderr = err_reader
            .and_then(|h| h.join().ok())
            .and_then(Result::ok)
            .map(|(bytes, _)| String::from_utf8_lossy(&bytes).trim().to_string())
            .unwrap_or_default();
        anyhow::bail!("git log failed ({status}): {stderr}");
    }
    Ok(stdout)
}

fn read_capped(mut reader: impl Read) -> std::io::Result<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    let mut buf = [0u8; 64 * 1024];
    let mut truncated = false;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok((out, truncated));
        }
        if out.len() >= MAX_OUTPUT_BYTES {
            truncated = true;
            continue;
        }
        let room = MAX_OUTPUT_BYTES - out.len();
        let take = room.min(n);
        out.extend_from_slice(&buf[..take]);
        if take < n {
            truncated = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATCH: &str = concat!(
        "commit:1111111111111111111111111111111111111111\tAlice\t2024-01-02T03:04:05+00:00\n",
        "diff --git a/config.txt b/config.txt\n",
        "index 1111111..2222222 100644\n",
        "--- a/config.txt\n",
        "+++ b/config.txt\n",
        "@@ -0,0 +1,2 @@\n",
        "+aws_key = \"REDACTED_KEY_VALUE\"\n",
        "+region = \"us-east-1\"\n",
        "diff --git a/README.md b/README.md\n",
        "--- a/README.md\n",
        "+++ b/README.md\n",
        "@@ -1,0 +1,1 @@\n",
        "+docs only\n",
        "commit:2222222222222222222222222222222222222222\tBob\t2024-02-03T04:05:06+00:00\n",
        "diff --git a/config.txt b/config.txt\n",
        "deleted file mode 100644\n",
        "--- a/config.txt\n",
        "+++ /dev/null\n",
        "@@ -1,2 +0,0 @@\n",
        "-aws_key = \"REDACTED_KEY_VALUE\"\n",
        "-region = \"us-east-1\"\n",
        "diff --git a/src/app.ts b/src/app.ts\n",
        "--- a/src/app.ts\n",
        "+++ b/src/app.ts\n",
        "@@ -1,0 +1,1 @@\n",
        "+const token = \"sample-token-value\";\n",
    );

    #[test]
    fn parses_added_lines_per_commit_and_file() {
        let chunks = parse_log_patch(PATCH);
        assert_eq!(chunks.len(), 3, "{chunks:#?}");

        assert_eq!(chunks[0].commit, "1111111111111111111111111111111111111111");
        assert_eq!(chunks[0].author, "Alice");
        assert_eq!(chunks[0].date, "2024-01-02T03:04:05+00:00");
        assert_eq!(chunks[0].path, "config.txt");
        assert_eq!(
            chunks[0].text,
            "aws_key = \"REDACTED_KEY_VALUE\"\nregion = \"us-east-1\""
        );

        assert_eq!(chunks[1].path, "README.md");
        assert_eq!(chunks[1].text, "docs only");

        // The deletion commit contributes nothing: /dev/null is ignored and
        // removed (`-`) lines are never scanned.
        assert_eq!(chunks[2].commit, "2222222222222222222222222222222222222222");
        assert_eq!(chunks[2].path, "src/app.ts");
        assert_eq!(chunks[2].text, "const token = \"sample-token-value\";");
    }

    #[test]
    fn excludes_file_headers_and_deleted_files() {
        let patch = concat!(
            "commit:3333333333333333333333333333333333333333\tCarol\t2024-03-04T05:06:07+00:00\n",
            "diff --git a/gone.txt b/gone.txt\n",
            "--- a/gone.txt\n",
            "+++ /dev/null\n",
            "@@ -1,1 +0,0 @@\n",
            "-secret = \"not-added\"\n",
        );
        assert!(parse_log_patch(patch).is_empty());
    }

    #[test]
    fn empty_input_yields_no_chunks() {
        assert!(parse_log_patch("").is_empty());
    }

    #[test]
    fn scans_committed_then_deleted_secret() {
        if Command::new("git")
            .arg("--version")
            .output()
            .map(|o| !o.status.success())
            .unwrap_or(true)
        {
            return; // git unavailable: skip
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("reddog-git-history-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp repo");

        let result = (|| -> anyhow::Result<Vec<Finding>> {
            run_git(&dir, &["init", "--quiet"])?;
            // The literal key is never present in this source file.
            let suffix: String = (0..16).map(|i| char::from(b'A' + (i % 26) as u8)).collect();
            let key = format!("AKIA{suffix}");
            std::fs::write(dir.join("config.txt"), format!("aws_key = \"{key}\"\n"))?;
            run_git(&dir, &["add", "-A"])?;
            commit(&dir, "add config")?;
            std::fs::remove_file(dir.join("config.txt"))?;
            run_git(&dir, &["add", "-A"])?;
            commit(&dir, "delete config")?;
            scan_repo(&dir, 50, Duration::from_secs(60))
        })();

        let _ = std::fs::remove_dir_all(&dir);
        let findings = result.expect("scan repo");
        let hit = findings
            .iter()
            .find(|f| match &f.location {
                Location::File { path, .. } => path.starts_with("config.txt@"),
                _ => false,
            })
            .expect("secret from history reported");
        assert_eq!(hit.scanner, "git-history");
        assert!(hit.description.contains("Commit "));
        assert!(hit.remediation.is_some());
    }

    fn run_git(dir: &Path, args: &[&str]) -> anyhow::Result<()> {
        let status = Command::new("git")
            .args(["-C"])
            .arg(dir)
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        anyhow::ensure!(status.success(), "git {args:?} failed: {status}");
        Ok(())
    }

    fn commit(dir: &Path, message: &str) -> anyhow::Result<()> {
        let status = Command::new("git")
            .args(["-C"])
            .arg(dir)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "--quiet",
                "-m",
                message,
            ])
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        anyhow::ensure!(status.success(), "git commit failed: {status}");
        Ok(())
    }
}
