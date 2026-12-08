//! GitHub Actions workflow checks for the `iac` scanner: script injection,
//! untrusted checkout under `pull_request_target`, unpinned third-party
//! actions and over-broad token permissions.

use std::sync::LazyLock;

use regex::Regex;

use super::iac::make_finding;
use crate::model::{Finding, Severity};

/// Attacker-controlled expression contexts (issue/PR titles and bodies,
/// branch names, commit messages, comments).
const UNTRUSTED: &str = r"github\.(?:head_ref|event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)|comment\.body|review\.body|review_comment\.body|pages\.[^}]*\.page_name|commits\.[^}]*\.(?:message|author\.(?:email|name))|head_commit\.(?:message|author\.(?:email|name))|discussion\.(?:title|body)|workflow_run\.(?:head_branch|head_commit\.message|display_title)))";

pub fn is_workflow_path(path: &str) -> bool {
    let p = path.replace('\\', "/");
    (p.contains(".github/workflows/") || p.ends_with("action.yml") || p.ends_with("action.yaml"))
        && (p.ends_with(".yml") || p.ends_with(".yaml"))
}

pub fn scan(path: &str, text: &str) -> Vec<Finding> {
    static USES: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^\s*(?:-\s*)?uses\s*:\s*["']?([^\s"'#]+)"#).expect("valid regex")
    });
    static SHA_REF: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"@[0-9a-f]{40}$").expect("valid regex"));
    static INJECTION: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(&format!(r"\$\{{\{{\s*{UNTRUSTED}\s*\}}\}}")).expect("valid regex")
    });
    static RUN_KEY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(\s*)(?:-\s*)?(run|script)\s*:\s*(.*)$").expect("valid regex")
    });
    static WRITE_ALL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*permissions\s*:\s*write-all\b").expect("valid regex"));
    static PRT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?m)^\s*-?\s*pull_request_target\b|^on\s*:.*pull_request_target")
            .expect("valid regex")
    });
    static HEAD_CHECKOUT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*ref\s*:\s*.*github\.(?:event\.pull_request\.head\.(?:sha|ref)|head_ref)")
            .expect("valid regex")
    });

    let pull_request_target = PRT.is_match(text);
    let mut findings = Vec::new();
    // Indentation of the current `run:` / `script:` block scalar, if inside one.
    let mut script_indent: Option<usize> = None;

    for (idx, raw) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let line = raw.trim_end_matches('\r');
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(base) = script_indent
            && indent <= base
        {
            script_indent = None;
        }
        if trimmed.starts_with('#') || line.contains("reddog:ignore") {
            continue;
        }

        let mut in_script = script_indent.is_some();
        if let Some(c) = RUN_KEY.captures(line) {
            let rest = c[3].trim();
            if rest.starts_with('|') || rest.starts_with('>') {
                script_indent = Some(c[1].len());
            } else {
                in_script = true;
            }
        }
        if in_script && INJECTION.is_match(line) {
            findings.push(make_finding(
                path,
                Some(line_no),
                "iac-gha-script-injection",
                Severity::High,
                "Untrusted input expanded into a workflow script",
                "An attacker-controlled value (PR/issue title or body, branch name, commit message) is \
                 substituted into a shell or script before it runs, so crafted text executes as code.",
                "Pass the value through an environment variable (`env: TITLE: ${{ ... }}`) and use \"$TITLE\" in the script.",
            ));
        }

        if let Some(c) = USES.captures(line) {
            let r = &c[1];
            let local = r.starts_with("./") || r.starts_with("docker://");
            let first_party = r.starts_with("actions/") || r.starts_with("github/");
            if !local && r.contains('@') && !SHA_REF.is_match(r) {
                let (sev, who) = if first_party {
                    (Severity::Info, "GitHub-owned")
                } else {
                    (Severity::Low, "third-party")
                };
                findings.push(make_finding(
                    path,
                    Some(line_no),
                    "iac-gha-unpinned-action",
                    sev,
                    "Action not pinned to a commit SHA",
                    format!("`{r}` is a {who} action referenced by a movable tag or branch; whoever controls it can change the code your workflow runs."),
                    "Pin to the full 40-character commit SHA and keep the tag in a comment (`uses: owner/repo@<sha> # v1.2.3`).",
                ));
            }
        }

        if WRITE_ALL.is_match(line) {
            findings.push(make_finding(
                path,
                Some(line_no),
                "iac-gha-write-all",
                Severity::Medium,
                "Workflow token has write access to everything",
                "`permissions: write-all` gives every step a GITHUB_TOKEN that can push code, publish releases and change settings.",
                "Grant only the scopes the job needs, e.g. `permissions: { contents: read }`.",
            ));
        }

        if pull_request_target && HEAD_CHECKOUT.is_match(line) {
            findings.push(make_finding(
                path,
                Some(line_no),
                "iac-gha-prt-checkout",
                Severity::High,
                "pull_request_target checks out untrusted pull request code",
                "The workflow runs with repository secrets and a write token, then checks out the PR head; \
                 building or running that code lets any fork author steal secrets.",
                "Use `pull_request` for building untrusted code, or keep the `pull_request_target` job from running PR code.",
            ));
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_workflow_risks() {
        let wf = concat!(
            "on: pull_request_target\n",
            "permissions: write-all\n",
            "jobs:\n",
            "  build:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: actions/checkout@v4\n",
            "        with:\n",
            "          ref: ${{ github.event.pull_request.head.sha }}\n",
            "      - uses: someone/tool@main\n",
            "      - run: echo \"${{ github.event.pull_request.title }}\"\n",
            "      - run: |\n",
            "          git log\n",
            "          echo ${{ github.head_ref }}\n",
            "      - uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea\n",
            "        with:\n",
            "          script: console.log('${{ github.event.issue.body }}')\n",
        );
        let f = scan(".github/workflows/ci.yml", wf);
        let count = |id: &str| f.iter().filter(|x| x.rule_id == id).count();
        assert_eq!(count("iac-gha-script-injection"), 3, "{f:#?}");
        assert_eq!(count("iac-gha-unpinned-action"), 2);
        assert_eq!(count("iac-gha-write-all"), 1);
        assert_eq!(count("iac-gha-prt-checkout"), 1);
        let third = f
            .iter()
            .find(|x| {
                x.rule_id == "iac-gha-unpinned-action" && x.description.contains("someone/tool")
            })
            .unwrap();
        assert_eq!(third.severity, Severity::Low);
    }

    #[test]
    fn safe_workflow_is_quiet() {
        let wf = concat!(
            "on: pull_request\n",
            "permissions:\n",
            "  contents: read\n",
            "jobs:\n",
            "  build:\n",
            "    steps:\n",
            "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7\n",
            "      - uses: ./\n",
            "      - env:\n",
            "          TITLE: ${{ github.event.pull_request.title }}\n",
            "        run: echo \"$TITLE\" ${{ github.sha }}\n",
        );
        assert!(scan(".github/workflows/ci.yml", wf).is_empty());
        assert!(is_workflow_path(".github/workflows/ci.yml"));
        assert!(is_workflow_path("action.yml"));
        assert!(!is_workflow_path("deploy/app.yml"));
    }
}
