# Benchmark Integrity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** Make RedDog's local benchmark a trustworthy, fail-closed regression gate.
**Architecture:** Retain engine::execute as the only scan entry point. Validate a frozen labelled manifest, run explicit scanner sets in isolated temporary directories, score raw findings with one-to-one maximum matching, and expose deterministic counts and gate outcomes.
**Tech Stack:** Rust edition 2024, MSRV 1.88, anyhow, serde, toml, clap, tempfile, existing GitHub Actions.
**Spec:** The proposed scope and acceptance criteria below are the draft specification for this plan; no implementation or approval is implied.

## Global Constraints
- Preserve existing uncommitted work, including src/bench.rs, taint.rs, Cargo.toml, README and CI. Re-read HEAD and diff before execution; concurrent edits were observed.
- Never reset, stash, overwrite, commit or push unrelated work. Commit task-specific changes only with user authorization; no push without explicit instruction.
- No new dependencies for Phase 1. Preserve Rust 1.88 minimum, Windows and Linux.
- Use engine::execute; do not bypass scan authorization. No host/network targets, live exploit execution, real secrets or external downloads in Phase 1.
- Preserve --offline behavior, scanner defaults for ordinary scan, fingerprints, stdout JSON contract, and existing report compatibility.
- Use labelled synthetic fixtures, not production repositories; never tune labels to match scanner output.
- Existing baseline is 145 passed, TP=6 FP=0 FN=0 in the earlier run only. Re-run after concurrent edits.
- The latest inspected bench already uses maximum matching, tempfile, explicit scanner-completion checks, and CI gate. Keep those implementations if tests prove their behavior.
- Proposed exit contract: 0 valid pass, 2 valid threshold failure, 1 invalid manifest or incomplete benchmark. No numeric passing score on invalid runs.
- Phase 1 measures finding-level precision/recall, not whole-program false-positive rate or enterprise certification.

## Review Focus
1. Overlapping broad/narrow labels and reversed input order: maximal one-to-one TP, task 2.
2. Empty labels and zero denominator: no wildcard or vacuous perfect score, tasks 1/2.
3. Suppressions, baselines and duplicate markers hiding false positives: raw evidence remains scored, task 2.
4. Scanner disabled, skipped, partial or failed: cannot appear as clean, task 3.
5. Path ambiguity, symlink escape and Windows separators: exact fixture-relative path identity, task 1.

## File Map
- src/bench.rs: manifest validation, matching, scoring and orchestration; colocated unit tests. Split only if needed; retain existing interfaces.
- bench/example.toml: explicit scanner names and fixture labels.
- bench/fixtures/: synthetic positives and negatives.
- tests/bench_cli.rs: process-level CLI contract using std::process::Command and CARGO_BIN_EXE_reddog.
- .github/workflows/ci.yml: Windows/Linux regression gate, JSON evidence.
- README.md: metric definitions, limitations and command examples.

### Task 0: Reconcile existing implementation
- [ ] Run git status --short --branch, git diff --stat, git diff, and inspect untracked bench files (do not print credential values).
- [ ] Run cargo fmt --check; cargo clippy --locked --all-targets -- -D warnings; cargo test --locked; cargo run --locked -- bench --json --min-recall 1 --min-precision 1. Capture exit codes individually.
- [ ] Compare current code and test names with the tasks below; reuse verified work instead of duplicating it. Stop writing if another agent edits the same files; coordinate ownership.
- [ ] Record baseline counts and source revision plus working-tree state in review notes. No code changes in Task 0.

### Task 1: Strict manifest and path identity
**Files:** src/bench.rs, bench/example.toml.
**Interfaces:** fn validate_manifest(manifest: &Manifest, base: &Path) -> Result<()>; fn normalize_fixture_path(root: &Path, path: &str) -> Result<String>; retain resolve_scanners(&Fixture) -> Result<Vec<ScannerId>>.
- [ ] Add unit tests manifest_rejects_empty_identity (expectation with neither nonblank rule_id nor CVE -> Err); manifest_rejects_duplicate_fixture_names; manifest_rejects_duplicate_scanners; manifest_rejects_empty_scanner_set; manifest_rejects_duplicate_labels; manifest_rejects_root_escape (parent traversal and symlink pointing outside -> Err); fixture_path_normalizes_windows_separators (src\\app.js -> src/app.js); fixture_path_is_exact (app.js does not match backup/app.js); manifest_accepts_explicit_negative_fixture (expect=[] with explicit scanners -> Ok).
- [ ] Run cargo test --locked bench::tests and confirm new regressions fail for intended reasons; preexisting passing tests are evidence, not required to fail.
- [ ] Implement validate_manifest before scanning. Canonicalize the manifest parent and fixture root; reject absolute or escaped fixture directories and symlink escapes. Validate named scanners with existing registry and external flags; Phase 1 suite uses built-ins only. Reject empty labels except an explicitly negative fixture with zero expectations; permit optional severity as qualifier. Add optional line: Option<u32> to Expectation for distinct same-rule/path labels, reject zero line. For Location::File match normalized exact path, optional line; for non-file locations use exact rule/CVE, no path matching. Preserve case and reject ambiguous paths rather than guessing.
- [ ] Run cargo test --locked bench::tests and the shipped benchmark. Existing six expected findings remain matched.
- [ ] Review task diff; authorized commit only: git add src/bench.rs bench/example.toml; git commit -m "bench: validate labelled manifests and paths".

### Task 2: Scoring semantics and matching
**Files:** src/bench.rs.
**Interfaces:** retain score_fixture(&Fixture, &[Finding]) -> FixtureScore and aggregate(&[FixtureScore], Option<f64>, Option<f64>) -> Score; change matching to use normalized fixture-relative paths from task 1 (pass root to score_fixture if needed; update all callers and tests together). Use Option<f64> for undefined recall, precision and F1 in FixtureScore/Score.
- [ ] Add tests maximum_matching_is_order_independent (broad rule label and high-only label; high and low findings; TP=2 in both orders); suppressed_extra_is_counted (one labelled plus one suppressed unlabelled -> TP=1 FP=1); duplicate_marker_does_not_hide_extra (same expected counts); baseline_extra_is_counted; empty_predictions_with_positive_labels (TP=0 FN=1 recall=Some(0), precision=None, F1=Some(0)); negative_only_clean (TP=FP=FN=0, recall/precision/F1=None); negative_only_noisy (FP=1, precision=Some(0), recall=None, F1=Some(0)); undefined_metric_cannot_pass_requested_gate; aggregate_micro_counts (TP=2 FP=1 FN=1 -> precision=recall=F1=2/3).
- [ ] Run cargo test --locked bench::tests; record failure for new semantics.
- [ ] Retain existing maximum bipartite matching if verified; each expectation and finding is used at most once. Count all returned findings, including suppressed/baseline/duplicate-marked entries, as raw evidence; do not let status flags change detection scores. Unmatched findings = FP, unmatched labels = FN. Define recall=TP/(TP+FN), precision=TP/(TP+FP), F1=2TP/(2TP+FP+FN); denominator zero => None. Render undefined as null in JSON and N/A in text. Requested threshold on None fails. Gate on micro counts, not average per-fixture percentages. Keep raw finding-level semantics explicitly documented; cross-engine dedup evaluation is a later separate metric.
- [ ] Run cargo test --locked bench::tests and verify fixture scores manually against labels.
- [ ] Review diff and only commit with authorization.

### Task 3: Fail-closed execution and isolated configuration
**Files:** src/bench.rs, tests/bench_cli.rs.
**Interfaces:** fn validate_runs(scanners: &[ScannerId], runs: &[crate::model::ScannerRun]) -> Result<()>; retain async scan_fixture signature and existing tempfile lifecycle.
- [ ] Add unit tests missing_scanner_invalid, skipped_scanner_invalid, partial_scanner_invalid, failed_scanner_invalid, all_requested_completed_valid; add CLI tests invalid_manifest_exit_one, disabled_scanner_exit_one (temporary config skips sast), threshold_failure_exit_two (synthetic valid fixture with intentionally missed label), successful_bench_json_exit_zero (parse stdout as one JSON document).
- [ ] Run cargo test --locked bench::tests; cargo test --locked --test bench_cli. Confirm missing behavior fails.
- [ ] Reuse current completion checks; require one completed run per explicitly selected scanner, reject unexpected or duplicate run identities and missing/incomplete runs. Prevent user suppression/baseline config from changing raw scores; reject requested scanners disabled by config. Force offline and DockerMode::Never as today, native third-party not part of the default suite. Do not change ordinary scan config. Use fresh temp workspace; diagnostic errors stderr, nonzero exit, no valid-looking aggregate on invalid scan.
- [ ] Run both test commands and verify exit codes 0, 1, 2 as specified. No host/network operations.
- [ ] Review diff and only commit with authorization.

### Task 4: Negative fixtures and cross-platform CI evidence
**Files:** bench/example.toml, bench/fixtures/, tests/bench_cli.rs, .github/workflows/ci.yml, README.md.
**Interfaces:** reuse manifest format and CLI contracts from tasks 1-3.
- [ ] Add explicit clean JS fixture and clean secrets fixture. Labels must be written before scanning, using safe synthetic values only. Include separate CLI test shipped_suite_has_positive_and_negative_fixtures with >=6 original positive labels and >=2 explicit negative fixtures, and assert no FP/FN in shipped smoke suite.
- [ ] Run benchmark and record actual results. Do not delete labels or suppress findings to pass; scanner defects become separate TDD fixes.
- [ ] Keep existing Windows/Linux matrix; run cargo fmt --check, cargo clippy --locked --all-targets -- -D warnings, cargo test --locked, cargo run --locked -- bench --min-recall 1 --min-precision 1. Produce JSON evidence in CI; ensure gate exit code is preserved before any upload. Document how to reproduce results and metric limitations. Do not claim remote CI passed until its run is observed.
- [ ] Verify local commands and review README/CI diff. On each platform, smoke suite gate requires TP>=6, FP=0, FN=0 and all explicit scanners completed. Public benchmark metrics are not subject to the synthetic 100% target.
- [ ] Review changes and only commit with authorization.

## Phase 1 Acceptance
- All existing and added tests pass; fmt and clippy clean; release build succeeds with cargo build --locked --release.
- Benchmark smoke suite: at least 6 positive labels plus at least 2 explicit clean fixtures; TP equals positive labels; FP=FN=0.
- Invalid manifests and incomplete scanner runs fail closed; valid failed thresholds exit 2.
- Matching order invariance and raw evidence accounting tested; undefined metrics are not represented as 100%.
- JSON output machine-readable, no secret values, offline by design, isolated outputs.
- Windows local results recorded; Linux and Windows CI evidence required before cross-platform release claim.
- No claim of enterprise-level detection accuracy based on these fixtures.

## Subsequent independent plans (proposed, not approved)
2. Detection quality: separate SAST/secret regression corpus by language and CWE; positives and negatives; review labels independently and report per-class counts.
3. Public benchmark adapters: verify official OWASP Benchmark and NIST SARD/Juliet datasets, license, revision, expected labels and language mapping before implementation; calculate case-level TP/FP/FN/TN and report unsupported cases separately. Hold out evaluation set; publish provenance and coverage.
4. SCA: frozen package/version/PURL inventory and offline advisory snapshot, known vulnerable and non-vulnerable versions, alias normalization, SBOM and license evidence; separate dependency detection from advisory matching. Dependency-Track integration only if a real use case and testable API contract exist.
5. Host/network: authorized isolated test lab only, service inventory and non-invasive configuration checks; no production scans by default; distinguish unreachable from clean.
6. Policy/audit: explicit policy versions, approval/suppression expiry, audit evidence, role model if multi-user deployment is approved. Preserve existing triage and CLI contracts.
7. Comparator: same source commit, scanner scope, advisory date, tool/rule/database versions; compare Semgrep/Trivy/Gitleaks only after verified setup; Black Duck requires actual same-scope exports and does not itself constitute ground truth.
8. Release: reproducible locked build, CI matrix, signed release design, offline and security verification, documented limitations.

## Handoff
Draft for review. Recommend native execution through ChatGPTMCP because tasks share src/bench.rs and concurrent edits were observed; independent review before release is desirable. Do not begin implementation, stage, commit or push based on this plan alone.
