use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};

fn run_json(command: &mut Command) -> Value {
    let output = command.output().expect("run reddog");
    assert!(
        output.status.success(),
        "reddog exited with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("read reddog JSON from stdout")
}

fn run_offline_sca(format: &str) {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("bench/sca");
    let workspace = tempfile::tempdir().expect("create isolated output directory");
    let summary = run_json(
        Command::new(env!("CARGO_BIN_EXE_reddog"))
            .current_dir(workspace.path())
            .args([
                "scan",
                "-m",
                "code",
                "--offline",
                "--no-external",
                "--docker",
                "never",
                "--strict",
                "--only",
                "deps,sbom",
                "--sbom-format",
                format,
                "--format",
                "json",
                "--json",
            ])
            .arg("--path")
            .arg(fixture.join("project"))
            .arg("--intel-dir")
            .arg(fixture.join("intel"))
            .arg("--out-dir")
            .arg(workspace.path()),
    );
    let report_path = summary["reports"][0].as_str().expect("scan report path");
    let report: Value = serde_json::from_slice(&fs::read(report_path).expect("read scan report"))
        .expect("parse scan report");

    let runs = report["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 2);
    for scanner in ["deps", "sbom"] {
        assert!(
            runs.iter()
                .any(|run| run["scanner"] == scanner && run["status"]["state"] == "completed")
        );
    }

    // The same advisory has two IDs; only the introduced version is affected.
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert_eq!(finding["scanner"], "deps");
    assert_eq!(finding["rule_id"], "GHSA-reddog-fixture-0001");
    assert_eq!(finding["cve"], json!(["CVE-9999-0001"]));
    assert_eq!(finding["location"]["name"], "reddog-fixture-core");
    assert_eq!(finding["location"]["version"], "1.1.0");

    let sbom = summary["artifacts"][0]
        .as_str()
        .expect("generated SBOM path");
    let comparison = run_json(
        Command::new(env!("CARGO_BIN_EXE_reddog"))
            .args(["compare-sbom", "--reference"])
            .arg(fixture.join("reference.cdx.json"))
            .args(["--candidate", sbom, "--candidate-report", report_path]),
    );
    assert_eq!(comparison["reference_coverage"], 1.0);
    assert_eq!(
        comparison["matched"],
        json!([
            "pkg:npm/reddog-fixture-core@1.0.0",
            "pkg:npm/reddog-fixture-core@1.1.0",
            "pkg:npm/reddog-fixture-core@1.2.0",
            "pkg:npm/reddog-fixture-other@1.1.0"
        ])
    );
    for side in [
        "reference_only",
        "candidate_only",
        "reference_unmatchable",
        "candidate_unmatchable",
    ] {
        assert_eq!(comparison["counts"][side], 0, "{side}");
    }
    assert_eq!(
        comparison["advisory_inputs"]["candidate_scan"]["deps_completed"],
        true
    );
    assert!(
        comparison["advisory_comparison"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["purl"] == "pkg:npm/reddog-fixture-core@1.1.0"
                && entry["shared_ids"] == json!(["CVE-9999-0001"]))
    );
}

#[test]
fn offline_sca_and_cyclonedx_match_the_reference() {
    run_offline_sca("cyclonedx");
}

#[test]
fn offline_sca_and_spdx_match_the_reference() {
    run_offline_sca("spdx-json");
}
