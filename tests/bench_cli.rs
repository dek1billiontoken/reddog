use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

fn reddog() -> Command {
    Command::new(env!("CARGO_BIN_EXE_reddog"))
}

fn temp_project() -> TempDir {
    tempfile::tempdir().expect("create temporary benchmark project")
}

fn write_fixture(root: &Path, name: &str, contents: &str) -> PathBuf {
    let dir = root.join(name);
    fs::create_dir_all(&dir).expect("create fixture directory");
    fs::write(dir.join("app.js"), contents).expect("write fixture source");
    dir
}

fn write_manifest(root: &Path, body: &str) -> PathBuf {
    let path = root.join("bench.toml");
    fs::write(&path, body).expect("write benchmark manifest");
    path
}

fn run_bench(root: &Path, manifest: &Path, extra: &[&str]) -> Output {
    let mut command = reddog();
    command
        .current_dir(root)
        .args(["bench", "--manifest"])
        .arg(manifest)
        .args(["--json"])
        .args(extra);
    command.output().expect("run reddog bench CLI")
}

fn fixture_manifest(name: &str, scanner: &str, expected: &str) -> String {
    format!(
        "[[fixture]]\nname = \"{name}\"\npath = \"fixtures/{name}\"\nscanners = [\"{scanner}\"]\n{expected}"
    )
}

fn parse_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout should be exactly one JSON document ({error}); stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[test]
fn successful_bench_json_uses_manifest_relative_fixture_paths() {
    let project = temp_project();
    let root = project.path();
    let manifest_dir = root.join("manifests");
    fs::create_dir_all(&manifest_dir).unwrap();
    write_fixture(
        &manifest_dir,
        "fixtures/clean",
        "function greet(name) { return String(name); }\n",
    );
    let manifest = write_manifest(
        &manifest_dir,
        &fixture_manifest("clean", "sast", "expect = []\n"),
    );
    fs::write(root.join("reddog.toml"), "skip = [\"sast\"]\n").unwrap();

    let output = run_bench(root, &manifest, &[]);

    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json(&output);
    assert_eq!(json["passed"], true);
    assert_eq!(json["aggregate"]["tp"], 0);
    assert_eq!(json["aggregate"]["fp"], 0);
    assert_eq!(json["aggregate"]["missed"], 0);
    assert_eq!(json["fixtures"][0]["name"], "clean");
}

#[test]
fn invalid_manifest_exits_one_without_score_json() {
    let project = temp_project();
    let root = project.path();
    let manifest = write_manifest(
        root,
        "[[fixture]]\nname = \"broken\"\npath = \"missing\"\nscanners = [\"sast\"]\nexpect = []\n",
    );

    let output = run_bench(root, &manifest, &[]);

    assert_eq!(output.status.code(), Some(1));
    assert!(
        output.stdout.is_empty(),
        "invalid run must not emit score JSON"
    );
    assert!(
        !output.stderr.is_empty(),
        "invalid manifest should explain the error on stderr"
    );
}

#[test]
fn config_disabling_selected_scanner_exits_one() {
    let project = temp_project();
    let root = project.path();
    write_fixture(
        root,
        "fixtures/disabled",
        "function greet(name) { return String(name); }\n",
    );
    let manifest = write_manifest(root, &fixture_manifest("disabled", "sast", "expect = []\n"));
    let config = root.join("config.toml");
    fs::write(&config, "skip = [\"sast\"]\n").unwrap();

    let output = run_bench(root, &manifest, &["--config", config.to_str().unwrap()]);

    assert_eq!(output.status.code(), Some(1));
    assert!(
        output.stdout.is_empty(),
        "disabled scanner must not emit score JSON"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("disabled by configuration"));
}

#[test]
fn threshold_failure_exits_two_and_reports_failed_score() {
    let project = temp_project();
    let root = project.path();
    write_fixture(
        root,
        "fixtures/missed",
        "function greet(name) { return String(name); }\n",
    );
    let manifest = write_manifest(
        root,
        &fixture_manifest(
            "missed",
            "sast",
            "[[fixture.expect]]\nrule_id = \"synthetic.expected.rule\"\npath = \"app.js\"\n",
        ),
    );

    let output = run_bench(root, &manifest, &["--min-recall", "1"]);

    assert_eq!(
        output.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json(&output);
    assert_eq!(json["passed"], false);
    assert_eq!(json["aggregate"]["tp"], 0);
    assert_eq!(json["aggregate"]["fp"], 0);
    assert_eq!(json["aggregate"]["missed"], 1);
}

#[test]
fn fully_clean_fixture_has_null_undefined_metrics() {
    let project = temp_project();
    let root = project.path();
    write_fixture(
        root,
        "fixtures/clean",
        "const label = 'ordinary text';\nmodule.exports = label;\n",
    );
    let manifest = write_manifest(root, &fixture_manifest("clean", "secrets", "expect = []\n"));

    let output = run_bench(root, &manifest, &[]);

    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json(&output);
    assert_eq!(json["aggregate"]["tp"], 0);
    assert_eq!(json["aggregate"]["fp"], 0);
    assert_eq!(json["aggregate"]["missed"], 0);
    for metric in ["recall", "precision", "f1"] {
        assert_eq!(json["aggregate"].get(metric), Some(&Value::Null));
        assert_eq!(json["fixtures"][0].get(metric), Some(&Value::Null));
    }

    let output = run_bench(root, &manifest, &["--min-precision", "0"]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(parse_json(&output)["passed"], false);
}

#[test]
fn shipped_suite_keeps_six_positive_labels_and_two_explicit_clean_fixtures() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("bench/example.toml");
    let source = fs::read_to_string(&manifest).expect("read shipped manifest");
    let parsed: toml::Value = toml::from_str(&source).expect("parse shipped manifest");
    let fixtures = parsed["fixture"].as_array().expect("fixture array");
    let positive_labels: usize = fixtures
        .iter()
        .map(|fixture| {
            fixture
                .get("expect")
                .and_then(toml::Value::as_array)
                .map_or(0, Vec::len)
        })
        .sum();
    let negatives: Vec<_> = fixtures
        .iter()
        .filter(|fixture| {
            fixture
                .get("expect")
                .and_then(toml::Value::as_array)
                .is_some_and(Vec::is_empty)
        })
        .collect();
    assert!(positive_labels >= 6, "keep all original positive labels");
    assert!(
        negatives.len() >= 2,
        "ship at least two explicit expect=[] fixtures"
    );

    let output = run_bench(manifest.parent().unwrap(), &manifest, &[]);

    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json(&output);
    assert_eq!(
        json["aggregate"]["tp"].as_u64(),
        Some(positive_labels as u64)
    );
    assert_eq!(json["aggregate"]["fp"], 0);
    assert_eq!(json["aggregate"]["missed"], 0);
    assert_eq!(json["passed"], true);
}
