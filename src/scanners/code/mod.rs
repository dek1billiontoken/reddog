pub mod ai_models;
pub mod ai_pipeline;
pub mod binaries;
pub mod component_risk;
pub mod deps;
pub mod external;
pub mod git_history;
pub mod iac;
mod iac_terraform;
mod iac_workflow;
pub mod image;
pub mod inventory;
pub mod license;
mod manifest;
pub mod obligations;
pub mod rpmdb;
pub mod sast;
pub mod sbom;
pub mod secrets;
pub mod taint;
mod taint_eval;
mod vendored;
pub mod walk;

use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;

use crate::model::Finding;
use crate::runner::{self, Invocation, Tool};

use super::{Outcome, SbomFormat, ScanContext, ScanError, ScanResult};
use crate::intel::http::HttpClient;

/// A scanner that had nothing to read must report "skipped", never a clean result.
fn require_paths(ctx: &ScanContext) -> Result<(), ScanError> {
    if ctx.paths.is_empty() {
        Err(ScanError::Skip("no source paths given (--path)".into()))
    } else {
        Ok(())
    }
}

type TreeScan = fn(&[PathBuf], bool) -> anyhow::Result<Vec<Finding>>;

/// Runs a synchronous tree walker off the async runtime.
async fn run_tree_scan(ctx: &ScanContext, scan: TreeScan) -> ScanResult {
    require_paths(ctx)?;
    let roots = ctx.paths.clone();
    let include_ignored = ctx.include_ignored;
    let findings = tokio::task::spawn_blocking(move || scan(&roots, include_ignored))
        .await
        .map_err(|e| ScanError::Fail(e.into()))??;
    Ok(Outcome::new("builtin", findings))
}

pub async fn run_secrets(ctx: &ScanContext) -> ScanResult {
    run_tree_scan(ctx, secrets::scan).await
}

pub async fn run_sast(ctx: &ScanContext) -> ScanResult {
    run_tree_scan(ctx, sast::scan).await
}

pub async fn run_iac(ctx: &ScanContext) -> ScanResult {
    run_tree_scan(ctx, iac::scan).await
}

pub async fn run_git_history(ctx: &ScanContext) -> ScanResult {
    require_paths(ctx)?;
    let repos: Vec<PathBuf> = ctx
        .paths
        .iter()
        .filter(|p| p.join(".git").exists())
        .cloned()
        .collect();
    if repos.is_empty() {
        return Err(ScanError::Skip(
            "no git repository at the given paths".into(),
        ));
    }
    let (depth, timeout) = (ctx.git_depth, ctx.tool_timeout);
    let results = tokio::task::spawn_blocking(move || {
        repos
            .iter()
            .map(|r| {
                (
                    r.display().to_string(),
                    git_history::scan_repo(r, depth, timeout),
                )
            })
            .collect::<Vec<_>>()
    })
    .await
    .map_err(|e| ScanError::Fail(e.into()))?;
    let mut outcome = Outcome::new("builtin", Vec::new());
    for (repo, r) in results {
        match r {
            Ok(f) => outcome.findings.extend(f),
            Err(e) => outcome.errors.push(format!("{repo}: {e:#}")),
        }
    }
    if outcome.findings.is_empty() && !outcome.errors.is_empty() {
        return Err(ScanError::Fail(anyhow::anyhow!(outcome.errors.join("; "))));
    }
    Ok(outcome)
}

async fn collect_inventory(
    roots: Vec<PathBuf>,
    include_ignored: bool,
) -> Result<inventory::Inventory, ScanError> {
    tokio::task::spawn_blocking(move || inventory::collect(&roots, include_ignored))
        .await
        .map_err(|e| ScanError::Fail(e.into()))
}

async fn collect_sbom_packages(sboms: Vec<PathBuf>) -> Result<Vec<inventory::Package>, ScanError> {
    if sboms.is_empty() {
        return Ok(Vec::new());
    }
    tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<inventory::Package>> {
        let mut set = std::collections::BTreeSet::new();
        for path in &sboms {
            for pkg in crate::intel::sync::packages_from_sbom(path)? {
                set.insert(pkg);
            }
        }
        Ok(set.into_iter().collect())
    })
    .await
    .map_err(|e| ScanError::Fail(e.into()))?
    .map_err(ScanError::Fail)
}

pub async fn run_deps(ctx: &ScanContext) -> ScanResult {
    if ctx.paths.is_empty() && ctx.sboms.is_empty() {
        return Err(ScanError::Skip("no --path or --sbom provided".into()));
    }
    let mut packages = std::collections::BTreeSet::new();
    let mut had_lockfiles = false;
    if !ctx.paths.is_empty() {
        let inv = collect_inventory(ctx.paths.clone(), ctx.include_ignored).await?;
        had_lockfiles = !inv.lockfiles.is_empty();
        packages.extend(inv.packages);
    }
    if !ctx.sboms.is_empty() {
        packages.extend(collect_sbom_packages(ctx.sboms.clone()).await?);
    }
    if !had_lockfiles && packages.is_empty() {
        return Err(ScanError::Skip(
            "no supported dependency evidence found".into(),
        ));
    }
    let label = if ctx.paths.is_empty() {
        "sbom-rescan"
    } else {
        "builtin"
    };
    match_osv(ctx, deps::SCANNER, packages.into_iter().collect(), label).await
}

/// OSV matching shared by `deps`, `image` and `binaries`: the OSV API, or
/// the local OSV database under `--offline` (zero outbound requests).
async fn match_osv(
    ctx: &ScanContext,
    scanner: &'static str,
    packages: Vec<inventory::Package>,
    label: &str,
) -> ScanResult {
    let count = packages.len();
    if ctx.offline {
        let intel_dir = ctx.intel_dir.clone();
        let res =
            tokio::task::spawn_blocking(move || deps::scan_offline(scanner, &intel_dir, &packages))
                .await
                .map_err(|e| ScanError::Fail(e.into()))??;
        return match res {
            Some((findings, warnings)) => {
                let mut outcome =
                    Outcome::new(format!("{label}+osv-offline ({count} packages)"), findings);
                outcome.errors = warnings;
                Ok(outcome)
            }
            None => Err(ScanError::Skip(format!(
                "offline: no local OSV database in {} (run `reddog intel sync`)",
                ctx.intel_dir.join("osv").display()
            ))),
        };
    }
    let http = HttpClient::new(Duration::from_secs(30))?;
    match deps::scan(scanner, &http, &ctx.osv_url, &packages).await {
        Ok((findings, errors)) => {
            let mut outcome = Outcome::new(format!("{label}+osv ({count} packages)"), findings);
            outcome.errors = errors;
            Ok(outcome)
        }
        // A blocked or failing OSV API falls back to a local bundle, when
        // there is one, instead of losing the whole scanner.
        Err(api_err) => {
            let intel_dir = ctx.intel_dir.clone();
            let local = tokio::task::spawn_blocking(move || {
                deps::scan_offline(scanner, &intel_dir, &packages)
            })
            .await
            .map_err(|e| ScanError::Fail(e.into()))?;
            match local {
                Ok(Some((findings, warnings))) => {
                    let mut outcome =
                        Outcome::new(format!("{label}+osv-offline ({count} packages)"), findings);
                    outcome.errors.push(format!(
                        "OSV API failed ({api_err:#}); matched against the local bundle in {} \
                         instead",
                        ctx.intel_dir.display()
                    ));
                    outcome.errors.extend(warnings);
                    Ok(outcome)
                }
                _ => Err(ScanError::Fail(api_err.context(
                    "OSV API failed and no local bundle; run `reddog intel sync \
                     --osv-ecosystem <name>` where the OSV export bucket is reachable",
                ))),
            }
        }
    }
}

/// Native image inventory: a registry pull (anonymous, digest-verified) or a
/// local `docker save` / OCI layout archive. Never runs anything from the image.
async fn image_inventory(
    ctx: &ScanContext,
    source: &ImageSource,
) -> anyhow::Result<image::ImageInventory> {
    match source {
        ImageSource::Archive(path) => {
            let path = path.clone();
            tokio::task::spawn_blocking(move || image::inventory_archive(&path)).await?
        }
        ImageSource::Registry(raw) => {
            if ctx.offline {
                anyhow::bail!(
                    "offline: registry pulls are disabled; scan a `docker save` archive with --image-archive"
                );
            }
            let reference = crate::intel::registry::ImageReference::parse(raw)?;
            // Layer downloads can be large; allow the external-tool budget.
            let http = HttpClient::new(ctx.tool_timeout)?;
            let layers = crate::intel::registry::fetch_layers(&http, &reference).await?;
            let name = raw.clone();
            tokio::task::spawn_blocking(move || image::inventory_layers(&name, &layers)).await?
        }
    }
}

enum ImageSource {
    Registry(String),
    Archive(PathBuf),
}

impl ImageSource {
    fn all(ctx: &ScanContext) -> Vec<ImageSource> {
        ctx.container_images
            .iter()
            .cloned()
            .map(ImageSource::Registry)
            .chain(ctx.image_archives.iter().cloned().map(ImageSource::Archive))
            .collect()
    }

    fn label(&self) -> String {
        match self {
            ImageSource::Registry(r) => r.clone(),
            ImageSource::Archive(p) => p.display().to_string(),
        }
    }
}

/// Inventories every image, keeping per-image failures as warnings.
async fn image_inventories(ctx: &ScanContext) -> (Vec<image::ImageInventory>, Vec<String>) {
    let mut inventories = Vec::new();
    let mut notes = Vec::new();
    for source in ImageSource::all(ctx) {
        let label = source.label();
        match image_inventory(ctx, &source).await {
            Ok(inv) => {
                notes.extend(inv.warnings.iter().map(|w| format!("{label}: {w}")));
                inventories.push(inv);
            }
            Err(e) => notes.push(format!("{label}: {e:#}")),
        }
    }
    (inventories, notes)
}

pub async fn run_image(ctx: &ScanContext) -> ScanResult {
    if ctx.container_images.is_empty() && ctx.image_archives.is_empty() {
        return Err(ScanError::Skip(
            "no container images given (--image / --image-archive)".into(),
        ));
    }
    let (inventories, notes) = image_inventories(ctx).await;
    if inventories.is_empty() {
        return Err(ScanError::Fail(anyhow::anyhow!(notes.join("; "))));
    }
    let systems: Vec<String> = inventories
        .iter()
        .map(|i| match &i.os {
            Some(os) => format!("{} {}", os.id, os.version),
            None => "no OS".into(),
        })
        .collect();
    let packages: Vec<_> = inventories.into_iter().flat_map(|i| i.packages).collect();
    let label = format!("builtin [{}]", systems.join(", "));
    let mut outcome = match_osv(ctx, "image", packages, &label).await?;
    outcome.errors.extend(notes);
    Ok(outcome)
}

pub async fn run_binaries(ctx: &ScanContext) -> ScanResult {
    require_paths(ctx)?;
    let roots = ctx.paths.clone();
    let include_ignored = ctx.include_ignored;
    let inv = tokio::task::spawn_blocking(move || binaries::collect(&roots, include_ignored))
        .await
        .map_err(|e| ScanError::Fail(e.into()))?;
    if inv.packages.is_empty() {
        return Err(ScanError::Skip(
            "no binaries with embedded metadata or C/C++ version fingerprints (Go, cargo-auditable, ELF/PE/Mach-O, JAR, .deps.json)"
                .into(),
        ));
    }
    let mut outcome = match_osv(ctx, "binaries", inv.packages, "builtin").await?;
    outcome.errors.extend(inv.notes);
    Ok(outcome)
}

pub async fn run_license(ctx: &ScanContext) -> ScanResult {
    if ctx.paths.is_empty() && ctx.sboms.is_empty() {
        return Err(ScanError::Skip("no --path or --sbom provided".into()));
    }
    let mut pkg_set = std::collections::BTreeSet::new();
    if !ctx.paths.is_empty() {
        let inv = collect_inventory(ctx.paths.clone(), ctx.include_ignored).await?;
        pkg_set.extend(inv.packages);
    }
    if !ctx.sboms.is_empty() {
        pkg_set.extend(collect_sbom_packages(ctx.sboms.clone()).await?);
    }
    let all_packages: Vec<inventory::Package> = pkg_set.into_iter().collect();
    let roots = ctx.paths.clone();
    let include_ignored = ctx.include_ignored;
    let policy = ctx.license.clone();
    let packages = all_packages.clone();
    let findings = tokio::task::spawn_blocking(move || {
        license::scan(&roots, include_ignored, &packages, &policy)
    })
    .await
    .map_err(|e| ScanError::Fail(e.into()))??;
    let mut outcome = Outcome::new("builtin", findings);
    if !all_packages.is_empty() {
        let dist = ctx.license.distribution;
        let roots_ob = ctx.paths.clone();
        let ii_ob = ctx.include_ignored;
        let pkgs_ob = all_packages.clone();
        let report = tokio::task::spawn_blocking(move || {
            obligations::build_full(&pkgs_ob, dist, &roots_ob, ii_ob)
        })
        .await
        .map_err(|e| ScanError::Fail(e.into()))?;
        outcome
            .findings
            .extend(obligations::conflict_findings(&report.conflicts));
        let project = ctx
            .paths
            .first()
            .and_then(|p| p.canonicalize().ok())
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .or_else(|| {
                ctx.sboms
                    .first()
                    .and_then(|p| p.file_stem().map(|n| n.to_string_lossy().into_owned()))
            })
            .unwrap_or_else(|| "source".into());
        std::fs::create_dir_all(&ctx.artifact_dir).map_err(anyhow::Error::from)?;
        let json = ctx.artifact_dir.join("license-obligations.json");
        let bytes = serde_json::to_vec_pretty(&report).map_err(anyhow::Error::from)?;
        std::fs::write(&json, bytes).map_err(anyhow::Error::from)?;
        let notices = ctx.artifact_dir.join("THIRD-PARTY-NOTICES.md");
        std::fs::write(&notices, obligations::notices_markdown(&report, &project))
            .map_err(anyhow::Error::from)?;
        outcome.artifacts.extend([json, notices]);
    }
    Ok(outcome)
}

pub async fn run_component_risk(ctx: &ScanContext) -> ScanResult {
    require_paths(ctx)?;
    if ctx.offline {
        return Err(ScanError::Skip(
            "offline: release metadata needs deps.dev".into(),
        ));
    }
    let inv = collect_inventory(ctx.paths.clone(), ctx.include_ignored).await?;
    let packages: Vec<inventory::Package> = inv
        .packages
        .into_iter()
        .filter(|p| crate::intel::depsdev::system(p.ecosystem).is_some())
        .collect();
    if packages.is_empty() {
        return Err(ScanError::Skip(
            "no dependencies in ecosystems covered by deps.dev".into(),
        ));
    }
    let http = HttpClient::new(Duration::from_secs(30))?;
    let keys: Vec<(&'static str, String, String)> = packages
        .iter()
        .map(|p| (p.ecosystem, p.name.clone(), p.version.clone()))
        .collect();
    let results =
        crate::intel::depsdev::fetch_all(&http, crate::intel::depsdev::DEFAULT_BASE, &keys).await;
    let mut errors = Vec::new();
    let mut known = Vec::new();
    for (p, r) in packages.iter().zip(&results) {
        match r {
            Ok(info) => known.push((p, info)),
            Err(e) => errors.push(format!("{}: {e:#}", p.name)),
        }
    }
    if known.is_empty() {
        return Err(ScanError::Fail(anyhow::anyhow!(
            "deps.dev returned no release data ({})",
            errors.first().cloned().unwrap_or_default()
        )));
    }
    let findings = component_risk::findings(&known, chrono::Utc::now());
    let mut outcome = Outcome::new(
        format!("builtin+deps.dev ({} packages)", known.len()),
        findings,
    );
    std::fs::create_dir_all(&ctx.artifact_dir).map_err(anyhow::Error::from)?;
    let rows: Vec<component_risk::ComponentRisk> = known
        .iter()
        .map(|(p, r)| component_risk::ComponentRisk {
            ecosystem: p.ecosystem,
            name: &p.name,
            source: &p.source,
            release: r,
        })
        .collect();
    let path = ctx.artifact_dir.join("component-risk.json");
    let bytes = serde_json::to_vec_pretty(&rows).map_err(anyhow::Error::from)?;
    std::fs::write(&path, bytes).map_err(anyhow::Error::from)?;
    outcome.artifacts.push(path);
    outcome.errors = errors;
    Ok(outcome)
}

pub async fn run_ai_models(ctx: &ScanContext) -> ScanResult {
    require_paths(ctx)?;
    let roots = ctx.paths.clone();
    let include_ignored = ctx.include_ignored;
    let scan = tokio::task::spawn_blocking(move || ai_models::scan_roots(&roots, include_ignored))
        .await
        .map_err(|e| ScanError::Fail(e.into()))?;
    let mut outcome = Outcome::new(
        format!("builtin ({} models)", scan.models.len()),
        scan.findings,
    );
    if !scan.models.is_empty() {
        std::fs::create_dir_all(&ctx.artifact_dir).map_err(anyhow::Error::from)?;
        let path = ctx.artifact_dir.join("ai-models.json");
        let bytes = serde_json::to_vec_pretty(&scan.models).map_err(anyhow::Error::from)?;
        std::fs::write(&path, bytes).map_err(anyhow::Error::from)?;
        outcome.artifacts.push(path);
    }
    Ok(outcome)
}

pub async fn run_semgrep(ctx: &ScanContext) -> ScanResult {
    require_paths(ctx)?;
    let configs = resolve_semgrep_configs(&ctx.semgrep_config, ctx.offline)?;
    let tool = Tool {
        binary: "semgrep",
        image: ctx.images.semgrep.clone(),
        // The official image has no ENTRYPOINT; without this Docker runs `scan`.
        entrypoint: Some("semgrep"),
    };
    let engine = runner::resolve(&tool, ctx.docker)
        .await
        .map_err(ScanError::Skip)?;
    let label = engine.label();
    let mut all = Vec::new();
    for root in &ctx.paths {
        let mut inv = Invocation::new(engine.clone());
        if ctx.offline {
            inv.offline();
        }
        let target = inv.map_path(root)?;
        inv.args([
            "scan",
            "--json",
            "--quiet",
            "--metrics=off",
            "--disable-version-check",
        ]);
        for c in &configs {
            let arg = if Path::new(c).exists() {
                inv.map_path(Path::new(c))?
            } else {
                c.clone()
            };
            inv.arg("--config").arg(arg);
        }
        inv.arg(&target);
        // 0 = clean, 1 = findings reported.
        let out = inv.run(ctx.tool_timeout, &[0, 1]).await?;
        all.extend(external::parse_semgrep(&out.stdout, &target)?);
    }
    Ok(Outcome::new(label, all))
}

fn resolve_semgrep_configs(configs: &[String], offline: bool) -> Result<Vec<String>, ScanError> {
    if !offline {
        return Ok(configs.to_vec());
    }
    let local: Vec<String> = configs
        .iter()
        .filter(|c| Path::new(c).exists())
        .cloned()
        .collect();
    if local.is_empty() {
        return Err(ScanError::Skip(
            "offline: semgrep_config uses remote ruleset(s); provide local rule path(s)".into(),
        ));
    }
    Ok(local)
}

fn configure_trivy(inv: &mut Invocation, ctx: &ScanContext, offline_scan_flag: bool) {
    if inv.is_docker() {
        inv.cache_volume("reddog-trivy-cache", "/root/.cache/trivy");
    } else if let Some(dir) = &ctx.trivy_cache_dir {
        inv.env("TRIVY_CACHE_DIR", &dir.display().to_string());
    }
    if ctx.offline {
        if offline_scan_flag {
            inv.arg("--offline-scan");
        }
        inv.args(["--skip-db-update", "--skip-java-db-update"]);
    }
}

pub async fn run_trivy_fs(ctx: &ScanContext) -> ScanResult {
    require_paths(ctx)?;
    let tool = trivy_engine(ctx);
    let engine = runner::resolve(&tool, ctx.docker)
        .await
        .map_err(ScanError::Skip)?;
    let label = engine.label();
    let mut all = Vec::new();
    for root in &ctx.paths {
        let mut inv = Invocation::new(engine.clone());
        if ctx.offline {
            inv.offline();
        }
        let target = inv.map_path(root)?;
        inv.args([
            "fs",
            "--scanners",
            "vuln,misconfig,license",
            "--format",
            "json",
            "--quiet",
            "--exit-code",
            "0",
        ]);
        configure_trivy(&mut inv, ctx, true);
        inv.arg(&target);
        let out = inv.run(ctx.tool_timeout, &[0]).await?;
        all.extend(external::parse_trivy(
            &out.stdout,
            "trivy-fs",
            "",
            Some(&ctx.license),
        )?);
    }
    Ok(Outcome::new(label, all))
}

fn trivy_engine(ctx: &ScanContext) -> Tool {
    Tool {
        binary: "trivy",
        image: ctx.images.trivy.clone(),
        entrypoint: None,
    }
}

static IMAGE_REF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._\-/:@]{0,254}$").expect("valid image ref regex")
});

/// Image references become trivy arguments; reject anything that could be
/// read as an option or contains whitespace/shell syntax.
pub fn validate_image_ref(raw: &str) -> anyhow::Result<()> {
    if IMAGE_REF.is_match(raw) {
        Ok(())
    } else {
        anyhow::bail!("invalid container image reference `{raw}`")
    }
}

pub async fn run_trivy_image(ctx: &ScanContext) -> ScanResult {
    if ctx.container_images.is_empty() {
        return Err(ScanError::Skip(
            "no container images given (--image)".into(),
        ));
    }
    let engine = runner::resolve(&trivy_engine(ctx), ctx.docker)
        .await
        .map_err(ScanError::Skip)?;
    let label = engine.label();
    let mut outcome = Outcome::new(label, Vec::new());
    for image in &ctx.container_images {
        let mut inv = Invocation::new(engine.clone());
        if ctx.offline {
            inv.offline();
        }
        inv.args([
            "image",
            "--scanners",
            "vuln,secret,license",
            "--format",
            "json",
            "--quiet",
            "--exit-code",
            "0",
        ]);
        configure_trivy(&mut inv, ctx, true);
        inv.arg(image);
        match inv.run(ctx.tool_timeout, &[0]).await {
            Ok(out) => outcome.findings.extend(external::parse_trivy(
                &out.stdout,
                "trivy-image",
                &format!("{image} "),
                Some(&ctx.license),
            )?),
            Err(e) => outcome.errors.push(format!("{image}: {e:#}")),
        }
    }
    if outcome.findings.is_empty() && outcome.errors.len() == ctx.container_images.len() {
        return Err(ScanError::Fail(anyhow::anyhow!(outcome.errors.join("; "))));
    }
    Ok(outcome)
}

fn artifact_name(prefix: &str, raw: &str, ext: &str) -> String {
    let safe: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("sbom-{prefix}-{}.{ext}", safe.trim_matches('_'))
}

pub async fn run_sbom(ctx: &ScanContext) -> ScanResult {
    if ctx.paths.is_empty() && ctx.container_images.is_empty() && ctx.image_archives.is_empty() {
        return Err(ScanError::Skip("no paths or images to inventory".into()));
    }
    std::fs::create_dir_all(&ctx.artifact_dir).map_err(anyhow::Error::from)?;
    let ext = ctx.sbom_format.extension();
    let mut outcome = Outcome::new("builtin", Vec::new());

    for (i, root) in ctx.paths.iter().enumerate() {
        let mut inv = collect_inventory(vec![root.clone()], ctx.include_ignored).await?;
        let (r_bin, ii_bin) = (root.clone(), ctx.include_ignored);
        let bin_inv = tokio::task::spawn_blocking(move || binaries::collect(&[r_bin], ii_bin))
            .await
            .map_err(|e| ScanError::Fail(e.into()))?;
        if !bin_inv.packages.is_empty() {
            let mut merged: std::collections::BTreeSet<_> = inv.packages.into_iter().collect();
            merged.extend(bin_inv.packages);
            inv.packages = merged.into_iter().collect();
        }
        let dir_name = root
            .canonicalize()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "source".into());
        let version = env!("CARGO_PKG_VERSION");
        let doc = match ctx.sbom_format {
            SbomFormat::Cyclonedx => {
                let mut doc = sbom::cyclonedx(&inv.packages, &dir_name, version);
                let (r, ii) = (root.clone(), ctx.include_ignored);
                let models = tokio::task::spawn_blocking(move || {
                    ai_models::scan_roots(std::slice::from_ref(&r), ii).models
                })
                .await
                .map_err(|e| ScanError::Fail(e.into()))?;
                sbom::add_ml_models(&mut doc, &models);
                doc
            }
            SbomFormat::SpdxJson => sbom::spdx(&inv.packages, &dir_name, version),
        };
        let path = ctx
            .artifact_dir
            .join(artifact_name("src", &format!("{i}-{dir_name}"), ext));
        let bytes = serde_json::to_vec_pretty(&doc).map_err(anyhow::Error::from)?;
        std::fs::write(&path, bytes).map_err(anyhow::Error::from)?;
        if inv.lockfiles.is_empty() && inv.packages.is_empty() {
            outcome.errors.push(format!(
                "{}: no supported dependency evidence; SBOM is empty",
                root.display()
            ));
        }
        outcome.artifacts.push(path);
    }

    if !ctx.container_images.is_empty() || !ctx.image_archives.is_empty() {
        let (inventories, notes) = image_inventories(ctx).await;
        outcome.errors.extend(notes);
        for inv in inventories {
            let version = env!("CARGO_PKG_VERSION");
            let doc = match ctx.sbom_format {
                SbomFormat::Cyclonedx => sbom::cyclonedx(&inv.packages, &inv.image, version),
                SbomFormat::SpdxJson => sbom::spdx(&inv.packages, &inv.image, version),
            };
            let path = ctx
                .artifact_dir
                .join(artifact_name("image", &inv.image, ext));
            let bytes = serde_json::to_vec_pretty(&doc).map_err(anyhow::Error::from)?;
            std::fs::write(&path, bytes).map_err(anyhow::Error::from)?;
            outcome.artifacts.push(path);
        }
    }
    if outcome.artifacts.is_empty() {
        return Err(ScanError::Skip(outcome.errors.join("; ")));
    }
    Ok(outcome)
}

pub async fn run_gitleaks(ctx: &ScanContext) -> ScanResult {
    require_paths(ctx)?;
    let tool = Tool {
        binary: "gitleaks",
        image: ctx.images.gitleaks.clone(),
        entrypoint: None,
    };
    let engine = runner::resolve(&tool, ctx.docker)
        .await
        .map_err(ScanError::Skip)?;
    let label = engine.label();
    let mut all: Vec<Finding> = Vec::new();
    for root in &ctx.paths {
        let root: PathBuf = root.clone();
        let mut inv = Invocation::new(engine.clone());
        if ctx.offline {
            inv.offline();
        }
        let target = inv.map_path(&root)?;
        // `git` mode also scans history; plain directories fall back to `dir`.
        let sub = if external::is_git_repo(&root) {
            "git"
        } else {
            "dir"
        };
        inv.args([
            sub,
            "--no-banner",
            "--redact",
            "--report-format",
            "json",
            "--report-path",
            "-",
        ]);
        if inv.is_docker() && sub == "git" {
            // Bind mounts are owned by another uid; git refuses "dubious ownership" otherwise.
            inv.env("GIT_CONFIG_COUNT", "1")
                .env("GIT_CONFIG_KEY_0", "safe.directory")
                .env("GIT_CONFIG_VALUE_0", "*");
        }
        inv.arg(&target);
        // 0 = clean, 1 = leaks found.
        let out = inv.run(ctx.tool_timeout, &[0, 1]).await?;
        all.extend(external::parse_gitleaks(&out.stdout, &target)?);
    }
    Ok(Outcome::new(label, all))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_refs_are_validated() {
        for ok in [
            "nginx:1.27",
            "registry.corp.local:5000/team/app@sha256:abc123",
            "ghcr.io/org/app:v1.2.3",
        ] {
            assert!(validate_image_ref(ok).is_ok(), "{ok}");
        }
        for bad in ["--input=/etc/passwd", "app; rm", "a b", ""] {
            assert!(validate_image_ref(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn artifact_names_are_filesystem_safe() {
        assert_eq!(
            artifact_name("image", "ghcr.io/org/app:v1@sha256:ab", "cdx.json"),
            "sbom-image-ghcr.io_org_app_v1_sha256_ab.cdx.json"
        );
        assert_eq!(
            artifact_name("src", "0-my repo", "spdx.json"),
            "sbom-src-0-my_repo.spdx.json"
        );
    }

    #[test]
    fn offline_semgrep_skips_remote_rulesets_and_keeps_local_paths() {
        let dir = tempfile::tempdir().unwrap();
        let local_rule = dir.path().join("rules.yml");
        std::fs::write(&local_rule, "rules: []\n").unwrap();

        assert!(resolve_semgrep_configs(&["p/default".into()], true).is_err());
        let kept = resolve_semgrep_configs(
            &["p/default".into(), local_rule.display().to_string()],
            true,
        )
        .unwrap();
        assert_eq!(kept, vec![local_rule.display().to_string()]);
    }
}
