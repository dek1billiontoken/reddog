//! Package release metadata from the deps.dev v3 API (data only): when the
//! installed version and the newest release were published, and how far the
//! installed version is behind the registry's default version. Feeds the
//! operational-risk view of components.

use std::cmp::Ordering;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::http::HttpClient;
use super::offline_osv::cmp_version;

pub const DEFAULT_BASE: &str = "https://api.deps.dev/v3";
const MAX_BODY: usize = 16 * 1024 * 1024;
const CONCURRENCY: usize = 8;

#[derive(Debug, Deserialize)]
struct PackageDoc {
    #[serde(default)]
    versions: Vec<VersionDoc>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VersionDoc {
    version_key: VersionKey,
    #[serde(default)]
    published_at: Option<DateTime<Utc>>,
    #[serde(default)]
    is_default: bool,
}

#[derive(Debug, Deserialize)]
struct VersionKey {
    version: String,
}

/// deps.dev system for an OSV ecosystem name; None when unsupported.
pub fn system(ecosystem: &str) -> Option<&'static str> {
    Some(match ecosystem {
        "npm" => "npm",
        "PyPI" => "pypi",
        "Go" => "go",
        "Maven" => "maven",
        "crates.io" => "cargo",
        "NuGet" => "nuget",
        _ => return None,
    })
}

fn encode(raw: &str) -> String {
    raw.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReleaseInfo {
    pub installed: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_published: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_published: Option<DateTime<Utc>>,
    /// Newest publish date of any version (activity signal).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_release: Option<DateTime<Utc>>,
    /// Stable releases newer than the installed version, up to `latest`.
    pub versions_behind: usize,
    /// Installed version not listed by the registry (yanked or private).
    pub installed_known: bool,
}

fn prerelease(v: &str) -> bool {
    v.contains('-') || v.chars().any(|c| c.is_ascii_alphabetic())
}

/// Pure analysis of a deps.dev package document.
pub fn analyze(json: &[u8], installed: &str) -> Result<ReleaseInfo> {
    let doc: PackageDoc = serde_json::from_slice(json).context("parsing deps.dev package")?;
    let mine = doc
        .versions
        .iter()
        .find(|v| v.version_key.version == installed);
    let latest = doc.versions.iter().find(|v| v.is_default).or_else(|| {
        doc.versions
            .iter()
            .filter(|v| !prerelease(&v.version_key.version))
            .max_by(|a, b| cmp_version(&a.version_key.version, &b.version_key.version))
    });
    let latest_version = latest.map(|l| l.version_key.version.as_str());
    let versions_behind = doc
        .versions
        .iter()
        .map(|v| v.version_key.version.as_str())
        .filter(|v| !prerelease(v))
        .filter(|v| cmp_version(v, installed) == Ordering::Greater)
        .filter(|v| latest_version.is_none_or(|l| cmp_version(v, l) != Ordering::Greater))
        .count();
    Ok(ReleaseInfo {
        installed: installed.to_string(),
        installed_published: mine.and_then(|v| v.published_at),
        latest: latest_version.map(String::from),
        latest_published: latest.and_then(|v| v.published_at),
        last_release: doc.versions.iter().filter_map(|v| v.published_at).max(),
        versions_behind,
        installed_known: mine.is_some(),
    })
}

async fn fetch_one(
    http: &HttpClient,
    base: &str,
    eco: &str,
    name: &str,
    version: &str,
) -> Result<ReleaseInfo> {
    let Some(sys) = system(eco) else {
        bail!("{eco} is not covered by deps.dev");
    };
    let url = format!("{base}/systems/{sys}/packages/{}", encode(name));
    let resp = http.get_with(&url, &[], MAX_BODY).await?;
    if resp.status != 200 {
        bail!("deps.dev {name}: HTTP {}", resp.status);
    }
    analyze(&resp.body, version)
}

/// Fetches release info for each (ecosystem, name, version); entries the
/// API cannot answer come back as errors, in input order.
pub async fn fetch_all(
    http: &HttpClient,
    base: &str,
    packages: &[(&'static str, String, String)],
) -> Vec<Result<ReleaseInfo>> {
    let mut out = Vec::with_capacity(packages.len());
    for chunk in packages.chunks(CONCURRENCY) {
        let jobs = chunk
            .iter()
            .map(|(eco, name, version)| fetch_one(http, base, eco, name, version));
        out.extend(futures::future::join_all(jobs).await);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = r#"{"packageKey":{"system":"NPM","name":"left-pad"},"versions":[
      {"versionKey":{"system":"NPM","name":"left-pad","version":"1.0.0"},"publishedAt":"2016-03-01T00:00:00Z","isDefault":false},
      {"versionKey":{"system":"NPM","name":"left-pad","version":"1.1.0"},"publishedAt":"2016-05-01T00:00:00Z","isDefault":false},
      {"versionKey":{"system":"NPM","name":"left-pad","version":"1.2.0-beta.1"},"publishedAt":"2017-01-01T00:00:00Z","isDefault":false},
      {"versionKey":{"system":"NPM","name":"left-pad","version":"1.3.0"},"publishedAt":"2018-04-09T00:00:00Z","isDefault":true},
      {"versionKey":{"system":"NPM","name":"left-pad","version":"2.0.0-rc.1"},"publishedAt":"2019-01-01T00:00:00Z","isDefault":false}
    ]}"#;

    #[test]
    fn analyzes_age_and_versions_behind() {
        let r = analyze(DOC.as_bytes(), "1.0.0").unwrap();
        assert_eq!(r.latest.as_deref(), Some("1.3.0"));
        assert_eq!(r.versions_behind, 2);
        assert!(r.installed_known);
        assert_eq!(
            r.installed_published.unwrap().to_rfc3339(),
            "2016-03-01T00:00:00+00:00"
        );
        assert_eq!(
            r.last_release.unwrap().to_rfc3339(),
            "2019-01-01T00:00:00+00:00"
        );
        let r = analyze(DOC.as_bytes(), "9.9.9").unwrap();
        assert_eq!(r.versions_behind, 0);
        assert!(!r.installed_known);
    }

    #[test]
    fn encodes_names_and_maps_systems() {
        assert_eq!(encode("@types/node"), "%40types%2Fnode");
        assert_eq!(encode("org.yaml:snakeyaml"), "org.yaml%3Asnakeyaml");
        assert_eq!(system("crates.io"), Some("cargo"));
        assert_eq!(system("Debian"), None);
    }
}
