//! OSV.dev client (https://google.github.io/osv.dev/api/). Version matching
//! happens server-side, so reddog does not need per-ecosystem version logic.
//! Only package names and versions leave the machine, never source code.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result};
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::http::HttpClient;

const BATCH: usize = 500;

#[derive(Debug, Clone, Copy)]
pub struct Query<'a> {
    pub ecosystem: &'a str,
    pub name: &'a str,
    pub version: &'a str,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Vuln {
    pub id: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub details: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub severity: Vec<SeverityEntry>,
    #[serde(default)]
    pub affected: Vec<Affected>,
    #[serde(default)]
    pub references: Vec<Reference>,
    #[serde(default)]
    pub database_specific: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SeverityEntry {
    #[serde(rename = "type")]
    pub kind: String,
    pub score: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Affected {
    #[serde(default)]
    pub package: Option<AffectedPackage>,
    #[serde(default)]
    pub ranges: Vec<Range>,
    #[serde(default)]
    pub versions: Vec<String>,
    #[serde(default)]
    pub database_specific: Option<serde_json::Value>,
    /// Go `imports[].symbols`, RustSec `affects.functions`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem_specific: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AffectedPackage {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub ecosystem: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Range {
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub events: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Reference {
    #[serde(default)]
    pub url: String,
}

impl Vuln {
    /// Fixed versions published for the given package.
    pub fn fixed_versions(&self, ecosystem: &str, name: &str) -> Vec<String> {
        let mut out: Vec<String> = self
            .affected
            .iter()
            .filter(|a| {
                a.package.as_ref().is_some_and(|p| {
                    super::version::eco_key(&p.ecosystem) == super::version::eco_key(ecosystem)
                        && p.name.eq_ignore_ascii_case(name)
                })
            })
            .flat_map(|a| &a.ranges)
            .flat_map(|r| &r.events)
            .filter_map(|e| e.get("fixed").and_then(|v| v.as_str()).map(String::from))
            .collect();
        out.dedup();
        out
    }

    /// Vulnerable code the advisory names for this package: Go
    /// `import/path#Symbol` (or just the import path when no symbols are
    /// listed) and Rust `crate::path::function`.
    pub fn vulnerable_symbols(&self, ecosystem: &str, name: &str) -> Vec<String> {
        let mut out = Vec::new();
        for a in &self.affected {
            let Some(p) = &a.package else { continue };
            if !p.ecosystem.eq_ignore_ascii_case(ecosystem) || !p.name.eq_ignore_ascii_case(name) {
                continue;
            }
            let Some(es) = &a.ecosystem_specific else {
                continue;
            };
            for imp in es["imports"].as_array().into_iter().flatten() {
                let Some(path) = imp["path"].as_str() else {
                    continue;
                };
                let syms: Vec<&str> = imp["symbols"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|s| s.as_str())
                    .collect();
                if syms.is_empty() {
                    out.push(path.to_string());
                }
                out.extend(syms.iter().map(|s| format!("{path}#{s}")));
            }
            for f in es["affects"]["functions"].as_array().into_iter().flatten() {
                if let Some(f) = f.as_str() {
                    out.push(f.to_string());
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Advisory-assigned qualitative severity (GHSA style), if any.
    pub fn database_severity(&self) -> Option<String> {
        let top = self
            .database_specific
            .as_ref()
            .and_then(|d| d.get("severity"))
            .and_then(|s| s.as_str());
        let nested = || {
            self.affected.iter().find_map(|a| {
                a.database_specific
                    .as_ref()
                    .and_then(|d| d.get("severity"))
                    .and_then(|s| s.as_str())
            })
        };
        top.or_else(nested).map(String::from)
    }

    /// RustSec-style informational advisories ("unmaintained", "unsound",
    /// "notice") describe package health rather than an exploitable flaw.
    pub fn informational(&self) -> Option<&str> {
        self.affected.iter().find_map(|a| {
            a.database_specific
                .as_ref()
                .and_then(|d| d.get("informational"))
                .and_then(|s| s.as_str())
        })
    }

    pub fn cvss_v3_vector(&self) -> Option<&str> {
        self.severity
            .iter()
            .find(|s| s.kind == "CVSS_V3")
            .map(|s| s.score.as_str())
    }
}

/// `Package::ecosystem` is `&'static str`; ecosystems read back from a
/// report are interned once per distinct name (a handful per scan).
pub fn intern_ecosystem(name: &str) -> &'static str {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    static SEEN: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let mut seen = SEEN
        .get_or_init(|| Mutex::new(HashSet::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(s) = seen.get(name) {
        return s;
    }
    let leaked: &'static str = Box::leak(name.to_string().into_boxed_str());
    seen.insert(leaked);
    leaked
}

pub struct OsvClient<'a> {
    http: &'a HttpClient,
    base: String,
}

/// OSV ecosystems of the repository streams of `Red Hat:enterprise_linux:N`;
/// empty for any other ecosystem (including one that names a stream).
pub fn red_hat_streams(eco: &str) -> Vec<String> {
    match eco.strip_prefix("Red Hat:enterprise_linux:") {
        Some(major) if !major.contains(':') => ["baseos", "appstream", "crb"]
            .iter()
            .map(|s| format!("{eco}::{s}"))
            .collect(),
        _ => Vec::new(),
    }
}

impl<'a> OsvClient<'a> {
    pub fn new(http: &'a HttpClient, base: &str) -> Self {
        OsvClient {
            http,
            base: base.trim_end_matches('/').to_string(),
        }
    }

    /// Advisory IDs affecting each query, in input order. A Red Hat release
    /// without a repository stream is asked about each stream an installed
    /// package can come from, and the answers merged.
    pub async fn query_batch(&self, queries: &[Query<'_>]) -> Result<Vec<Vec<String>>> {
        let mut expanded = Vec::new();
        let mut owner = Vec::new();
        let mut names = Vec::new();
        for (i, q) in queries.iter().enumerate() {
            let streams = red_hat_streams(q.ecosystem);
            if streams.is_empty() {
                names.push(None);
            } else {
                for s in streams {
                    names.push(Some(s));
                }
            }
            let n = names.len() - expanded.len();
            for _ in 0..n {
                owner.push(i);
            }
            expanded.extend(std::iter::repeat_n(*q, n));
        }
        let ecos: Vec<String> = expanded
            .iter()
            .zip(&names)
            .map(|(q, s)| s.clone().unwrap_or_else(|| q.ecosystem.to_string()))
            .collect();
        let flat: Vec<Query> = expanded
            .iter()
            .zip(&ecos)
            .map(|(q, e)| Query {
                ecosystem: e,
                name: q.name,
                version: q.version,
            })
            .collect();
        let answers = self.query_batch_exact(&flat).await?;
        let mut out = vec![Vec::new(); queries.len()];
        for (i, ids) in owner.into_iter().zip(answers) {
            for id in ids {
                if !out[i].contains(&id) {
                    out[i].push(id);
                }
            }
        }
        Ok(out)
    }

    async fn query_batch_exact(&self, queries: &[Query<'_>]) -> Result<Vec<Vec<String>>> {
        let mut out = Vec::with_capacity(queries.len());
        for chunk in queries.chunks(BATCH) {
            let body = json!({
                "queries": chunk.iter().map(|q| json!({
                    "package": { "name": q.name, "ecosystem": q.ecosystem },
                    "version": q.version,
                })).collect::<Vec<_>>()
            });
            let resp = self
                .http
                .post_json(&format!("{}/v1/querybatch", self.base), &body)
                .await?
                .ok()?;
            let parsed: BatchResponse =
                serde_json::from_slice(&resp.body).context("parsing OSV querybatch response")?;
            if parsed.results.len() != chunk.len() {
                anyhow::bail!(
                    "OSV returned {} results for {} queries",
                    parsed.results.len(),
                    chunk.len()
                );
            }
            out.extend(
                parsed
                    .results
                    .into_iter()
                    .map(|r| r.vulns.into_iter().map(|v| v.id).collect()),
            );
        }
        Ok(out)
    }

    /// Fetches full advisories, 16 at a time. Failures are returned per ID.
    pub async fn fetch_all(&self, ids: HashSet<String>) -> (HashMap<String, Vuln>, Vec<String>) {
        let results: Vec<(String, Result<Vuln>)> = futures::stream::iter(ids)
            .map(|id| async move {
                let r = async {
                    let resp = self
                        .http
                        .get(&format!("{}/v1/vulns/{id}", self.base))
                        .await?
                        .ok()?;
                    serde_json::from_slice::<Vuln>(&resp.body).context("parsing OSV advisory")
                }
                .await;
                (id, r)
            })
            .buffer_unordered(16)
            .collect()
            .await;
        let mut map = HashMap::new();
        let mut errors = Vec::new();
        for (id, r) in results {
            match r {
                Ok(v) => {
                    map.insert(id, v);
                }
                Err(e) => errors.push(format!("{id}: {e:#}")),
            }
        }
        (map, errors)
    }
}

#[derive(Deserialize)]
struct BatchResponse {
    #[serde(default)]
    results: Vec<BatchResult>,
}

#[derive(Deserialize)]
struct BatchResult {
    #[serde(default)]
    vulns: Vec<BatchVuln>,
}

#[derive(Deserialize)]
struct BatchVuln {
    id: String,
}

#[cfg(test)]
mod tests {
    #[test]
    fn red_hat_release_expands_to_streams() {
        let s = super::red_hat_streams("Red Hat:enterprise_linux:9");
        assert_eq!(s.len(), 3);
        assert!(s.contains(&"Red Hat:enterprise_linux:9::appstream".to_string()));
        assert!(super::red_hat_streams("Red Hat:enterprise_linux:9::baseos").is_empty());
        assert!(super::red_hat_streams("Debian:12").is_empty());
    }

    use super::*;

    #[test]
    fn advisory_helpers() {
        let v: Vuln = serde_json::from_str(
            r#"{"id":"GHSA-35jh-r3h4-6jhm","summary":"Command Injection in lodash",
            "aliases":["CVE-2021-23337"],
            "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
            "affected":[{"package":{"name":"lodash","ecosystem":"npm"},
              "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}],
            "database_specific":{"severity":"HIGH"}}"#,
        )
        .unwrap();
        assert_eq!(v.fixed_versions("npm", "lodash"), vec!["4.17.21"]);
        assert!(v.fixed_versions("npm", "other").is_empty());
        assert_eq!(v.database_severity().as_deref(), Some("HIGH"));
        assert!(v.cvss_v3_vector().unwrap().starts_with("CVSS:3.1"));
    }
}
