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
                    p.ecosystem.eq_ignore_ascii_case(ecosystem) && p.name.eq_ignore_ascii_case(name)
                })
            })
            .flat_map(|a| &a.ranges)
            .flat_map(|r| &r.events)
            .filter_map(|e| e.get("fixed").and_then(|v| v.as_str()).map(String::from))
            .collect();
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

impl<'a> OsvClient<'a> {
    pub fn new(http: &'a HttpClient, base: &str) -> Self {
        OsvClient {
            http,
            base: base.trim_end_matches('/').to_string(),
        }
    }

    /// Advisory IDs affecting each query, in input order.
    pub async fn query_batch(&self, queries: &[Query<'_>]) -> Result<Vec<Vec<String>>> {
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
