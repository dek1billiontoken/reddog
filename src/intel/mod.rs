//! Vulnerability intelligence fetched as data (never code): OSV advisories,
//! CISA KEV, FIRST EPSS and deps.dev release metadata, over certificate-validated HTTPS, or loaded from
//! a local offline bundle directory.

use std::path::{Path, PathBuf};

pub mod bulk;
pub mod cvss;
pub mod depsdev;
pub mod exploit;
pub mod http;
pub mod offline_osv;
pub mod osv;
pub mod registry;
pub mod sync;
pub mod version;

pub const DEFAULT_OSV_URL: &str = "https://api.osv.dev";
pub const DEFAULT_KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
pub const DEFAULT_EPSS_URL: &str = "https://api.first.org/data/v1/epss";

/// Resolves the local intelligence directory in precedence order:
/// explicit CLI path -> config `intel_dir` -> `REDDOG_INTEL_DIR` -> `cache_dir()`.
pub fn resolve_intel_dir(explicit: Option<&Path>, configured: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Some(p) = configured {
        return p.to_path_buf();
    }
    if let Ok(d) = std::env::var("REDDOG_INTEL_DIR")
        && !d.trim().is_empty()
    {
        return PathBuf::from(d);
    }
    exploit::cache_dir()
}
