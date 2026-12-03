//! Vulnerability intelligence fetched as data (never code): OSV advisories,
//! CISA KEV and FIRST EPSS, over certificate-validated HTTPS.

pub mod cvss;
pub mod exploit;
pub mod http;
pub mod osv;

pub const DEFAULT_OSV_URL: &str = "https://api.osv.dev";
