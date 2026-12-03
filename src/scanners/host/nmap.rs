//! nmap adapter: service/version detection, `vulners` CVE matching and
//! `ssl-enum-ciphers` legacy protocol detection.

use std::collections::HashSet;
use std::sync::LazyLock;

use anyhow::{Context, Result};
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use regex::Regex;

use crate::model::{Category, Finding, Location, Severity};

const SCANNER: &str = "nmap";

static VULNERS_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*(CVE-\d{4}-\d{4,})\s+(\d+(?:\.\d+)?)\s+(\S+)").expect("valid regex")
});
static LEAST_STRENGTH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"least strength:\s*([A-F])").expect("valid regex"));

#[derive(Default)]
struct PortState {
    portid: u16,
    open: bool,
    service: String,
    product: String,
    scripts: Vec<(String, String)>,
}

fn attr(e: &BytesStart<'_>, name: &str) -> Option<String> {
    e.try_get_attribute(name).ok().flatten().and_then(|a| {
        a.normalized_value(XmlVersion::Implicit1_0)
            .ok()
            .map(|v| v.into_owned())
    })
}

pub fn parse_xml(xml: &str) -> Result<Vec<Finding>> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut findings = Vec::new();
    let mut host = String::new();
    let mut hostname: Option<String> = None;
    let mut port: Option<PortState> = None;

    loop {
        let ev = reader.read_event().context("parsing nmap XML")?;
        match &ev {
            Event::Start(e) | Event::Empty(e) => match e.name().into_inner() {
                "host" => {
                    host.clear();
                    hostname = None;
                }
                "address" => {
                    let is_ip = attr(e, "addrtype").is_some_and(|t| t.starts_with("ipv"));
                    if is_ip && let Some(a) = attr(e, "addr") {
                        host = a;
                    }
                }
                "hostname" if hostname.is_none() => {
                    if attr(e, "type").as_deref() == Some("user") {
                        hostname = attr(e, "name");
                    }
                }
                "port" => {
                    port = Some(PortState {
                        portid: attr(e, "portid").and_then(|p| p.parse().ok()).unwrap_or(0),
                        ..Default::default()
                    });
                }
                "state" => {
                    if let Some(p) = port.as_mut() {
                        p.open = attr(e, "state").as_deref() == Some("open");
                    }
                }
                "service" => {
                    if let Some(p) = port.as_mut() {
                        p.service = attr(e, "name").unwrap_or_default();
                        p.product = [attr(e, "product"), attr(e, "version")]
                            .into_iter()
                            .flatten()
                            .collect::<Vec<_>>()
                            .join(" ");
                    }
                }
                "script" => {
                    if let (Some(p), Some(id)) = (port.as_mut(), attr(e, "id")) {
                        p.scripts.push((id, attr(e, "output").unwrap_or_default()));
                    }
                }
                _ => {}
            },
            Event::End(e) if e.name().into_inner() == "port" => {
                if let Some(p) = port.take()
                    && p.open
                {
                    let name = hostname.clone().unwrap_or_else(|| host.clone());
                    findings.extend(port_findings(&name, &p));
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(findings)
}

fn port_findings(host: &str, p: &PortState) -> Vec<Finding> {
    let loc = Location::Network {
        host: host.to_string(),
        port: Some(p.portid),
        service: (!p.service.is_empty()).then(|| p.service.clone()),
    };
    let mut out = Vec::new();
    if !p.product.is_empty() {
        out.push(
            Finding::new(
                SCANNER,
                "service-version",
                Category::Information,
                Severity::Info,
                format!("{} {}", p.service, p.product),
                loc.clone(),
            )
            .description(format!(
                "nmap identified `{}` on port {}.",
                p.product, p.portid
            )),
        );
    }
    for (id, output) in &p.scripts {
        match id.as_str() {
            "vulners" => {
                let mut seen = HashSet::new();
                for c in VULNERS_LINE.captures_iter(output) {
                    let cve = c[1].to_string();
                    if !seen.insert(cve.clone()) {
                        continue;
                    }
                    let score: f32 = c[2].parse().unwrap_or(0.0);
                    out.push(
                        Finding::new(
                            SCANNER,
                            &cve,
                            Category::Vulnerability,
                            Severity::from_cvss(score),
                            format!("{cve} in {} (CVSS {score})", p.product),
                            loc.clone(),
                        )
                        .description(format!(
                            "Version-based match for `{}`. Verify against vendor backports \
                             before treating as confirmed.",
                            p.product
                        ))
                        .remediation("Upgrade the service to a vendor-patched release.")
                        .cves([cve.clone()])
                        .references([c[3].to_string()]),
                    );
                }
            }
            "ssl-enum-ciphers" => {
                for (proto, sev) in [
                    ("SSLv3", Severity::High),
                    ("TLSv1.0", Severity::Medium),
                    ("TLSv1.1", Severity::Medium),
                ] {
                    if output.contains(&format!("{proto}:")) {
                        out.push(
                            Finding::new(
                                SCANNER,
                                format!("deprecated-{}", proto.to_ascii_lowercase()),
                                Category::Tls,
                                sev,
                                format!("Deprecated protocol {proto} enabled"),
                                loc.clone(),
                            )
                            .remediation("Allow only TLS 1.2 and TLS 1.3."),
                        );
                    }
                }
                if let Some(g) = LEAST_STRENGTH.captures(output) {
                    let grade = &g[1];
                    let sev = match grade {
                        "F" => Some(Severity::High),
                        "D" | "C" => Some(Severity::Medium),
                        _ => None,
                    };
                    if let Some(sev) = sev {
                        out.push(
                            Finding::new(
                                SCANNER,
                                "weak-cipher-suites",
                                Category::Tls,
                                sev,
                                format!("Weak cipher suites offered (grade {grade})"),
                                loc.clone(),
                            )
                            .remediation("Disable CBC/3DES/RC4/export suites; prefer AEAD suites."),
                        );
                    }
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vulners_and_ssl_output() {
        let xml = r#"<?xml version="1.0"?>
<nmaprun><host><status state="up"/>
<address addr="10.0.0.5" addrtype="ipv4"/>
<hostnames><hostname name="web01" type="user"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open"/>
 <service name="ssh" product="OpenSSH" version="7.4"/>
 <script id="vulners" output="&#xa;  cpe:/a:openbsd:openssh:7.4: &#xa;    CVE-2023-38408&#x9;9.8&#x9;https://vulners.com/cve/CVE-2023-38408&#xa;    CVE-2020-15778  6.8  https://vulners.com/cve/CVE-2020-15778&#xa;    CVE-2023-38408  9.8  https://dup"/>
</port>
<port protocol="tcp" portid="443"><state state="open"/>
 <service name="https" product="nginx"/>
 <script id="ssl-enum-ciphers" output="TLSv1.0: &#xa; ciphers: ...&#xa;TLSv1.2: ...&#xa;  least strength: C"/>
</port>
<port protocol="tcp" portid="25"><state state="closed"/></port>
</ports></host></nmaprun>"#;
        let f = parse_xml(xml).unwrap();
        let ids: Vec<_> = f.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "service-version",
                "CVE-2023-38408",
                "CVE-2020-15778",
                "service-version",
                "deprecated-tlsv1.0",
                "weak-cipher-suites"
            ]
        );
        assert_eq!(f[1].severity, Severity::Critical);
        assert_eq!(f[1].location.to_string(), "web01:22");
    }
}
