use std::net::IpAddr;
use std::sync::LazyLock;

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use regex::Regex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// What the operator typed (hostname or IP); used for SNI and Host headers.
    pub name: String,
    pub addr: IpAddr,
}

impl Target {
    /// Host part of a URL: IPv6 literals must be bracketed.
    pub fn url_host(&self) -> String {
        match self.name.parse::<IpAddr>() {
            Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
            _ => self.name.clone(),
        }
    }
}

static HOSTNAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62}[A-Za-z0-9])?)*$")
        .expect("valid hostname regex")
});

/// Targets end up as arguments to nmap/nuclei, so anything that is not a
/// plain IP, CIDR or RFC 1123 hostname is rejected (no option injection).
pub fn validate_host_token(raw: &str) -> Result<()> {
    if raw.parse::<IpAddr>().is_ok() || raw.parse::<IpNet>().is_ok() || HOSTNAME.is_match(raw) {
        Ok(())
    } else {
        bail!("invalid target `{raw}`: expected IP, CIDR or hostname")
    }
}

pub async fn resolve(inputs: &[String], max_hosts: usize) -> Result<Vec<Target>> {
    let mut out: Vec<Target> = Vec::new();
    for raw in inputs {
        let raw = raw.trim();
        validate_host_token(raw)?;
        if let Ok(net) = raw.parse::<IpNet>() {
            let hosts: Vec<IpAddr> = if net.prefix_len() == net.max_prefix_len() {
                vec![net.addr()]
            } else {
                net.hosts().take(max_hosts + 1).collect()
            };
            if hosts.len() > max_hosts {
                bail!(
                    "{raw} expands to more than {max_hosts} hosts; raise --max-hosts if intended"
                );
            }
            out.extend(hosts.into_iter().map(|addr| Target {
                name: addr.to_string(),
                addr,
            }));
        } else if let Ok(addr) = raw.parse::<IpAddr>() {
            out.push(Target {
                name: raw.to_string(),
                addr,
            });
        } else {
            let addrs: Vec<IpAddr> = tokio::net::lookup_host((raw, 0))
                .await
                .with_context(|| format!("cannot resolve {raw}"))?
                .map(|sa| sa.ip())
                .collect();
            let addr = addrs
                .iter()
                .find(|a| a.is_ipv4())
                .or(addrs.first())
                .copied()
                .with_context(|| format!("{raw} resolved to no addresses"))?;
            out.push(Target {
                name: raw.to_string(),
                addr,
            });
        }
        if out.len() > max_hosts {
            bail!("more than {max_hosts} hosts in scope; raise --max-hosts if intended");
        }
    }
    out.dedup_by(|a, b| a.addr == b.addr && a.name == b.name);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_option_injection() {
        assert!(validate_host_token("-oN/tmp/x").is_err());
        assert!(validate_host_token("a b").is_err());
        assert!(validate_host_token("host;rm").is_err());
        assert!(validate_host_token("10.0.0.0/24").is_ok());
        assert!(validate_host_token("srv-01.corp.local").is_ok());
        assert!(validate_host_token("::1").is_ok());
    }

    #[tokio::test]
    async fn cidr_expansion_is_bounded() {
        let t = resolve(&["10.0.0.0/30".into()], 16).await.unwrap();
        assert_eq!(t.len(), 2);
        assert!(resolve(&["10.0.0.0/16".into()], 256).await.is_err());
        let single = resolve(&["10.0.0.5/32".into()], 1).await.unwrap();
        assert_eq!(single[0].addr.to_string(), "10.0.0.5");
    }
}
