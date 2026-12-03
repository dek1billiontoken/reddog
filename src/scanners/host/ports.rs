//! Native TCP connect scan with banner grabbing and safe, read-only probes for
//! services that are commonly exposed without authentication.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Result, bail};
use futures::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::targets::Target;
use crate::model::{Category, Finding, Location, Severity};

const SCANNER: &str = "ports";

/// Ports worth checking on enterprise servers when no explicit list is given.
pub const TOP_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 81, 110, 111, 135, 139, 143, 161, 389, 443, 445, 465, 514, 587, 636,
    873, 993, 995, 1080, 1433, 1521, 1883, 2049, 2181, 2375, 2376, 2379, 2380, 3000, 3128, 3268,
    3306, 3389, 4443, 4848, 5000, 5432, 5601, 5672, 5900, 5984, 5985, 5986, 6379, 6443, 7001, 8000,
    8008, 8080, 8081, 8086, 8088, 8443, 8500, 8888, 9000, 9042, 9090, 9092, 9100, 9200, 9300, 9443,
    10000, 10250, 10443, 11211, 15672, 27017, 50000,
];

pub fn parse_ports(spec: &str) -> Result<Vec<u16>> {
    let spec = spec.trim();
    match spec {
        "" | "top" => return Ok(TOP_PORTS.to_vec()),
        "all" => return Ok((1..=u16::MAX).collect()),
        _ => {}
    }
    let mut ports = Vec::new();
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        if let Some((a, b)) = part.split_once('-') {
            let (a, b): (u16, u16) = (a.trim().parse()?, b.trim().parse()?);
            if a == 0 || a > b {
                bail!("invalid port range `{part}`");
            }
            ports.extend(a..=b);
        } else {
            let p: u16 = part.parse()?;
            if p == 0 {
                bail!("port 0 is not scannable");
            }
            ports.push(p);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    if ports.is_empty() {
        bail!("empty port specification");
    }
    Ok(ports)
}

#[derive(Debug, Clone)]
pub struct OpenPort {
    pub target: Target,
    pub port: u16,
    pub service: &'static str,
    pub banner: Option<String>,
}

pub struct ServiceInfo {
    pub name: &'static str,
    /// Severity of merely being reachable, with the reason.
    pub exposure: Option<(Severity, &'static str)>,
}

pub fn service_for(port: u16) -> ServiceInfo {
    use Severity::*;
    let (name, exposure): (&'static str, Option<(Severity, &'static str)>) = match port {
        21 => (
            "ftp",
            Some((Medium, "FTP transmits credentials in cleartext.")),
        ),
        22 => ("ssh", None),
        23 => (
            "telnet",
            Some((
                High,
                "Telnet transmits credentials and sessions in cleartext.",
            )),
        ),
        25 | 465 | 587 => ("smtp", None),
        53 => ("dns", None),
        80 | 81 | 8000 | 8008 | 8080 | 8081 | 8088 | 8888 | 3000 | 5000 | 9000 | 9090 => {
            ("http", None)
        }
        443 | 4443 | 8443 | 9443 | 10443 => ("https", None),
        110 | 995 => ("pop3", None),
        143 | 993 => ("imap", None),
        111 => (
            "rpcbind",
            Some((
                Medium,
                "RPC portmapper leaks service inventory and enables NFS attacks.",
            )),
        ),
        135 => (
            "msrpc",
            Some((
                Medium,
                "Microsoft RPC endpoint mapper should not be reachable from untrusted networks.",
            )),
        ),
        139 | 445 => (
            "smb",
            Some((
                High,
                "SMB exposure enables relay, brute-force and wormable exploits.",
            )),
        ),
        161 => (
            "snmp",
            Some((Medium, "SNMP often uses default community strings.")),
        ),
        389 | 3268 => (
            "ldap",
            Some((Medium, "Cleartext LDAP exposes directory data and binds.")),
        ),
        636 => ("ldaps", None),
        514 => (
            "rsh/syslog",
            Some((Medium, "Legacy remote shell/syslog service exposed.")),
        ),
        873 => (
            "rsync",
            Some((
                Medium,
                "rsync modules are frequently readable without authentication.",
            )),
        ),
        1080 | 3128 => (
            "proxy",
            Some((
                Medium,
                "Open proxies can be abused to pivot into internal networks.",
            )),
        ),
        1433 => (
            "mssql",
            Some((
                Medium,
                "Database listener reachable from the scanning network.",
            )),
        ),
        1521 => (
            "oracle",
            Some((
                Medium,
                "Database listener reachable from the scanning network.",
            )),
        ),
        3306 => (
            "mysql",
            Some((
                Medium,
                "Database listener reachable from the scanning network.",
            )),
        ),
        5432 => (
            "postgresql",
            Some((
                Medium,
                "Database listener reachable from the scanning network.",
            )),
        ),
        1883 => (
            "mqtt",
            Some((
                Medium,
                "MQTT brokers are often deployed without authentication.",
            )),
        ),
        2049 => (
            "nfs",
            Some((High, "NFS exports may be mountable by any host.")),
        ),
        2181 => (
            "zookeeper",
            Some((High, "ZooKeeper has no authentication by default.")),
        ),
        2375 => (
            "docker",
            Some((Critical, "Unencrypted Docker API grants root on the host.")),
        ),
        2376 => (
            "docker-tls",
            Some((Medium, "Docker API exposed; verify mutual TLS is enforced.")),
        ),
        2379 | 2380 => (
            "etcd",
            Some((
                Critical,
                "etcd stores cluster secrets; exposure leaks Kubernetes credentials.",
            )),
        ),
        3389 => (
            "rdp",
            Some((
                Medium,
                "RDP exposure invites brute-force and pre-auth exploits.",
            )),
        ),
        4848 => (
            "glassfish-admin",
            Some((High, "Application server admin console exposed.")),
        ),
        5601 => ("kibana", Some((Medium, "Kibana UI exposed."))),
        5672 | 15672 => (
            "rabbitmq",
            Some((
                Medium,
                "Message broker reachable; check default guest account.",
            )),
        ),
        5900 => (
            "vnc",
            Some((
                High,
                "VNC is frequently unauthenticated or weakly authenticated.",
            )),
        ),
        5984 => (
            "couchdb",
            Some((
                High,
                "CouchDB has historically defaulted to admin party mode.",
            )),
        ),
        5985 | 5986 => ("winrm", Some((Medium, "WinRM remote management exposed."))),
        6379 => (
            "redis",
            Some((High, "Redis has no authentication by default.")),
        ),
        6443 => (
            "kubernetes-api",
            Some((Medium, "Kubernetes API server reachable.")),
        ),
        7001 => (
            "weblogic",
            Some((
                High,
                "WebLogic T3/admin exposure has a long history of RCE.",
            )),
        ),
        8086 => (
            "influxdb",
            Some((Medium, "Time-series database reachable.")),
        ),
        8500 => (
            "consul",
            Some((High, "Consul API may allow remote command execution.")),
        ),
        9042 => (
            "cassandra",
            Some((
                Medium,
                "Database listener reachable from the scanning network.",
            )),
        ),
        9092 => (
            "kafka",
            Some((Medium, "Kafka brokers often run without authentication.")),
        ),
        9100 => (
            "jetdirect/node-exporter",
            Some((Low, "Printer or metrics endpoint exposed.")),
        ),
        9200 | 9300 => (
            "elasticsearch",
            Some((
                High,
                "Elasticsearch is often reachable without authentication.",
            )),
        ),
        10000 => ("webmin", Some((High, "Webmin admin panel exposed."))),
        10250 => (
            "kubelet",
            Some((High, "Kubelet API may allow command execution in pods.")),
        ),
        11211 => (
            "memcached",
            Some((
                High,
                "Memcached has no authentication and enables amplification.",
            )),
        ),
        27017 => (
            "mongodb",
            Some((High, "MongoDB is often reachable without authentication.")),
        ),
        50000 => (
            "jenkins-agent/sap",
            Some((Medium, "Management service exposed.")),
        ),
        _ => ("unknown", None),
    };
    ServiceInfo { name, exposure }
}

/// Services that send a greeting without being prompted.
fn speaks_first(port: u16) -> bool {
    matches!(
        port,
        21 | 22 | 23 | 25 | 110 | 143 | 465 | 587 | 3306 | 5900
    )
}

pub async fn scan(
    targets: &[Target],
    ports: &[u16],
    concurrency: usize,
    timeout: Duration,
) -> (Vec<OpenPort>, Vec<Finding>) {
    let jobs = targets
        .iter()
        .flat_map(|t| ports.iter().map(move |p| (t.clone(), *p)));
    let mut open: Vec<OpenPort> = futures::stream::iter(jobs)
        .map(|(t, p)| async move { probe(t, p, timeout).await })
        .buffer_unordered(concurrency.max(1))
        .filter_map(|r| async move { r })
        .collect()
        .await;
    open.sort_by_key(|o| (o.target.addr, o.port));

    let mut findings = Vec::new();
    for op in &open {
        findings.extend(port_findings(op));
        findings.extend(active_checks(op, timeout).await);
    }
    (open, findings)
}

async fn probe(target: Target, port: u16, timeout: Duration) -> Option<OpenPort> {
    let addr = SocketAddr::new(target.addr, port);
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let banner = if speaks_first(port) {
        read_some(&mut stream, Duration::from_millis(1500)).await
    } else {
        None
    };
    Some(OpenPort {
        service: service_for(port).name,
        target,
        port,
        banner,
    })
}

async fn read_some(stream: &mut TcpStream, wait: Duration) -> Option<String> {
    let mut buf = [0u8; 512];
    let n = tokio::time::timeout(wait, stream.read(&mut buf))
        .await
        .ok()?
        .ok()?;
    let text: String = String::from_utf8_lossy(&buf[..n])
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .collect();
    let text = text.trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn net_location(op: &OpenPort) -> Location {
    Location::Network {
        host: op.target.name.clone(),
        port: Some(op.port),
        service: Some(op.service.to_string()),
    }
}

pub fn port_findings(op: &OpenPort) -> Vec<Finding> {
    let mut out = Vec::new();
    let info = service_for(op.port);
    let mut desc = format!("TCP {} is open ({}).", op.port, info.name);
    if let Some(b) = &op.banner {
        desc.push_str(&format!(" Banner: {b}"));
    }
    out.push(
        Finding::new(
            SCANNER,
            "open-port",
            Category::Information,
            Severity::Info,
            format!("Open port {}/{}", op.port, info.name),
            net_location(op),
        )
        .description(desc),
    );
    if let Some((sev, why)) = info.exposure {
        out.push(
            Finding::new(
                SCANNER,
                format!("exposed-{}", info.name),
                Category::ExposedService,
                sev,
                format!("{} service exposed", info.name),
                net_location(op),
            )
            .description(why)
            .remediation(
                "Restrict the listener with a host firewall or security group to trusted \
                 management networks, or bind it to localhost.",
            ),
        );
    }
    if let Some(b) = &op.banner
        && b.starts_with("SSH-1.")
    {
        out.push(
            Finding::new(
                SCANNER,
                "ssh-protocol-v1",
                Category::Misconfiguration,
                Severity::High,
                "SSH protocol version 1 supported",
                net_location(op),
            )
            .description(format!(
                "Banner `{b}` advertises the broken SSHv1 protocol."
            ))
            .remediation("Disable protocol 1 in sshd_config and upgrade OpenSSH."),
        );
    }
    out
}

async fn active_checks(op: &OpenPort, timeout: Duration) -> Vec<Finding> {
    let addr = SocketAddr::new(op.target.addr, op.port);
    let Some((rule, title, sev)) = unauth_probe(addr, op.port, timeout).await else {
        return Vec::new();
    };
    vec![
        Finding::new(
            SCANNER,
            rule,
            Category::ExposedService,
            sev,
            title,
            net_location(op),
        )
        .description(format!(
            "An unauthenticated read-only probe to port {} succeeded.",
            op.port
        ))
        .remediation("Enable authentication and restrict network access to trusted clients."),
    ]
}

/// Read-only requests that prove unauthenticated access without changing
/// state. `protocol_port` selects the protocol independently of `addr`.
async fn unauth_probe(
    addr: SocketAddr,
    protocol_port: u16,
    timeout: Duration,
) -> Option<(&'static str, &'static str, Severity)> {
    let (request, marker, rule, title, sev): (&[u8], &str, &str, &str, Severity) =
        match protocol_port {
            6379 => (
                b"PING\r\n",
                "+PONG",
                "redis-no-auth",
                "Redis accepts commands without authentication",
                Severity::Critical,
            ),
            11211 => (
                b"version\r\n",
                "VERSION",
                "memcached-no-auth",
                "Memcached accepts commands without authentication",
                Severity::High,
            ),
            2375 => (
                b"GET /version HTTP/1.0\r\n\r\n",
                "\"ApiVersion\"",
                "docker-api-no-auth",
                "Docker Engine API reachable without authentication",
                Severity::Critical,
            ),
            9200 => (
                b"GET / HTTP/1.0\r\n\r\n",
                "\"cluster_name\"",
                "elasticsearch-no-auth",
                "Elasticsearch reachable without authentication",
                Severity::High,
            ),
            5984 => (
                b"GET /_all_dbs HTTP/1.0\r\n\r\n",
                "HTTP/1.0 200",
                "couchdb-no-auth",
                "CouchDB database list readable without authentication",
                Severity::High,
            ),
            _ => return None,
        };
    let Ok(Ok(mut s)) = tokio::time::timeout(timeout, TcpStream::connect(addr)).await else {
        return None;
    };
    s.write_all(request).await.ok()?;
    let mut buf = vec![0u8; 4096];
    let mut got = 0;
    while got < buf.len() {
        match tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf[got..])).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(n)) => got += n,
        }
        if String::from_utf8_lossy(&buf[..got]).contains(marker) {
            break;
        }
    }
    String::from_utf8_lossy(&buf[..got])
        .contains(marker)
        .then_some((rule, title, sev))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_spec_parsing() {
        assert_eq!(parse_ports("22,80-82,80").unwrap(), vec![22, 80, 81, 82]);
        assert_eq!(parse_ports("top").unwrap(), TOP_PORTS.to_vec());
        assert_eq!(parse_ports("all").unwrap().len(), 65535);
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("90-80").is_err());
        assert!(parse_ports("abc").is_err());
    }

    #[tokio::test]
    async fn detects_open_port_and_unauthenticated_redis() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await
                        && buf[..n].starts_with(b"PING")
                    {
                        let _ = s.write_all(b"+PONG\r\n").await;
                    }
                });
            }
        });
        let target = Target {
            name: "127.0.0.1".into(),
            addr: "127.0.0.1".parse().unwrap(),
        };
        let (open, findings) = scan(
            std::slice::from_ref(&target),
            &[port],
            4,
            Duration::from_millis(500),
        )
        .await;
        assert_eq!(open.len(), 1);
        assert!(findings.iter().any(|f| f.rule_id == "open-port"));

        let addr = SocketAddr::new(target.addr, port);
        let hit = unauth_probe(addr, 6379, Duration::from_millis(500)).await;
        assert_eq!(hit.map(|h| h.0), Some("redis-no-auth"));
        // Same server does not answer like memcached.
        assert!(
            unauth_probe(addr, 11211, Duration::from_millis(500))
                .await
                .is_none()
        );
    }
}
