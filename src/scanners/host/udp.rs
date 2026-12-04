//! UDP service probes. UDP has no handshake, so a closed port and a filtered
//! port look the same; only services that answer a well-formed request are
//! reported. Each probe targets a known reflection/amplification or
//! information-disclosure issue and sends a single small read-only request.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use futures::stream::{self, StreamExt};
use tokio::net::UdpSocket;

use super::targets::Target;
use crate::model::{Category, Finding, Location, Severity};

const SCANNER: &str = "udp";
const MAX_DATAGRAM: usize = 64 * 1024;
const MAX_TEXT: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    DnsVersion,
    DnsRecursion,
    NtpMonlist,
    NtpReadvar,
    SnmpPublic,
    Ssdp,
    Memcached,
}

impl Probe {
    pub const ALL: [Probe; 7] = [
        Probe::DnsVersion,
        Probe::DnsRecursion,
        Probe::NtpMonlist,
        Probe::NtpReadvar,
        Probe::SnmpPublic,
        Probe::Ssdp,
        Probe::Memcached,
    ];

    pub fn port(self) -> u16 {
        match self {
            Probe::DnsVersion | Probe::DnsRecursion => 53,
            Probe::NtpMonlist | Probe::NtpReadvar => 123,
            Probe::SnmpPublic => 161,
            Probe::Ssdp => 1900,
            Probe::Memcached => 11211,
        }
    }

    fn service(self) -> &'static str {
        match self {
            Probe::DnsVersion | Probe::DnsRecursion => "dns",
            Probe::NtpMonlist | Probe::NtpReadvar => "ntp",
            Probe::SnmpPublic => "snmp",
            Probe::Ssdp => "ssdp",
            Probe::Memcached => "memcached",
        }
    }

    /// Request bytes. Transaction ids are fixed: responses are matched by
    /// the connected socket, and tests stay deterministic.
    pub fn request(self) -> Vec<u8> {
        match self {
            Probe::DnsVersion => dns_query(0x7264, "version.bind", 16, 3, false),
            Probe::DnsRecursion => dns_query(0x7265, "example.com", 1, 1, true),
            // NTP mode 7 (private), implementation XNTPD (3), MON_GETLIST_1 (42).
            Probe::NtpMonlist => vec![0x17, 0x00, 0x03, 0x2a, 0, 0, 0, 0],
            // NTP mode 6 (control), opcode READVAR (2), sequence 1, association 0.
            Probe::NtpReadvar => vec![0x16, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0],
            Probe::SnmpPublic => snmp_get_sysdescr(b"public"),
            Probe::Ssdp => b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\
MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"
                .to_vec(),
            // memcached UDP frame header (request id, seq 0, 1 datagram) + text command.
            Probe::Memcached => {
                let mut v = vec![0x72, 0x64, 0, 0, 0, 1, 0, 0];
                v.extend_from_slice(b"stats\r\n");
                v
            }
        }
    }
}

fn dns_query(id: u16, name: &str, qtype: u16, qclass: u16, recursion: bool) -> Vec<u8> {
    let mut v = Vec::with_capacity(32 + name.len());
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&[if recursion { 0x01 } else { 0x00 }, 0x00]);
    v.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // QD=1, AN=NS=AR=0
    for label in name.split('.') {
        v.push(label.len() as u8);
        v.extend_from_slice(label.as_bytes());
    }
    v.push(0);
    v.extend_from_slice(&qtype.to_be_bytes());
    v.extend_from_slice(&qclass.to_be_bytes());
    v
}

/// BER TLV with the short length form; every body built here is < 128 bytes.
fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag, body.len() as u8];
    v.extend_from_slice(body);
    v
}

/// BER-encoded SNMPv2c GetRequest for sysDescr.0 (1.3.6.1.2.1.1.1.0).
fn snmp_get_sysdescr(community: &[u8]) -> Vec<u8> {
    snmp_message(0xa0, community, &[0x05, 0x00])
}

fn snmp_message(pdu_tag: u8, community: &[u8], value: &[u8]) -> Vec<u8> {
    let oid = tlv(0x06, &[0x2b, 6, 1, 2, 1, 1, 1, 0]);
    let varbind = tlv(0x30, &[oid, value.to_vec()].concat());
    let varbinds = tlv(0x30, &varbind);
    let pdu = tlv(
        pdu_tag,
        &[
            tlv(0x02, &[0x72, 0x64]), // request-id
            tlv(0x02, &[0]),          // error-status
            tlv(0x02, &[0]),          // error-index
            varbinds,
        ]
        .concat(),
    );
    tlv(
        0x30,
        &[tlv(0x02, &[1]), tlv(0x04, community), pdu].concat(), // version 1 = v2c
    )
}

/// Response assessment, pure so every probe is testable without a network.
pub fn assess(probe: Probe, host: &str, request_len: usize, resp: &[u8]) -> Vec<Finding> {
    let loc = Location::Network {
        host: host.to_string(),
        port: Some(probe.port()),
        service: Some(format!("{}/udp", probe.service())),
    };
    let amplification = resp.len() as f64 / request_len.max(1) as f64;
    let finding = |rule: &str, sev: Severity, title: &str| {
        Finding::new(
            SCANNER,
            rule,
            Category::Misconfiguration,
            sev,
            title,
            loc.clone(),
        )
    };
    match probe {
        Probe::DnsVersion => {
            let Some(msg) = dns_parse(resp) else {
                return Vec::new();
            };
            match msg.first_txt {
                Some(version) if msg.rcode == 0 => vec![
                    finding(
                        "dns-version-disclosure",
                        Severity::Low,
                        "DNS server discloses its version",
                    )
                    .description(format!("version.bind CH TXT = \"{}\"", clip(&version)))
                    .remediation("Hide the version (BIND: `version \"none\";`)."),
                ],
                _ => Vec::new(),
            }
        }
        Probe::DnsRecursion => match dns_parse(resp) {
            Some(msg) if msg.recursion_available && msg.rcode == 0 && msg.answers > 0 => vec![
                finding(
                    "dns-open-resolver",
                    Severity::Medium,
                    "DNS server resolves recursively for this scanner",
                )
                .description(
                    "Recursive lookups are answered for an arbitrary client: usable for \
                     DNS amplification and cache-poisoning attempts.",
                )
                .remediation("Restrict recursion to internal clients (`allow-recursion`).")
                .references([
                    "https://www.cisa.gov/news-events/alerts/2013/03/29/dns-amplification-attacks",
                ]),
            ],
            _ => Vec::new(),
        },
        Probe::NtpMonlist => {
            // Mode 7 response bit set, implementation 3, request code 42.
            let is_monlist = resp.len() >= 8
                && resp[0] & 0x80 != 0
                && resp[0] & 0x07 == 7
                && resp[2] == 0x03
                && resp[3] & 0x7f == 0x2a;
            if !is_monlist {
                return Vec::new();
            }
            vec![
                finding(
                    "ntp-monlist-enabled",
                    Severity::High,
                    "NTP monlist enabled (amplification)",
                )
                .description(format!(
                    "ntpd answers MON_GETLIST ({} bytes for a {request_len}-byte request, \
                     {amplification:.0}x) and leaks recent client addresses.",
                    resp.len()
                ))
                .remediation("Upgrade ntpd to 4.2.7p26+ or add `disable monitor` / `restrict default noquery`.")
                .cves(["CVE-2013-5211"]),
            ]
        }
        Probe::NtpReadvar => {
            let is_control_response =
                resp.len() >= 12 && resp[0] & 0x07 == 6 && resp[1] & 0x80 != 0;
            if !is_control_response {
                return Vec::new();
            }
            let text = String::from_utf8_lossy(&resp[12..]);
            let version = text
                .split(',')
                .find_map(|kv| kv.trim().strip_prefix("version="))
                .map(|v| clip(v.trim_matches('"')));
            vec![
                finding(
                    "ntp-mode6-enabled",
                    Severity::Low,
                    "NTP control queries (mode 6) answered",
                )
                .description(match version {
                    Some(v) => format!("READVAR answered; ntpd version \"{v}\"."),
                    None => "READVAR answered; system variables are readable.".into(),
                })
                .remediation("Add `restrict default noquery` (and `nomodify`) to ntp.conf."),
            ]
        }
        Probe::SnmpPublic => match snmp_response_text(resp) {
            Some(sys_descr) => vec![
                finding(
                    "snmp-default-community",
                    Severity::High,
                    "SNMP accepts the default community \"public\"",
                )
                .description(format!("sysDescr.0 = \"{}\"", clip(&sys_descr)))
                .remediation(
                    "Disable SNMPv1/v2c or set a strong community restricted by source; \
                     prefer SNMPv3 with authPriv.",
                )
                .cves(["CVE-1999-0517"]),
            ],
            None => Vec::new(),
        },
        Probe::Ssdp => {
            let text = String::from_utf8_lossy(resp);
            if !text.starts_with("HTTP/1.1 200") {
                return Vec::new();
            }
            let server = text
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("server")
                        .then(|| clip(v.trim()))
                })
                .unwrap_or_default();
            vec![
                finding(
                    "ssdp-exposed",
                    Severity::Medium,
                    "SSDP/UPnP answers unicast discovery",
                )
                .description(format!(
                    "M-SEARCH answered (SERVER: \"{server}\"); SSDP is a common reflection \
                     vector and exposes UPnP device details."
                ))
                .remediation("Disable UPnP/SSDP or block UDP 1900 at the perimeter."),
            ]
        }
        Probe::Memcached => {
            let body = resp.get(8..).unwrap_or_default();
            if !body.starts_with(b"STAT ") {
                return Vec::new();
            }
            let version = String::from_utf8_lossy(body)
                .lines()
                .find_map(|l| l.strip_prefix("STAT version ").map(|v| clip(v.trim())));
            vec![
                finding(
                    "memcached-udp-exposed",
                    Severity::High,
                    "memcached UDP enabled (amplification)",
                )
                .description(format!(
                    "memcached answers `stats` over UDP{}; reflection factors reach 10,000x+.",
                    version
                        .map(|v| format!(" (version {v})"))
                        .unwrap_or_default()
                ))
                .remediation(
                    "Start memcached with `-U 0` and bind it to localhost or a private interface.",
                )
                .cves(["CVE-2018-1000115"]),
            ]
        }
    }
}

fn clip(s: &str) -> String {
    let clean: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let clean = clean.trim();
    match clean.char_indices().nth(MAX_TEXT) {
        Some((i, _)) => format!("{}…", &clean[..i]),
        None => clean.to_string(),
    }
}

struct DnsMessage {
    rcode: u8,
    recursion_available: bool,
    answers: u16,
    first_txt: Option<String>,
}

fn dns_parse(b: &[u8]) -> Option<DnsMessage> {
    if b.len() < 12 || b[2] & 0x80 == 0 {
        return None; // not a response
    }
    let rcode = b[3] & 0x0f;
    let recursion_available = b[3] & 0x80 != 0;
    let qd = u16::from_be_bytes([b[4], b[5]]);
    let answers = u16::from_be_bytes([b[6], b[7]]);
    let mut pos = 12;
    for _ in 0..qd {
        pos = skip_name(b, pos)? + 4;
    }
    let mut first_txt = None;
    for _ in 0..answers {
        pos = skip_name(b, pos)?;
        let rr = b.get(pos..pos + 10)?;
        let rtype = u16::from_be_bytes([rr[0], rr[1]]);
        let rdlen = u16::from_be_bytes([rr[8], rr[9]]) as usize;
        let rdata = b.get(pos + 10..pos + 10 + rdlen)?;
        if rtype == 16 && first_txt.is_none() {
            let len = *rdata.first()? as usize;
            first_txt = Some(String::from_utf8_lossy(rdata.get(1..1 + len)?).into_owned());
        }
        pos += 10 + rdlen;
    }
    Some(DnsMessage {
        rcode,
        recursion_available,
        answers,
        first_txt,
    })
}

/// Returns the offset just past a (possibly compressed) DNS name.
fn skip_name(b: &[u8], mut pos: usize) -> Option<usize> {
    for _ in 0..128 {
        let len = *b.get(pos)?;
        match len {
            0 => return Some(pos + 1),
            l if l & 0xc0 == 0xc0 => return b.get(pos + 1).map(|_| pos + 2),
            l => pos += 1 + l as usize,
        }
    }
    None
}

/// Minimal BER walk of an SNMP GetResponse: returns the first OCTET STRING
/// value inside the varbind list when error-status is 0.
fn snmp_response_text(b: &[u8]) -> Option<String> {
    fn read(b: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
        let tag = *b.get(pos)?;
        let first = *b.get(pos + 1)? as usize;
        let (len, hdr) = if first < 0x80 {
            (first, 2)
        } else {
            let n = first & 0x7f;
            if n == 0 || n > 2 {
                return None;
            }
            let mut len = 0usize;
            for i in 0..n {
                len = (len << 8) | *b.get(pos + 2 + i)? as usize;
            }
            (len, 2 + n)
        };
        let start = pos + hdr;
        (start + len <= b.len()).then_some((tag, start, len))
    }
    let (tag, msg, _) = read(b, 0)?;
    if tag != 0x30 {
        return None;
    }
    let (_, ver, ver_len) = read(b, msg)?; // version
    let (_, comm, comm_len) = read(b, ver + ver_len)?; // community
    let (pdu_tag, pdu, _) = read(b, comm + comm_len)?;
    if pdu_tag != 0xa2 {
        return None; // not a GetResponse
    }
    let (_, rid, rid_len) = read(b, pdu)?;
    let (_, err, err_len) = read(b, rid + rid_len)?;
    if b[err..err + err_len].iter().any(|&x| x != 0) {
        return None;
    }
    let (_, idx, idx_len) = read(b, err + err_len)?;
    let (_, list, _) = read(b, idx + idx_len)?;
    let (_, bind, _) = read(b, list)?;
    let (_, oid, oid_len) = read(b, bind)?;
    let (vtag, val, val_len) = read(b, oid + oid_len)?;
    (vtag == 0x04).then(|| String::from_utf8_lossy(&b[val..val + val_len]).into_owned())
}

async fn exchange(addr: SocketAddr, req: &[u8], timeout: Duration) -> Option<Vec<u8>> {
    let bind: SocketAddr = match addr.ip() {
        IpAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        IpAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let sock = UdpSocket::bind(bind).await.ok()?;
    sock.connect(addr).await.ok()?;
    let mut buf = vec![0u8; MAX_DATAGRAM];
    // One retransmit: UDP loss is normal and a single drop must not hide a service.
    for _ in 0..2 {
        sock.send(req).await.ok()?;
        match tokio::time::timeout(timeout, sock.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                buf.truncate(n);
                return Some(buf);
            }
            // ICMP port unreachable surfaces as a recv error on a connected socket.
            Ok(Err(_)) => return None,
            Err(_) => continue,
        }
    }
    None
}

pub async fn scan(targets: &[Target], concurrency: usize, timeout: Duration) -> Vec<Finding> {
    let jobs: Vec<(Target, Probe)> = targets
        .iter()
        .flat_map(|t| Probe::ALL.into_iter().map(move |p| (t.clone(), p)))
        .collect();
    stream::iter(jobs)
        .map(|(t, probe)| async move {
            let req = probe.request();
            match exchange(SocketAddr::new(t.addr, probe.port()), &req, timeout).await {
                Some(resp) => assess(probe, &t.name, req.len(), &resp),
                None => Vec::new(),
            }
        })
        .buffer_unordered(concurrency.clamp(1, 64))
        .concat()
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(probe: Probe, resp: &[u8]) -> Vec<String> {
        assess(probe, "10.0.0.1", probe.request().len(), resp)
            .into_iter()
            .map(|f| f.rule_id)
            .collect()
    }

    /// Builds a DNS response for `query` with one answer RR.
    fn dns_response(query: &[u8], ra: bool, rtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut r = query.to_vec();
        r[2] |= 0x80; // QR
        r[3] = if ra { 0x80 } else { 0x00 };
        r[7] = 1; // ANCOUNT
        r.extend_from_slice(&[0xc0, 0x0c]); // pointer to the question name
        r.extend_from_slice(&rtype.to_be_bytes());
        r.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        r.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        r.extend_from_slice(rdata);
        r
    }

    #[test]
    fn dns_version_and_recursion() {
        let q = Probe::DnsVersion.request();
        let resp = dns_response(&q, false, 16, b"\x069.18.1");
        let f = assess(Probe::DnsVersion, "ns1", q.len(), &resp);
        assert_eq!(f[0].rule_id, "dns-version-disclosure");
        assert!(f[0].description.contains("9.18.1"));

        let q = Probe::DnsRecursion.request();
        assert_eq!(
            ids(
                Probe::DnsRecursion,
                &dns_response(&q, true, 1, &[93, 184, 216, 34])
            ),
            ["dns-open-resolver"]
        );
        // Authoritative-only server: answers but recursion not available.
        assert!(
            ids(
                Probe::DnsRecursion,
                &dns_response(&q, false, 1, &[1, 2, 3, 4])
            )
            .is_empty()
        );
        // Queries are never mistaken for responses.
        assert!(ids(Probe::DnsRecursion, &q).is_empty());
        assert!(ids(Probe::DnsVersion, &[0xff; 5]).is_empty());
    }

    #[test]
    fn ntp_monlist_and_readvar() {
        let mut monlist = vec![0x97, 0x00, 0x03, 0x2a];
        monlist.extend(std::iter::repeat_n(0u8, 440));
        let f = assess(Probe::NtpMonlist, "ntp", 8, &monlist);
        assert_eq!(f[0].rule_id, "ntp-monlist-enabled");
        assert_eq!(f[0].cve, ["CVE-2013-5211"]);
        assert!(f[0].description.contains("56x"), "{}", f[0].description);
        // Error responses (e.g. "request not supported") are not monlist data.
        assert!(ids(Probe::NtpMonlist, &[0x17, 0x00, 0x03, 0x00]).is_empty());

        let mut readvar = vec![0x16, 0x82, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        readvar.extend_from_slice(b"version=\"ntpd 4.2.6p5@1.2349-o\", processor=\"x86_64\"");
        let f = assess(Probe::NtpReadvar, "ntp", 12, &readvar);
        assert_eq!(f[0].rule_id, "ntp-mode6-enabled");
        assert!(f[0].description.contains("ntpd 4.2.6p5"));
    }

    #[test]
    fn snmp_request_is_valid_ber_and_response_parses() {
        let req = Probe::SnmpPublic.request();
        assert_eq!(req[0], 0x30);
        assert_eq!(req[1] as usize, req.len() - 2);
        let resp = snmp_message(0xa2, b"public", &tlv(0x04, b"Linux core-sw1 5.10"));
        let f = assess(Probe::SnmpPublic, "sw1", req.len(), &resp);
        assert_eq!(f.len(), 1);
        assert!(f[0].description.contains("core-sw1"));
        // A GetRequest echoed back is not an answer.
        assert!(ids(Probe::SnmpPublic, &req).is_empty());
        // Truncated input never panics and never reports.
        for n in 0..resp.len() {
            assert!(assess(Probe::SnmpPublic, "sw1", req.len(), &resp[..n]).is_empty());
        }
    }

    #[test]
    fn ssdp_and_memcached() {
        let ssdp = b"HTTP/1.1 200 OK\r\nSERVER: Linux/3.4 UPnP/1.0 MiniUPnPd/1.9\r\nST: upnp:rootdevice\r\n\r\n";
        let f = assess(Probe::Ssdp, "gw", 100, ssdp);
        assert_eq!(f[0].rule_id, "ssdp-exposed");
        assert!(f[0].description.contains("MiniUPnPd/1.9"));

        let mut mc = vec![0x72, 0x64, 0, 0, 0, 1, 0, 0];
        mc.extend_from_slice(b"STAT pid 1\r\nSTAT version 1.5.6\r\nEND\r\n");
        let f = assess(Probe::Memcached, "cache", 15, &mc);
        assert_eq!(f[0].rule_id, "memcached-udp-exposed");
        assert!(f[0].description.contains("1.5.6"));
        assert!(ids(Probe::Memcached, b"short").is_empty());
    }

    #[test]
    fn fingerprints_distinguish_services_and_ignore_text() {
        let a = assess(
            Probe::Ssdp,
            "gw",
            100,
            b"HTTP/1.1 200 OK\r\nSERVER: a\r\n\r\n",
        );
        let b = assess(
            Probe::Ssdp,
            "gw",
            100,
            b"HTTP/1.1 200 OK\r\nSERVER: b\r\n\r\n",
        );
        assert_eq!(a[0].fingerprint, b[0].fingerprint);
        assert!(matches!(
            &a[0].location,
            Location::Network { service: Some(s), .. } if s == "ssdp/udp"
        ));
    }

    #[tokio::test]
    async fn local_round_trip() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (_, peer) = server.recv_from(&mut buf).await.unwrap();
            server
                .send_to(b"HTTP/1.1 200 OK\r\nSERVER: test\r\n\r\n", peer)
                .await
                .unwrap();
        });
        let resp = exchange(addr, &Probe::Ssdp.request(), Duration::from_secs(2))
            .await
            .expect("response");
        assert!(resp.starts_with(b"HTTP/1.1 200"));
        task.await.unwrap();
    }
}
