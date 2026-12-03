//! Native probes for SSLv3, TLS 1.0/1.1, and weak TLS cipher suites.

use std::net::IpAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::model::{Category, Finding, Location, Severity};

const SCANNER: &str = "tls-legacy";
const MAX_RECORD: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolVersion {
    Ssl3,
    Tls10,
    Tls11,
    Tls12,
}

impl ProtocolVersion {
    fn wire(self) -> u16 {
        match self {
            Self::Ssl3 => 0x0300,
            Self::Tls10 => 0x0301,
            Self::Tls11 => 0x0302,
            Self::Tls12 => 0x0303,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeResult {
    Accepted { version: u16, cipher: u16 },
    Rejected,
    Inconclusive(String),
}

/// Builds a raw TLS record containing one ClientHello.
pub fn client_hello(version: ProtocolVersion, ciphers: &[u16], sni: Option<&str>) -> Vec<u8> {
    let client_version = version.wire();
    let mut hello = Vec::new();
    hello.push(1); // ClientHello
    hello.extend_from_slice(&[0, 0, 0]); // handshake length, filled below
    hello.extend_from_slice(&client_version.to_be_bytes());

    // This value is only used to make each probe distinguishable; it is not a
    // cryptographic nonce because the client never establishes a session.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut random = [0u8; 32];
    random[..16].copy_from_slice(&now.to_be_bytes());
    for (i, byte) in random[16..].iter_mut().enumerate() {
        *byte = ((now >> (i % 16)) as u8).wrapping_add((i as u8).wrapping_mul(37));
    }
    hello.extend_from_slice(&random);
    hello.push(0); // empty session id
    let cipher_len = ciphers.len().saturating_mul(2).min(u16::MAX as usize) as u16;
    hello.extend_from_slice(&cipher_len.to_be_bytes());
    for cipher in ciphers.iter().take(cipher_len as usize / 2) {
        hello.extend_from_slice(&cipher.to_be_bytes());
    }
    hello.extend_from_slice(&[1, 0]); // one null compression method

    if version != ProtocolVersion::Ssl3 {
        let mut extensions = Vec::new();
        if let Some(name) = sni.filter(|v| !v.is_empty() && v.parse::<IpAddr>().is_err()) {
            let name = name.as_bytes();
            if name.len() <= u16::MAX as usize - 5 {
                let list_len = (name.len() + 3) as u16;
                let ext_len = (name.len() + 5) as u16;
                extensions.extend_from_slice(&0u16.to_be_bytes()); // server_name
                extensions.extend_from_slice(&ext_len.to_be_bytes());
                extensions.extend_from_slice(&list_len.to_be_bytes());
                extensions.push(0); // host_name
                extensions.extend_from_slice(&(name.len() as u16).to_be_bytes());
                extensions.extend_from_slice(name);
            }
        }
        // supported_groups: secp256r1, secp384r1, X25519
        extensions.extend_from_slice(&[0, 10, 0, 8, 0, 6, 0, 23, 0, 24, 0, 29]);
        // ec_point_formats: uncompressed
        extensions.extend_from_slice(&[0, 11, 0, 2, 1, 0]);
        // renegotiation_info: empty renegotiated_connection
        extensions.extend_from_slice(&[0xff, 1, 0, 1, 0]);
        if version == ProtocolVersion::Tls12 {
            // signature_algorithms: RSA/ECDSA SHA-256 and SHA-384
            extensions.extend_from_slice(&[0, 13, 0, 10, 0, 8, 4, 1, 5, 1, 4, 3, 5, 3]);
        }
        let ext_len = extensions.len().min(u16::MAX as usize) as u16;
        hello.extend_from_slice(&ext_len.to_be_bytes());
        hello.extend_from_slice(&extensions[..ext_len as usize]);
    }

    let body_len = hello.len() - 4;
    let body_len = body_len.min(0x00ff_ffff);
    hello[1] = ((body_len >> 16) & 0xff) as u8;
    hello[2] = ((body_len >> 8) & 0xff) as u8;
    hello[3] = (body_len & 0xff) as u8;

    let record_len = hello.len().min(u16::MAX as usize) as u16;
    let mut record = Vec::with_capacity(5 + record_len as usize);
    record.push(0x16);
    record.extend_from_slice(
        &(if version == ProtocolVersion::Ssl3 {
            0x0300u16
        } else {
            0x0301u16
        })
        .to_be_bytes(),
    );
    record.extend_from_slice(&record_len.to_be_bytes());
    record.extend_from_slice(&hello[..record_len as usize]);
    record
}

/// Parses one server record, returning only a ServerHello or alert result.
pub fn parse_server_response(buf: &[u8]) -> ProbeResult {
    if buf.len() < 5 {
        return ProbeResult::Inconclusive("truncated TLS record header".into());
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if buf[0] == 0x15 {
        return ProbeResult::Rejected;
    }
    if buf[0] != 0x16 {
        return ProbeResult::Inconclusive(format!("unexpected TLS record type 0x{:02x}", buf[0]));
    }
    if record_len > MAX_RECORD {
        return ProbeResult::Inconclusive("server record exceeds probe limit".into());
    }
    if buf.len() < 5 + record_len {
        return ProbeResult::Inconclusive("truncated TLS record".into());
    }
    let payload = &buf[5..5 + record_len];
    if payload.len() < 4 {
        return ProbeResult::Inconclusive("truncated TLS handshake".into());
    }
    if payload[0] != 2 {
        return ProbeResult::Inconclusive(format!("unexpected handshake type {}", payload[0]));
    }
    let handshake_len =
        ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | payload[3] as usize;
    if handshake_len + 4 > payload.len() || handshake_len < 38 {
        return ProbeResult::Inconclusive("truncated or malformed ServerHello".into());
    }
    let body = &payload[4..4 + handshake_len];
    let version = u16::from_be_bytes([body[0], body[1]]);
    let session_len = body[34] as usize;
    let cipher_at = 35 + session_len;
    if cipher_at + 3 > body.len() {
        return ProbeResult::Inconclusive("malformed ServerHello fields".into());
    }
    let cipher = u16::from_be_bytes([body[cipher_at], body[cipher_at + 1]]);
    ProbeResult::Accepted { version, cipher }
}

/// Opens a TCP connection and exchanges a single raw ClientHello probe.
pub async fn probe(
    host: &str,
    port: u16,
    sni: Option<&str>,
    version: ProtocolVersion,
    ciphers: &[u16],
    timeout: Duration,
) -> ProbeResult {
    let operation = async {
        let mut stream = TcpStream::connect((host, port))
            .await
            .map_err(|e| e.to_string())?;
        stream
            .write_all(&client_hello(version, ciphers, sni))
            .await
            .map_err(|e| e.to_string())?;
        let mut header = [0u8; 5];
        match stream.read_exact(&mut header).await {
            Ok(_) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::UnexpectedEof
                    || e.kind() == std::io::ErrorKind::ConnectionReset =>
            {
                return Err("peer closed before responding".to_string());
            }
            Err(e) => return Err(e.to_string()),
        }
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if len > MAX_RECORD {
            return Ok(ProbeResult::Inconclusive(
                "server record exceeds probe limit".into(),
            ));
        }
        let mut record = Vec::with_capacity(5 + len);
        record.extend_from_slice(&header);
        record.resize(5 + len, 0);
        if let Err(e) = stream.read_exact(&mut record[5..]).await {
            return Ok(
                if e.kind() == std::io::ErrorKind::ConnectionReset
                    || e.kind() == std::io::ErrorKind::UnexpectedEof
                {
                    ProbeResult::Rejected
                } else {
                    ProbeResult::Inconclusive(e.to_string())
                },
            );
        }
        Ok(parse_server_response(&record))
    };
    match tokio::time::timeout(timeout, operation).await {
        Ok(Ok(result)) => result,
        Ok(Err(error)) if error == "peer closed before responding" => ProbeResult::Rejected,
        Ok(Err(error)) => ProbeResult::Inconclusive(error),
        Err(_) => ProbeResult::Inconclusive("probe timed out".into()),
    }
}

/// Tests protocol and weak-cipher compatibility and emits actionable findings.
pub async fn assess(host: &str, port: u16, sni: Option<&str>, timeout: Duration) -> Vec<Finding> {
    const BROAD: &[u16] = &[
        0x0000, 0x0001, 0x0002, 0x0004, 0x0005, 0x000a, 0x000b, 0x000c, 0x000d, 0x0013, 0x0016,
        0x0018, 0x002f, 0x0035, 0x003b, 0x003c, 0x003d, 0x0041, 0x0067, 0x006b, 0x0084, 0x0088,
        0x009c, 0x009d, 0xc007, 0xc009, 0xc00a, 0xc011, 0xc012, 0xc013, 0xc014, 0xc023, 0xc024,
        0xc027, 0xc028, 0xc02b, 0xc02c, 0xc02f, 0xc030,
    ];
    let location = Location::Network {
        host: host.to_string(),
        port: Some(port),
        service: Some("tls".into()),
    };
    let mut findings = Vec::new();
    let mut all_inconclusive = true;
    for (version, rule, severity, title) in [
        (
            ProtocolVersion::Ssl3,
            "tls.sslv3-enabled",
            Severity::High,
            "SSLv3 is enabled",
        ),
        (
            ProtocolVersion::Tls10,
            "tls.tls10-enabled",
            Severity::Medium,
            "TLS 1.0 is enabled",
        ),
        (
            ProtocolVersion::Tls11,
            "tls.tls11-enabled",
            Severity::Medium,
            "TLS 1.1 is enabled",
        ),
    ] {
        let result = probe(host, port, sni, version, BROAD, timeout).await;
        if !matches!(result, ProbeResult::Inconclusive(_)) {
            all_inconclusive = false;
        }
        if let ProbeResult::Accepted { cipher, .. } = result {
            findings.push(make_finding(
                &location,
                rule,
                severity,
                title,
                cipher,
                "Disable SSLv3 and obsolete TLS protocol versions.",
                &[
                    "https://www.rfc-editor.org/rfc/rfc7568",
                    "https://www.rfc-editor.org/rfc/rfc8996",
                ],
            ));
        }
    }

    // Probe weak families separately so a server choosing one suite cannot
    // conceal support for another family in the same offer.
    for (suites, rule, severity, title, remediation, refs) in [
        (
            &[0x0001u16, 0x0002, 0x0003, 0x0004, 0x0005][..],
            "tls.export-cipher",
            Severity::High,
            "Export-grade TLS cipher accepted",
            "Disable export-grade cipher suites and use modern TLS suites.",
            &["https://www.rfc-editor.org/rfc/rfc7465"][..],
        ),
        (
            &[0x0000u16, 0x0006, 0x0007, 0x0008, 0x0009][..],
            "tls.null-cipher",
            Severity::Critical,
            "NULL-encryption TLS cipher accepted",
            "Disable NULL and other unauthenticated or unencrypted cipher suites.",
            &["https://www.rfc-editor.org/rfc/rfc5246"][..],
        ),
        (
            &[
                0x0018u16, 0x001b, 0x001e, 0x001f, 0xc015, 0xc016, 0xc017, 0xc018,
            ][..],
            "tls.anon-cipher",
            Severity::High,
            "Anonymous TLS cipher accepted",
            "Disable anonymous DH/ECDH cipher suites and require authenticated key exchange.",
            &["https://www.rfc-editor.org/rfc/rfc5246"][..],
        ),
        (
            &[
                0x0003u16, 0x0005, 0x0008, 0x0009, 0x0018, 0x001b, 0x0028, 0x0029, 0xc002, 0xc007,
                0xc008, 0xc011, 0xc012,
            ][..],
            "tls.rc4-cipher",
            Severity::High,
            "RC4 TLS cipher accepted",
            "Disable RC4 cipher suites.",
            &["https://www.rfc-editor.org/rfc/rfc7465"][..],
        ),
        (
            &[
                0x000a_u16, 0x000d, 0x0013, 0x0016, 0x001b, 0x003b, 0x003d, 0x0084, 0x0088, 0xc007,
                0xc009, 0xc00a,
            ][..],
            "tls.3des-cipher",
            Severity::Medium,
            "3DES TLS cipher accepted",
            "Disable 3DES and other 64-bit block cipher suites.",
            &["https://www.rfc-editor.org/rfc/rfc7525"][..],
        ),
        (
            &[
                0x002f_u16, 0x0035, 0x003c, 0x003d, 0x0067, 0x006b, 0x0084, 0x0088,
            ][..],
            "tls.cbc-only",
            Severity::Info,
            "CBC-only TLS cipher accepted",
            "Prefer AEAD suites such as AES-GCM or ChaCha20-Poly1305.",
            &["https://www.rfc-editor.org/rfc/rfc9325"][..],
        ),
    ] {
        let result = probe(host, port, sni, ProtocolVersion::Tls12, suites, timeout).await;
        if !matches!(result, ProbeResult::Inconclusive(_)) {
            all_inconclusive = false;
        }
        if let ProbeResult::Accepted { cipher, .. } = result {
            findings.push(make_finding(
                &location,
                rule,
                severity,
                title,
                cipher,
                remediation,
                refs,
            ));
        }
    }
    if all_inconclusive {
        Vec::new()
    } else {
        findings
    }
}

fn make_finding(
    location: &Location,
    rule: &str,
    severity: Severity,
    title: &str,
    cipher: u16,
    remediation: &str,
    refs: &[&str],
) -> Finding {
    Finding::new(
        SCANNER,
        rule,
        Category::Tls,
        severity,
        title,
        location.clone(),
    )
    .description(format!(
        "The server accepted cipher {} (0x{cipher:04x}).",
        cipher_name(cipher)
    ))
    .remediation(remediation)
    .references(refs.iter().copied())
}

fn cipher_name(code: u16) -> &'static str {
    match code {
        0x0000 => "TLS_NULL_WITH_NULL_NULL",
        0x0001 => "TLS_RSA_WITH_NULL_MD5",
        0x0002 => "TLS_RSA_WITH_NULL_SHA",
        0x0003 => "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
        0x0004 => "TLS_RSA_WITH_RC4_128_MD5",
        0x0005 => "TLS_RSA_WITH_RC4_128_SHA",
        0x0006 => "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
        0x0007 => "TLS_RSA_WITH_IDEA_CBC_SHA",
        0x0008 => "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
        0x0009 => "TLS_RSA_WITH_DES_CBC_SHA",
        0x000a => "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        0x0018 => "TLS_DH_anon_WITH_RC4_128_MD5",
        0x001b => "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
        0x002f => "TLS_RSA_WITH_AES_128_CBC_SHA",
        0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA",
        0x003b => "TLS_RSA_WITH_NULL_SHA256",
        0x003c => "TLS_RSA_WITH_AES_128_CBC_SHA256",
        0x003d => "TLS_RSA_WITH_AES_256_CBC_SHA256",
        0x0067 => "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
        0x006b => "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
        0x0084 => "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
        0x0088 => "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA",
        0x009c => "TLS_RSA_WITH_AES_128_GCM_SHA256",
        0x009d => "TLS_RSA_WITH_AES_256_GCM_SHA384",
        0xc002 => "TLS_ECDH_ECDSA_WITH_RC4_128_SHA",
        0xc007 => "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
        0xc008 => "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
        0xc009 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        0xc00a => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        0xc011 => "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
        0xc012 => "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
        0xc013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        0xc014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        0xc015 => "TLS_ECDH_anon_WITH_NULL_SHA",
        0xc016 => "TLS_ECDH_anon_WITH_RC4_128_SHA",
        0xc017 => "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA",
        0xc018 => "TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
        0xc023 => "TLS_ECDHE_ECDSA_WITH_AES_128_SHA256",
        0xc024 => "TLS_ECDHE_ECDSA_WITH_AES_256_SHA384",
        0xc027 => "TLS_ECDHE_RSA_WITH_AES_128_SHA256",
        0xc028 => "TLS_ECDHE_RSA_WITH_AES_256_SHA384",
        0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        _ => "unknown TLS cipher",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn canned_server_hello(version: u16, cipher: u16) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&version.to_be_bytes());
        body.extend_from_slice(&[0; 32]);
        body.push(0); // session id
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(0); // null compression
        let n = body.len();
        let mut hs = vec![2, 0, 0, n as u8];
        hs.extend(body);
        let n = hs.len() as u16;
        let mut record = vec![0x16, 3, 1, (n >> 8) as u8, n as u8];
        record.extend(hs);
        record
    }

    #[test]
    fn client_hello_has_valid_lengths_ciphers_and_sni() {
        let hello = client_hello(ProtocolVersion::Tls12, &[0x002f, 0xc02f], Some("scan.test"));
        assert_eq!(&hello[..3], &[0x16, 0x03, 0x01]);
        assert_eq!(
            u16::from_be_bytes([hello[3], hello[4]]) as usize,
            hello.len() - 5
        );
        let body = &hello[5..];
        let hs_len = ((body[1] as usize) << 16) | ((body[2] as usize) << 8) | body[3] as usize;
        assert_eq!(hs_len, body.len() - 4);
        assert!(hello.windows(4).any(|w| w == [0, 0x2f, 0xc0, 0x2f]));
        assert!(hello.windows(9).any(|w| w == b"scan.test"));
        // IP literals must not be sent as SNI: the first extension after the
        // single cipher and null compression is supported_groups (0x000a).
        let no_sni = client_hello(ProtocolVersion::Tls12, &[0x002f], Some("127.0.0.1"));
        let ext_start = 5 + 4 + 2 + 32 + 1 + 2 + 2 + 2;
        assert_eq!(&no_sni[ext_start + 2..ext_start + 4], &[0, 10]);
        assert!(!no_sni.windows(9).any(|w| w == b"127.0.0.1"));
    }

    #[test]
    fn parses_server_hello_alert_and_bad_input() {
        assert_eq!(
            parse_server_response(&canned_server_hello(0x0301, 0x002f)),
            ProbeResult::Accepted {
                version: 0x0301,
                cipher: 0x002f
            }
        );
        assert_eq!(
            parse_server_response(&[0x15, 3, 3, 0, 2, 2, 40]),
            ProbeResult::Rejected
        );
        assert!(matches!(
            parse_server_response(&[0x16, 3]),
            ProbeResult::Inconclusive(_)
        ));
        assert!(matches!(
            parse_server_response(b"garbage"),
            ProbeResult::Inconclusive(_)
        ));
    }

    #[tokio::test]
    async fn local_server_hello_is_reported_by_probe_and_assess() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hello = canned_server_hello(0x0301, 0x002f);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            // Drain the whole ClientHello: closing with unread data makes
            // Windows send RST, which the client would see as a rejection.
            let mut header = [0u8; 5];
            stream.read_exact(&mut header).await.unwrap();
            let mut rest = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
            stream.read_exact(&mut rest).await.unwrap();
            stream.write_all(&hello).await.unwrap();
            stream.shutdown().await.ok();
        });
        assert_eq!(
            probe(
                "127.0.0.1",
                port,
                None,
                ProtocolVersion::Tls10,
                &[0x002f],
                Duration::from_secs(2)
            )
            .await,
            ProbeResult::Accepted {
                version: 0x0301,
                cipher: 0x002f
            }
        );
        server.await.unwrap();

        // Answer all nine assess probes, accepting only the TLS 1.0 request.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hello = canned_server_hello(0x0301, 0x002f);
        let server = tokio::spawn(async move {
            for _ in 0..9 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut header = [0u8; 5];
                if stream.read_exact(&mut header).await.is_err() {
                    continue;
                }
                let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
                let mut record = vec![0; record_len];
                if stream.read_exact(&mut record).await.is_err() {
                    continue;
                }
                if record.get(4..6) == Some(&[3, 1]) {
                    stream.write_all(&hello).await.unwrap();
                } else {
                    stream.write_all(&[0x15, 3, 1, 0, 2, 2, 40]).await.unwrap();
                }
            }
        });
        let findings = assess("127.0.0.1", port, None, Duration::from_secs(2)).await;
        assert!(findings.iter().any(|f| f.rule_id == "tls.tls10-enabled"));
        server.await.unwrap();
    }
}
