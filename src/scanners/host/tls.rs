//! TLS handshake inspection: certificate trust, expiry, key strength and
//! signature algorithm. Legacy protocol versions (SSLv3/TLS 1.0/1.1) cannot be
//! negotiated by rustls; the nmap scanner covers those.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::Utc;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::client::WebPkiServerVerifier;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{
    self, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

use super::ports::OpenPort;
use super::targets::Target;
use crate::model::{Category, Finding, Location, Severity};

const SCANNER: &str = "tls";
pub const TLS_PORTS: &[u16] = &[
    443, 465, 636, 993, 995, 2376, 3269, 4443, 5986, 6443, 8443, 9443, 10250, 10443,
];

/// Accepts every certificate so the handshake completes, while recording what
/// a strict WebPKI verification would have concluded.
#[derive(Debug)]
struct RecordingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    verdict: Arc<Mutex<Option<String>>>,
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Err(e) =
            self.inner
                .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
            && let Ok(mut slot) = self.verdict.lock()
        {
            *slot = Some(e.to_string());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

pub struct TlsInfo {
    pub protocol: String,
    pub cipher: String,
    pub chain: Vec<Vec<u8>>,
    pub verify_error: Option<String>,
}

pub fn server_name(target: &Target) -> Result<ServerName<'static>> {
    Ok(match target.name.parse::<std::net::IpAddr>() {
        Ok(ip) => ServerName::IpAddress(ip.into()),
        Err(_) => ServerName::try_from(target.name.clone()).context("invalid TLS server name")?,
    })
}

pub async fn connect(
    target: &Target,
    port: u16,
    timeout: Duration,
) -> Result<(TlsStream<TcpStream>, TlsInfo)> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = Arc::new(RootCertStore::from_iter(
        webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
    ));
    let inner = WebPkiServerVerifier::builder_with_provider(roots, provider.clone())
        .build()
        .context("building WebPKI verifier")?;
    let verdict = Arc::new(Mutex::new(None));
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("TLS protocol configuration")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RecordingVerifier {
            inner,
            verdict: verdict.clone(),
        }))
        .with_no_client_auth();

    let addr = SocketAddr::new(target.addr, port);
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .context("TCP connect timed out")??;
    let stream = tokio::time::timeout(
        timeout * 3,
        TlsConnector::from(Arc::new(config)).connect(server_name(target)?, tcp),
    )
    .await
    .context("TLS handshake timed out")??;

    let (_, conn) = stream.get_ref();
    let info = TlsInfo {
        protocol: conn
            .protocol_version()
            .map(|v| format!("{v:?}"))
            .unwrap_or_default(),
        cipher: conn
            .negotiated_cipher_suite()
            .map(|c| format!("{:?}", c.suite()))
            .unwrap_or_default(),
        chain: conn
            .peer_certificates()
            .map(|c| c.iter().map(|d| d.as_ref().to_vec()).collect())
            .unwrap_or_default(),
        verify_error: verdict.lock().ok().and_then(|g| g.clone()),
    };
    Ok((stream, info))
}

pub async fn scan(open: &[OpenPort], timeout: Duration) -> Vec<Finding> {
    let candidates = open
        .iter()
        .filter(|o| TLS_PORTS.contains(&o.port) || o.service == "https" || o.service == "http");
    let mut findings = Vec::new();
    for op in candidates {
        // Plain-HTTP ports simply fail the handshake and are skipped.
        let modern = connect(&op.target, op.port, timeout).await;
        let handshake_ok = modern.is_ok();
        if let Ok((_, info)) = modern {
            findings.extend(assess(&op.target, op.port, &info, Utc::now().timestamp()));
        }
        // rustls only speaks TLS 1.2+, so a legacy-only server fails the
        // handshake above; probe well-known TLS ports regardless.
        if handshake_ok || TLS_PORTS.contains(&op.port) {
            findings.extend(
                super::tls_legacy::assess(&op.target.name, op.port, Some(&op.target.name), timeout)
                    .await,
            );
        }
    }
    findings
}

pub fn assess(target: &Target, port: u16, info: &TlsInfo, now: i64) -> Vec<Finding> {
    let loc = Location::Network {
        host: target.name.clone(),
        port: Some(port),
        service: Some("tls".into()),
    };
    let mk = |rule: &str, sev, title: String, desc: String, fix: &str| {
        Finding::new(SCANNER, rule, Category::Tls, sev, title, loc.clone())
            .description(desc)
            .remediation(fix)
    };
    let mut out = vec![mk(
        "tls-handshake",
        Severity::Info,
        format!("TLS service ({})", info.protocol),
        format!("Negotiated {} with {}.", info.protocol, info.cipher),
        "",
    )];

    if let Some(err) = &info.verify_error {
        out.push(mk(
            "certificate-untrusted",
            Severity::Medium,
            "Certificate fails validation".into(),
            format!(
                "Strict WebPKI validation for `{}` failed: {err}",
                target.name
            ),
            "Serve a certificate issued by a trusted CA whose SAN covers the service name, \
             including the full intermediate chain.",
        ));
    }

    let Some(leaf) = info.chain.first() else {
        return out;
    };
    let Ok((_, cert)) = X509Certificate::from_der(leaf) else {
        return out;
    };
    let subject = cert.subject().to_string();
    let not_after = cert.validity().not_after.timestamp();
    let not_before = cert.validity().not_before.timestamp();
    let days_left = (not_after - now) / 86_400;

    if not_after < now {
        out.push(mk(
            "certificate-expired",
            Severity::High,
            "Certificate expired".into(),
            format!("`{subject}` expired {} days ago.", -days_left),
            "Renew the certificate and automate renewal.",
        ));
    } else if days_left < 30 {
        out.push(mk(
            "certificate-expiring",
            Severity::Medium,
            format!("Certificate expires in {days_left} days"),
            format!("`{subject}` expires on {}.", cert.validity().not_after),
            "Renew the certificate before expiry and automate renewal.",
        ));
    }
    if not_before > now {
        out.push(mk(
            "certificate-not-yet-valid",
            Severity::Medium,
            "Certificate not yet valid".into(),
            format!("`{subject}` is valid from {}.", cert.validity().not_before),
            "Check the server clock and certificate issuance.",
        ));
    }
    if cert.subject().as_raw() == cert.issuer().as_raw() {
        out.push(mk(
            "certificate-self-signed",
            Severity::Medium,
            "Self-signed certificate".into(),
            format!("`{subject}` is signed by itself."),
            "Use a certificate from a public or internal enterprise CA.",
        ));
    }
    if let Ok(PublicKey::RSA(rsa)) = cert.public_key().parsed()
        && rsa.key_size() < 2048
    {
        out.push(mk(
            "weak-rsa-key",
            Severity::High,
            format!("Weak RSA key ({} bits)", rsa.key_size()),
            format!("`{subject}` uses an RSA key shorter than 2048 bits."),
            "Reissue with RSA 3072+ or ECDSA P-256.",
        ));
    }
    let sig = cert.signature_algorithm.algorithm.to_id_string();
    // sha1WithRSAEncryption, md5WithRSAEncryption, ecdsa-with-SHA1
    if [
        "1.2.840.113549.1.1.5",
        "1.2.840.113549.1.1.4",
        "1.2.840.10045.4.1",
    ]
    .contains(&sig.as_str())
    {
        out.push(mk(
            "weak-signature-algorithm",
            Severity::High,
            "Certificate signed with SHA-1/MD5".into(),
            format!("Signature algorithm OID {sig} is collision-prone."),
            "Reissue the certificate with a SHA-256 based signature.",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_info_without_certificate() {
        let t = Target {
            name: "example.test".into(),
            addr: "127.0.0.1".parse().unwrap(),
        };
        let info = TlsInfo {
            protocol: "TLSv1_3".into(),
            cipher: "TLS13_AES_256_GCM_SHA384".into(),
            chain: vec![],
            verify_error: Some("invalid peer certificate: UnknownIssuer".into()),
        };
        let f = assess(&t, 443, &info, 0);
        let ids: Vec<_> = f.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(ids, vec!["tls-handshake", "certificate-untrusted"]);
    }

    #[test]
    fn server_name_handles_ip_and_dns() {
        let ip = Target {
            name: "10.1.1.1".into(),
            addr: "10.1.1.1".parse().unwrap(),
        };
        assert!(matches!(
            server_name(&ip).unwrap(),
            ServerName::IpAddress(_)
        ));
        let dns = Target {
            name: "srv.corp".into(),
            addr: "10.1.1.1".parse().unwrap(),
        };
        assert!(matches!(server_name(&dns).unwrap(), ServerName::DnsName(_)));
    }
}
