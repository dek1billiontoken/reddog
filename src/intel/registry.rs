//! OCI/Docker Registry v2 client: reference parsing, anonymous Bearer token
//! auth, manifest/index selection (linux/amd64) and digest-verified layer
//! download. Only data is fetched; nothing from an image is executed.

use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use std::net::{IpAddr, SocketAddr};

use super::http::{HttpClient, Response, Url};

pub const MAX_MANIFEST_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_LAYER_BYTES: usize = 512 * 1024 * 1024;
pub const MAX_LAYERS: usize = 256;
/// Total compressed bytes downloaded for one image.
pub const MAX_IMAGE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.index.v1+json, \
application/vnd.docker.distribution.manifest.list.v2+json, \
application/vnd.oci.image.manifest.v1+json, \
application/vnd.docker.distribution.manifest.v2+json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageReference {
    pub registry: String,
    pub repository: String,
    pub reference: String,
    pub is_digest: bool,
}

impl ImageReference {
    pub fn parse(input: &str) -> Result<Self> {
        if input.is_empty()
            || input.len() > 512
            || input
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            || input.contains(['?', '#', '\\'])
        {
            bail!("invalid container image reference");
        }
        let (name, reference, is_digest) = if let Some((n, d)) = input.rsplit_once('@') {
            if !d.starts_with("sha256:")
                || d.len() != 71
                || !d[7..].bytes().all(|b| b.is_ascii_hexdigit())
            {
                bail!("only full sha256 image digests are supported");
            }
            (n, d.to_ascii_lowercase(), true)
        } else {
            let slash = input.rfind('/');
            if let Some(i) = input.rfind(':').filter(|i| slash.is_none_or(|s| *i > s)) {
                (&input[..i], input[i + 1..].to_string(), false)
            } else {
                (input, "latest".to_string(), false)
            }
        };
        let mut parts = name.split('/').collect::<Vec<_>>();
        let first = parts[0];
        let registry_explicit =
            parts.len() > 1 && (first == "localhost" || first.contains('.') || first.contains(':'));
        if parts
            .iter()
            .skip(usize::from(registry_explicit))
            .any(|p| !valid_component(p))
        {
            bail!("invalid image name component");
        }
        let registry = if registry_explicit {
            parts.remove(0).to_ascii_lowercase()
        } else {
            "registry-1.docker.io".into()
        };
        if !valid_registry(&registry) {
            bail!("invalid registry host");
        }
        if parts.len() == 1 && !registry_explicit {
            parts.insert(0, "library");
        }
        if parts.is_empty() || !valid_reference(&reference, is_digest) {
            bail!("invalid image tag or digest");
        }
        Ok(Self {
            registry,
            repository: parts.join("/"),
            reference,
            is_digest,
        })
    }

    pub fn manifest_url(&self) -> String {
        format!(
            "https://{}/v2/{}/manifests/{}",
            self.registry, self.repository, self.reference
        )
    }
}

fn valid_component(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.len() <= 255
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-'
        })
}
fn valid_registry(s: &str) -> bool {
    let (host, port) = s.rsplit_once(':').map_or((s, None), |(h, p)| (h, Some(p)));
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && port.is_none_or(|p| !p.is_empty() && p.parse::<u16>().is_ok())
}
fn valid_reference(s: &str, digest: bool) -> bool {
    if digest {
        return s.starts_with("sha256:")
            && s.len() == 71
            && s[7..].bytes().all(|b| b.is_ascii_hexdigit());
    }
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Descriptor {
    pub digest: String,
    pub size: u64,
    pub media_type: String,
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(default, rename = "mediaType")]
    media_type: String,
    #[serde(default)]
    layers: Vec<RawDescriptor>,
    #[serde(default)]
    manifests: Vec<RawDescriptor>,
    #[serde(default)]
    config: Option<RawDescriptor>,
}
#[derive(Deserialize)]
struct RawDescriptor {
    digest: String,
    size: u64,
    #[serde(default, rename = "mediaType")]
    media_type: String,
    #[serde(default)]
    platform: Option<Platform>,
}
#[derive(Deserialize)]
struct Platform {
    os: String,
    architecture: String,
}

pub fn select_manifest(json: &[u8]) -> Result<(Vec<Descriptor>, Option<Descriptor>)> {
    if json.len() > MAX_MANIFEST_BYTES {
        bail!("manifest exceeds size limit");
    }
    let root: Manifest = serde_json::from_slice(json)?;
    if !root.manifests.is_empty() {
        bail!("expected an image manifest, got a manifest index");
    }
    descriptors(root.layers, root.config)
}

fn is_index(json: &[u8]) -> bool {
    serde_json::from_slice::<Manifest>(json).is_ok_and(|m| {
        !m.manifests.is_empty()
            || m.media_type.contains("manifest.list")
            || m.media_type.contains("image.index")
    })
}
fn descriptors(
    layers: Vec<RawDescriptor>,
    config: Option<RawDescriptor>,
) -> Result<(Vec<Descriptor>, Option<Descriptor>)> {
    if layers.len() > MAX_LAYERS {
        bail!("image has too many layers");
    }
    let mut result = Vec::with_capacity(layers.len());
    for d in layers {
        validate_digest(&d.digest)?;
        if d.size > MAX_LAYER_BYTES as u64 {
            bail!("layer exceeds size limit");
        }
        result.push(Descriptor {
            digest: d.digest,
            size: d.size,
            media_type: d.media_type,
        });
    }
    let config = config
        .map(|d| -> Result<Descriptor> {
            validate_digest(&d.digest)?;
            Ok(Descriptor {
                digest: d.digest,
                size: d.size,
                media_type: d.media_type,
            })
        })
        .transpose()?;
    Ok((result, config))
}

pub fn select_index_manifest(json: &[u8]) -> Result<Descriptor> {
    if json.len() > MAX_MANIFEST_BYTES {
        bail!("manifest exceeds size limit");
    }
    let root: Manifest = serde_json::from_slice(json)?;
    root.manifests
        .into_iter()
        .find(|d| {
            d.platform
                .as_ref()
                .is_some_and(|p| p.os == "linux" && p.architecture == "amd64")
        })
        .map(|d| {
            validate_digest(&d.digest)?;
            if d.size > MAX_MANIFEST_BYTES as u64 {
                bail!("child manifest exceeds size limit");
            }
            Ok(Descriptor {
                digest: d.digest,
                size: d.size,
                media_type: d.media_type,
            })
        })
        .transpose()?
        .ok_or_else(|| anyhow!("manifest index has no linux/amd64 image"))
}

pub fn verify_blob(expected_digest: &str, bytes: &[u8], declared_size: u64) -> Result<()> {
    validate_digest(expected_digest)?;
    if bytes.len() > MAX_LAYER_BYTES || bytes.len() as u64 != declared_size {
        bail!("blob size mismatch or limit exceeded");
    }
    let got = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
    if got != expected_digest {
        bail!("blob digest mismatch");
    }
    Ok(())
}
fn validate_digest(d: &str) -> Result<()> {
    if d.starts_with("sha256:") && d.len() == 71 && d[7..].bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        bail!("invalid sha256 digest")
    }
}

/// Parses the registry's Bearer challenge without accepting controls or URL injection.
pub fn bearer_challenge(value: &str) -> Result<(String, String, String)> {
    if value.len() > 4096
        || value.bytes().any(|b| b.is_ascii_control())
        || !value.to_ascii_lowercase().starts_with("bearer ")
    {
        bail!("unsupported registry authentication challenge");
    }
    let mut realm = None;
    let mut service = None;
    let mut scope = None;
    for item in value[7..].split(',') {
        let (k, v) = item
            .trim()
            .split_once('=')
            .ok_or_else(|| anyhow!("malformed bearer challenge"))?;
        let v = v
            .trim()
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .ok_or_else(|| anyhow!("malformed bearer challenge value"))?;
        match k.trim() {
            "realm" => realm = Some(v.to_owned()),
            "service" => service = Some(v.to_owned()),
            "scope" => scope = Some(v.to_owned()),
            _ => {}
        }
    }
    let realm = realm.ok_or_else(|| anyhow!("bearer challenge has no realm"))?;
    if !realm.starts_with("https://") {
        bail!("registry token realm must use HTTPS");
    }
    Ok((
        realm,
        service.unwrap_or_default(),
        scope.unwrap_or_default(),
    ))
}

/// Loopback, private, link-local, CGNAT, unspecified, broadcast or multicast,
/// including IPv4-mapped IPv6 forms of those.
fn is_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let o = v6.octets();
            // Forms that carry an IPv4 address are judged by that address:
            // mapped/compatible (::ffff:a.b.c.d, ::a.b.c.d), NAT64 (64:ff9b::/96,
            // which DNS64 networks use for every public host, so it cannot be
            // rejected outright) and 6to4 (2002:AABB:CCDD::/16).
            let embedded = if let Some(v4) = v6.to_ipv4() {
                Some(v4)
            } else if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                Some(std::net::Ipv4Addr::new(o[12], o[13], o[14], o[15]))
            } else if s[0] == 0x2002 {
                Some(std::net::Ipv4Addr::new(o[2], o[3], o[4], o[5]))
            } else {
                None
            };
            if let Some(v4) = embedded {
                return is_internal_ip(IpAddr::V4(v4));
            }
            v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
                // Local-use NAT64 (64:ff9b:1::/48) and deprecated site-local.
                || (s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1)
                || (s[0] & 0xffc0) == 0xfec0
        }
    }
}

/// The registry picks the token realm, so a hostile registry could point it
/// at an internal service. A realm on the registry's own host is allowed (the
/// user chose that host, e.g. a private registry on 10.x); any other realm
/// host must resolve only to public addresses. The token request then skips
/// redirects so a public realm cannot bounce elsewhere. Residual DNS-rebinding
/// between this check and the connect is bounded by certificate validation:
/// the internal endpoint would need a publicly trusted cert for the name.
async fn check_realm(realm: &str, registry: &str) -> Result<()> {
    let realm = Url::parse(realm)?;
    let registry = Url::parse(&format!("https://{registry}/"))?;
    let host = realm.host.to_ascii_lowercase();
    if host == registry.host.to_ascii_lowercase() {
        return Ok(());
    }
    if host == "localhost" || host.ends_with(".localhost") {
        bail!("registry token realm points at a local address");
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((bare, realm.port))
        .await
        .with_context(|| format!("resolving registry token realm {host}"))?
        .collect();
    if addrs.is_empty() || addrs.iter().any(|a| is_internal_ip(a.ip())) {
        bail!("registry token realm {host} resolves to a local or internal address");
    }
    Ok(())
}

fn query_escape(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Anonymous pull session against one repository.
struct Session<'a> {
    http: &'a HttpClient,
    image: &'a ImageReference,
    token: Option<String>,
}

impl Session<'_> {
    async fn get(&mut self, url: &str, accept: &str, max: usize) -> Result<Response> {
        for attempt in 0..2 {
            let auth = self.token.as_ref().map(|t| format!("Bearer {t}"));
            let mut headers = vec![("Accept", accept)];
            if let Some(a) = &auth {
                headers.push(("Authorization", a));
            }
            let resp = self.http.get_with(url, &headers, max).await?;
            if resp.status == 401 && attempt == 0 {
                let challenge = resp
                    .header("www-authenticate")
                    .ok_or_else(|| anyhow!("registry requires auth but sent no challenge"))?;
                self.token = Some(self.fetch_token(challenge).await?);
                continue;
            }
            return resp.ok();
        }
        bail!(
            "registry rejected anonymous pull of {}",
            self.image.repository
        )
    }

    async fn fetch_token(&self, challenge: &str) -> Result<String> {
        let (realm, service, scope) = bearer_challenge(challenge)?;
        check_realm(&realm, &self.image.registry).await?;
        let scope = if scope.is_empty() {
            format!("repository:{}:pull", self.image.repository)
        } else {
            scope
        };
        let mut url = format!("{realm}?scope={}", query_escape(&scope));
        if !service.is_empty() {
            url.push_str(&format!("&service={}", query_escape(&service)));
        }
        let resp = self.http.get_no_redirect(&url, 64 * 1024).await?;
        // Status only: the token endpoint's body is registry-controlled text.
        if !(200..300).contains(&resp.status) {
            bail!("registry token endpoint returned HTTP {}", resp.status);
        }
        let v: serde_json::Value =
            serde_json::from_slice(&resp.body).context("registry token response")?;
        v.get("token")
            .or_else(|| v.get("access_token"))
            .and_then(serde_json::Value::as_str)
            .filter(|t| !t.is_empty() && !t.bytes().any(|b| b.is_ascii_control()))
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("registry token response has no token"))
    }
}

fn base_url(image: &ImageReference) -> String {
    format!("https://{}/v2/{}", image.registry, image.repository)
}

/// Downloads the linux/amd64 image's layers (compressed, digest-verified),
/// in order. Credentials are never used: private images need `docker save`.
pub async fn fetch_layers(http: &HttpClient, image: &ImageReference) -> Result<Vec<Vec<u8>>> {
    let mut session = Session {
        http,
        image,
        token: None,
    };
    let mut manifest = session
        .get(&image.manifest_url(), MANIFEST_ACCEPT, MAX_MANIFEST_BYTES)
        .await
        .context("fetching manifest")?
        .body;
    if image.is_digest {
        verify_digest(&image.reference, &manifest)?;
    }
    if is_index(&manifest) {
        let child = select_index_manifest(&manifest)?;
        manifest = session
            .get(
                &format!("{}/manifests/{}", base_url(image), child.digest),
                MANIFEST_ACCEPT,
                MAX_MANIFEST_BYTES,
            )
            .await
            .context("fetching platform manifest")?
            .body;
        verify_digest(&child.digest, &manifest)?;
    }
    let (layers, _config) = select_manifest(&manifest)?;
    let total: u64 = layers.iter().map(|l| l.size).sum();
    if total > MAX_IMAGE_BYTES {
        bail!("image layers total {total} bytes, above the {MAX_IMAGE_BYTES}-byte limit");
    }
    let mut out = Vec::with_capacity(layers.len());
    for layer in &layers {
        let blob = session
            .get(
                &format!("{}/blobs/{}", base_url(image), layer.digest),
                "*/*",
                layer.size as usize + 64 * 1024,
            )
            .await
            .with_context(|| format!("fetching layer {}", layer.digest))?
            .body;
        verify_blob(&layer.digest, &blob, layer.size)?;
        out.push(blob);
    }
    Ok(out)
}

fn verify_digest(expected: &str, bytes: &[u8]) -> Result<()> {
    validate_digest(expected)?;
    let got = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
    if !got.eq_ignore_ascii_case(expected) {
        bail!("manifest digest mismatch (expected {expected}, got {got})");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_ip_ranges() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.1.2.3",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::",
            "::127.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::1",
            "2002:7f00:1::1",
            "fec0::1",
            "240.0.0.1",
            "198.18.0.1",
        ] {
            assert!(is_internal_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "100.128.0.1",
            "2606:4700::1111",
            "::ffff:1.1.1.1",
            "64:ff9b::808:808",
            "2002:808:808::1",
        ] {
            assert!(!is_internal_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn realm_policy() {
        for (realm, registry) in [
            ("https://127.0.0.1/token", "ghcr.io"),
            ("https://169.254.169.254/latest", "registry-1.docker.io"),
            ("https://10.0.0.5:8443/t", "quay.io"),
            ("https://[::1]/t", "ghcr.io"),
            ("https://[::ffff:127.0.0.1]/t", "ghcr.io"),
            ("https://localhost/t", "ghcr.io"),
        ] {
            assert!(check_realm(realm, registry).await.is_err(), "{realm}");
        }
        // A private registry may serve tokens from its own host.
        assert!(
            check_realm("https://10.0.0.5:5000/token", "10.0.0.5:5000")
                .await
                .is_ok()
        );
        assert!(
            check_realm("https://registry.corp.local/token", "REGISTRY.corp.local")
                .await
                .is_ok()
        );
    }
    #[test]
    fn references_parse_and_reject_injection() {
        let r = ImageReference::parse("nginx").unwrap();
        assert_eq!(
            (
                r.registry.as_str(),
                r.repository.as_str(),
                r.reference.as_str()
            ),
            ("registry-1.docker.io", "library/nginx", "latest")
        );
        assert_eq!(
            ImageReference::parse("localhost:5000/a/b:v1")
                .unwrap()
                .registry,
            "localhost:5000"
        );
        assert!(ImageReference::parse("ghcr.io/a/b@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_ok());
        for s in [
            "a;cmd",
            "a?x",
            "a/../b",
            "--input=x",
            "host/a:v1\nX:y",
            "foo:bad/tag",
        ] {
            assert!(ImageReference::parse(s).is_err(), "{s}");
        }
    }
    #[test]
    fn manifest_and_index_selection() {
        let digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let idx = format!(
            r#"{{"manifests":[{{"digest":"{digest}","size":2,"mediaType":"x","platform":{{"os":"windows","architecture":"amd64"}}}},{{"digest":"{digest}","size":2,"mediaType":"x","platform":{{"os":"linux","architecture":"amd64"}}}}]}}"#
        );
        assert_eq!(
            select_index_manifest(idx.as_bytes()).unwrap().digest,
            digest
        );
        let m = format!(
            r#"{{"layers":[{{"digest":"{digest}","size":1,"mediaType":"x"}}],"config":{{"digest":"{digest}","size":1}}}}"#
        );
        assert_eq!(select_manifest(m.as_bytes()).unwrap().0.len(), 1);
    }
    #[test]
    fn index_detection_and_escaping() {
        assert!(is_index(br#"{"manifests":[{"digest":"x","size":1}]}"#));
        assert!(is_index(
            br#"{"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}"#
        ));
        assert!(!is_index(br#"{"layers":[]}"#));
        assert!(select_manifest(br#"{"manifests":[{"digest":"x","size":1}]}"#).is_err());
        assert_eq!(
            query_escape("repository:library/nginx:pull"),
            "repository%3Alibrary%2Fnginx%3Apull"
        );
        let (realm, service, scope) = bearer_challenge(
            r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/nginx:pull""#,
        )
        .unwrap();
        assert_eq!(realm, "https://auth.docker.io/token");
        assert_eq!(service, "registry.docker.io");
        assert_eq!(scope, "repository:library/nginx:pull");
        assert!(bearer_challenge(r#"Bearer realm="http://evil/token""#).is_err());
        assert!(
            verify_digest(
                &format!("sha256:{}", hex::encode(Sha256::digest(b"m"))),
                b"m"
            )
            .is_ok()
        );
        assert!(
            verify_digest(
                &format!("sha256:{}", hex::encode(Sha256::digest(b"m"))),
                b"n"
            )
            .is_err()
        );
    }

    #[test]
    fn digest_mismatch_rejected() {
        assert!(
            verify_blob(
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                b"x",
                1
            )
            .is_err()
        );
    }
}
