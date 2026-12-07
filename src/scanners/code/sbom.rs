//! Native SBOM generation (CycloneDX 1.6 and SPDX 2.3 JSON) from lockfiles and
//! supported pack declarations. Output is deterministic apart from timestamp, serial number and
//! namespace. A package locked by several lockfiles appears once, because
//! CycloneDX `bom-ref` values must be unique.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use chrono::{SecondsFormat, Utc};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::inventory::Package;
use super::license::{SpdxLicense, spdx_license};

struct Component<'a> {
    package: &'a Package,
    purl: String,
    license: Option<&'a str>,
    lockfiles: BTreeSet<&'a str>,
}

/// One entry per purl, ordered by purl.
fn components(packages: &[Package]) -> Vec<Component<'_>> {
    let mut sorted: Vec<&Package> = packages.iter().collect();
    sorted.sort();
    let mut by_purl: BTreeMap<String, Component<'_>> = BTreeMap::new();
    for package in sorted {
        let purl = package.purl();
        let entry = by_purl.entry(purl.clone()).or_insert_with(|| Component {
            package,
            purl,
            license: None,
            lockfiles: BTreeSet::new(),
        });
        entry.license = entry.license.or(package.license.as_deref());
        entry.lockfiles.insert(&package.source);
    }
    by_purl.into_values().collect()
}

fn timestamp() -> (String, String) {
    let now = Utc::now();
    (
        now.to_rfc3339_opts(SecondsFormat::Secs, true),
        // Sub-second precision keeps serials of back-to-back runs distinct.
        now.to_rfc3339_opts(SecondsFormat::Nanos, true),
    )
}

fn digest(name: &str, components: &[Component<'_>], instant: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in [name, instant]
        .into_iter()
        .chain(components.iter().map(|c| c.purl.as_str()))
    {
        hash.update(part.as_bytes());
        hash.update([0u8]);
    }
    hash.finalize().into()
}

/// RFC 4122 layout with version 4 and variant bits set.
fn uuid(digest: &[u8; 32]) -> String {
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

/// CycloneDX splits namespaces into `group`.
fn group_and_name(package: &Package) -> (Option<&str>, &str) {
    let split = match package.ecosystem {
        "npm" if package.name.starts_with('@') => package.name.split_once('/'),
        "Maven" => package.name.split_once(':'),
        "generic" | "github" | "conan" => package.name.split_once('/'),
        _ => None,
    };
    match split {
        Some((group, name)) => (Some(group), name),
        None => (None, &package.name),
    }
}

fn cyclonedx_component(c: &Component<'_>) -> Value {
    let (group, name) = group_and_name(c.package);
    let mut out = json!({
        "type": "library",
        "bom-ref": c.purl,
        "name": name,
        "version": c.package.version,
        "purl": c.purl,
        "properties": c
            .lockfiles
            .iter()
            .map(|l| json!({"name": if l.to_ascii_lowercase().ends_with(".pdsc") {
                "reddog:cmsis-pdsc"
            } else if c.package.is_osv_supported() {
                "reddog:lockfile"
            } else {
                "reddog:source"
            }, "value": l}))
            .collect::<Vec<_>>(),
    });
    if let Some(group) = group {
        out["group"] = json!(group);
    }
    match c.license.and_then(spdx_license) {
        Some(SpdxLicense::Id(id)) => out["licenses"] = json!([{"license": {"id": id}}]),
        Some(SpdxLicense::Expression(e)) => out["licenses"] = json!([{"expression": e}]),
        None => {}
    }
    out
}

/// Adds AI models (Hugging Face references and model files) to a CycloneDX
/// document as `machine-learning-model` components.
pub fn add_ml_models(doc: &mut Value, models: &[super::ai_models::AiModel]) {
    let Some(list) = doc["components"].as_array_mut() else {
        return;
    };
    let mut seen = std::collections::BTreeSet::new();
    for m in models {
        let key = m.purl.clone().unwrap_or_else(|| format!("file:{}", m.path));
        if !seen.insert(key.clone()) {
            continue;
        }
        let mut c = json!({
            "type": "machine-learning-model",
            "bom-ref": key,
            "name": m.name,
            "properties": [{"name": "reddog:source", "value": m.path}],
        });
        if let Some(p) = &m.purl {
            c["purl"] = json!(p);
        }
        if let Some(r) = &m.revision {
            c["version"] = json!(r);
        }
        if let Some(f) = m.format {
            c["properties"]
                .as_array_mut()
                .expect("properties array")
                .push(json!({"name": "reddog:model-format", "value": f}));
        }
        list.push(c);
    }
}

/// CycloneDX 1.6 JSON document.
pub fn cyclonedx(packages: &[Package], component_name: &str, tool_version: &str) -> Value {
    let components = components(packages);
    let (created, instant) = timestamp();
    let serial = uuid(&digest(component_name, &components, &instant));
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{serial}"),
        "version": 1,
        "metadata": {
            "timestamp": created,
            "tools": {
                "components": [
                    {"type": "application", "name": "reddog", "version": tool_version}
                ]
            },
            "component": {"type": "application", "name": component_name},
        },
        "components": components.iter().map(cyclonedx_component).collect::<Vec<_>>(),
    })
}

/// SPDX identifiers and URI segments allow only `[A-Za-z0-9.-]`.
fn sanitize(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// SPDX 2.3 JSON document.
pub fn spdx(packages: &[Package], document_name: &str, tool_version: &str) -> Value {
    let components = components(packages);
    let (created, instant) = timestamp();
    let hash = hex::encode(digest(document_name, &components, &instant));

    let mut used = HashSet::new();
    let mut entries = Vec::with_capacity(components.len());
    let mut relationships = Vec::with_capacity(components.len());
    for c in &components {
        let base = format!(
            "SPDXRef-Package-{}",
            sanitize(&format!("{}-{}", c.package.name, c.package.version))
        );
        let mut id = base.clone();
        let mut n = 1;
        while !used.insert(id.clone()) {
            n += 1;
            id = format!("{base}-{n}");
        }
        // Free-form names would make the document invalid.
        let declared = match c.license.and_then(spdx_license) {
            Some(SpdxLicense::Id(s) | SpdxLicense::Expression(s)) => s,
            None => "NOASSERTION".to_string(),
        };
        relationships.push(json!({
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": id,
        }));
        entries.push(json!({
            "SPDXID": id,
            "name": c.package.name,
            "versionInfo": c.package.version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": false,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": declared,
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": c.purl,
            }],
        }));
    }

    json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": document_name,
        "documentNamespace": format!(
            "https://reddog.local/spdx/{}-{}",
            sanitize(document_name),
            &hash[..32]
        ),
        "creationInfo": {
            "created": created,
            "creators": [format!("Tool: reddog-{tool_version}")],
        },
        "packages": entries,
        "relationships": relationships,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn identifies_cmsis_pack_from_top_level_release() {
        let xml = r#"<package>
            <vendor>Acme</vendor><name>sample_pack</name>
            <environments><releases><release version="99.0.0"/></releases></environments>
            <releases><release version="2.1.0"/><release version="1.0.0"/></releases>
        </package>"#;
        let pack = crate::scanners::code::vendored::cmsis_pack(xml, "Acme.sample_pack.pdsc".into())
            .unwrap();
        assert_eq!(pack.purl(), "pkg:generic/Acme/sample_pack@2.1.0");
        let bom = super::cyclonedx(&[pack], "fixture", "0.1.0");
        let component = &bom["components"][0];
        assert_eq!(component["name"], "sample_pack");
        assert_eq!(component["properties"][0]["name"], "reddog:cmsis-pdsc");
        assert!(
            crate::scanners::code::vendored::cmsis_pack(
                "<package><vendor>Acme</vendor></package>",
                "bad.pdsc".into()
            )
            .is_none()
        );
    }

    use super::*;

    fn package(
        ecosystem: &'static str,
        name: &str,
        version: &str,
        license: Option<&str>,
    ) -> Package {
        Package {
            ecosystem,
            name: name.into(),
            version: version.into(),
            source: "lock".into(),
            license: license.map(String::from),
            purl_qualifiers: None,
        }
    }

    fn sample() -> Vec<Package> {
        vec![
            package("npm", "@scope/b", "2.0.0", Some("MIT/Apache-2.0")),
            package("npm", "a_b", "1.0.0", Some("mit")),
            package("npm", "a-b", "1.0.0", Some("SEE LICENSE IN x")),
            package("Maven", "org.example:core", "1.2.3", None),
        ]
    }

    fn find<'a>(items: &'a Value, name: &str) -> &'a Value {
        items
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap()
    }

    #[test]
    fn sbom_cyclonedx_structure_groups_and_licenses() {
        let doc = cyclonedx(&sample(), "app", "9.9.9");
        assert_eq!(doc["bomFormat"], "CycloneDX");
        assert_eq!(doc["specVersion"], "1.6");
        assert_eq!(doc["version"], 1);
        let serial = doc["serialNumber"].as_str().unwrap();
        assert!(serial.starts_with("urn:uuid:"));
        assert_eq!(serial.len(), 45);
        assert_eq!(&serial[23..24], "4");
        assert_eq!(
            doc["metadata"]["tools"]["components"][0]["version"],
            "9.9.9"
        );
        assert_eq!(doc["metadata"]["component"]["name"], "app");
        let ts = doc["metadata"]["timestamp"].as_str().unwrap();
        assert!(chrono::DateTime::parse_from_rfc3339(ts).is_ok());

        let c = &doc["components"];
        let scoped = find(c, "b");
        assert_eq!(scoped["group"], "@scope");
        assert_eq!(scoped["purl"], "pkg:npm/%40scope/b@2.0.0");
        assert_eq!(scoped["bom-ref"], scoped["purl"]);
        assert_eq!(
            scoped["licenses"],
            json!([{"expression": "MIT OR Apache-2.0"}])
        );
        assert_eq!(scoped["properties"][0]["value"], "lock");
        assert_eq!(
            find(c, "a_b")["licenses"],
            json!([{"license": {"id": "MIT"}}])
        );
        assert!(find(c, "a-b").get("licenses").is_none());
        let maven = find(c, "core");
        assert_eq!(maven["group"], "org.example");
        assert!(maven.get("licenses").is_none());
    }

    #[test]
    fn sbom_spdx_structure_and_unique_ids() {
        let doc = spdx(&sample(), "my app", "9.9.9");
        assert_eq!(doc["spdxVersion"], "SPDX-2.3");
        assert_eq!(doc["dataLicense"], "CC0-1.0");
        assert_eq!(doc["SPDXID"], "SPDXRef-DOCUMENT");
        assert!(
            doc["documentNamespace"]
                .as_str()
                .unwrap()
                .starts_with("https://reddog.local/spdx/my-app-")
        );
        assert_eq!(doc["creationInfo"]["creators"][0], "Tool: reddog-9.9.9");

        let packages = doc["packages"].as_array().unwrap();
        let ids: HashSet<&str> = packages
            .iter()
            .map(|p| p["SPDXID"].as_str().unwrap())
            .collect();
        // `a_b` and `a-b` sanitize to the same id and need a suffix.
        assert_eq!(ids.len(), 4);
        assert!(ids.contains("SPDXRef-Package-a-b-1.0.0"));
        assert!(ids.contains("SPDXRef-Package-a-b-1.0.0-2"));
        for p in packages {
            assert_eq!(p["externalRefs"][0]["referenceType"], "purl");
            assert!(
                p["externalRefs"][0]["referenceLocator"]
                    .as_str()
                    .unwrap()
                    .starts_with("pkg:")
            );
            assert_eq!(p["filesAnalyzed"], false);
        }
        assert_eq!(doc["relationships"].as_array().unwrap().len(), 4);
        assert_eq!(
            find(&doc["packages"], "@scope/b")["licenseDeclared"],
            "MIT OR Apache-2.0"
        );
        assert_eq!(
            find(&doc["packages"], "a-b")["licenseDeclared"],
            "NOASSERTION"
        );
    }

    #[test]
    fn sbom_is_order_independent_and_merges_lockfiles() {
        let mut packages = sample();
        let mut again = packages[0].clone();
        again.source = "other/lock".into();
        packages.push(again);
        let first = cyclonedx(&packages, "app", "1");
        packages.reverse();
        let second = cyclonedx(&packages, "app", "1");
        assert_eq!(first["components"], second["components"]);
        assert_eq!(first["components"].as_array().unwrap().len(), 4);
        assert_eq!(
            find(&first["components"], "b")["properties"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            spdx(&packages, "d", "1")["packages"],
            spdx(&sample_with_extra(), "d", "1")["packages"]
        );
    }

    fn sample_with_extra() -> Vec<Package> {
        let mut packages = sample();
        let mut again = packages[0].clone();
        again.source = "other/lock".into();
        packages.insert(0, again);
        packages
    }

    #[test]
    fn ml_models_become_cyclonedx_components() {
        use crate::scanners::code::ai_models::hf_references;
        let mut doc = cyclonedx(&sample(), "app", "0.0.0");
        let refs = hf_references(
            "a.py",
            "AutoModel.from_pretrained(\"org/m\", revision=\"v1\")\nAutoModel.from_pretrained(\"org/m\", revision=\"v1\")",
        );
        add_ml_models(&mut doc, &refs);
        let ml: Vec<_> = doc["components"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["type"] == "machine-learning-model")
            .collect();
        assert_eq!(ml.len(), 1);
        assert_eq!(ml[0]["purl"], "pkg:huggingface/org/m@v1");
        assert_eq!(ml[0]["version"], "v1");
    }
}
