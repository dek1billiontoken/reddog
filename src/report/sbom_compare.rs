use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

#[derive(Default)]
struct Inventory {
    purls: BTreeSet<String>,
    unmatchable: Vec<String>,
    named: BTreeMap<(String, String), BTreeSet<String>>,
    purl_by_label: BTreeMap<String, BTreeSet<String>>,
}

impl Inventory {
    fn record<'a>(&mut self, component: &Value, purls: impl Iterator<Item = &'a Value>) {
        let mut component_purls = BTreeSet::new();
        for purl in purls {
            if let Some(id) = purl.as_str().and_then(versioned_purl) {
                self.purls.insert(id.to_string());
                component_purls.insert(id.to_owned());
            }
        }
        let name = component["name"].as_str().filter(|s| !s.trim().is_empty());
        let version = component["version"]
            .as_str()
            .or_else(|| component["versionInfo"].as_str())
            .filter(|s| !s.trim().is_empty());
        if let (Some(name), Some(version)) = (name, version) {
            let label = format!("{name} @ {version}");
            self.named
                .entry(normalized_key(name, version))
                .or_default()
                .insert(label.clone());
            self.purl_by_label
                .entry(label)
                .or_default()
                .extend(component_purls.iter().cloned());
        }
        if component_purls.is_empty() {
            self.unmatchable.push(format!(
                "{} @ {}",
                name.unwrap_or("<unnamed>"),
                version.unwrap_or("<unknown version>")
            ));
        }
    }

    fn unique_candidate(&self, key: &(String, String)) -> Option<(&str, Option<&str>)> {
        let labels = self.named.get(key)?;
        let purls: BTreeSet<_> = labels
            .iter()
            .flat_map(|label| &self.purl_by_label[label])
            .collect();
        if purls.len() > 1
            || (labels.len() > 1
                && labels
                    .iter()
                    .any(|label| self.purl_by_label[label].is_empty()))
        {
            return None;
        }
        Some((
            labels.first()?.as_str(),
            purls.first().map(|value| value.as_str()),
        ))
    }

    fn cyclone_components(&mut self, components: &[Value]) {
        for component in components {
            self.record(component, component.get("purl").into_iter());
            if let Some(children) = component["components"].as_array() {
                self.cyclone_components(children);
            }
        }
    }
}

fn normalized_key(name: &str, version: &str) -> (String, String) {
    let base = name.trim().to_ascii_lowercase();
    let base = base.strip_suffix("_stm32").unwrap_or(&base);
    let compact: String = base.chars().filter(char::is_ascii_alphanumeric).collect();
    let leaf = base.rsplit('/').next().unwrap_or(base);
    let name = match (compact.as_str(), leaf) {
        ("cmsis5" | "armsoftwarecmsis5" | "armcmsis", _) => "cmsis",
        (
            "freertos" | "freertoskernel" | "freertosrealtimekernel" | "freertosfreertoskernel",
            _,
        ) => "freertos",
        ("mbedtls" | "mbedtlsmbedtls" | "armmbedtls", _) => "mbedtls",
        ("davegamblecjson", _) => "cjson",
        ("littlefsprojectlittlefs", _) => "littlefs",
        ("liambindlemqttc", _) => "mqttc",
        ("percepiotracerecordersource" | "tracerecordersource", _) => "tracerecorder",
        ("jqueryjquery", _) => "jquery",
        ("lwiplwip", _) => "lwip",
        (_, "filex" | "threadx" | "levelx" | "usbx") => leaf,
        _ => &compact,
    };
    (name.to_owned(), normalized_version(name, version))
}

fn normalized_version(name: &str, raw: &str) -> String {
    let raw = raw.trim().to_ascii_lowercase();
    let raw = raw
        .split_once("/ st modified")
        .map_or(raw.as_str(), |(head, _)| head.trim_end());
    let raw = raw
        .rsplit_once('_')
        .filter(|(_, date)| date.len() == 8 && date.bytes().all(|b| b.is_ascii_digit()))
        .map_or(raw, |(head, _)| head);
    let raw = raw.strip_suffix("_rel").unwrap_or(raw);
    if name == "lwip"
        && let Some(version) = raw
            .strip_prefix("stable-")
            .and_then(|raw| raw.strip_suffix("_release"))
    {
        return version.replace('_', ".");
    }
    let raw = [
        "mbedtls-",
        "mbed-tls-",
        "filex-",
        "threadx-",
        "levelx-",
        "usbx-",
    ]
    .iter()
    .find_map(|prefix| raw.strip_prefix(prefix))
    .unwrap_or(raw);
    let raw = raw
        .strip_prefix('v')
        .filter(|s| s.starts_with(|c: char| c.is_ascii_digit()))
        .unwrap_or(raw);
    if matches!(name, "filex" | "threadx" | "levelx" | "usbx")
        && let Some((head, date)) = raw.rsplit_once('.')
        && matches!(date.len(), 6 | 8)
        && date.bytes().all(|b| b.is_ascii_digit())
        && head.split('.').count() == 3
    {
        return head.to_owned();
    }
    raw.to_owned()
}

fn versioned_purl(raw: &str) -> Option<&str> {
    let base = raw.split(['?', '#']).next()?;
    let (name, version) = base.strip_prefix("pkg:")?.rsplit_once('@')?;
    let (kind, name) = name.split_once('/')?;
    (!kind.is_empty() && !name.is_empty() && !version.is_empty()).then_some(base)
}

fn parse(doc: &Value) -> Result<Inventory> {
    let mut inventory = Inventory::default();
    if doc["bomFormat"].as_str() == Some("CycloneDX") {
        if let Some(components) = doc.get("components") {
            inventory.cyclone_components(components.as_array().context("invalid components")?);
        }
    } else if doc["spdxVersion"]
        .as_str()
        .is_some_and(|version| version.starts_with("SPDX-2."))
    {
        if let Some(packages) = doc.get("packages") {
            for package in packages.as_array().context("invalid packages")? {
                let purls = package["externalRefs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|reference| reference["referenceType"].as_str() == Some("purl"))
                    .filter_map(|reference| reference.get("referenceLocator"));
                inventory.record(package, purls);
            }
        }
    } else {
        bail!("expected CycloneDX or SPDX 2.x JSON");
    }
    inventory.unmatchable.sort();
    Ok(inventory)
}

fn load(path: &Path) -> Result<Inventory> {
    let data = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let data = data.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&data);
    let doc = serde_json::from_slice(data).with_context(|| format!("parse {}", path.display()))?;
    parse(&doc).with_context(|| format!("read SBOM inventory {}", path.display()))
}

pub fn compare_json(reference: &Path, candidate: &Path) -> Result<String> {
    let reference = load(reference)?;
    let candidate = load(candidate)?;
    let matched: Vec<_> = reference.purls.intersection(&candidate.purls).collect();
    let reference_only: Vec<_> = reference.purls.difference(&candidate.purls).collect();
    let candidate_only: Vec<_> = candidate.purls.difference(&reference.purls).collect();
    let coverage =
        (!reference.purls.is_empty()).then(|| matched.len() as f64 / reference.purls.len() as f64);
    let normalized_matches: Vec<_> = reference.named.iter().filter_map(|(key, labels)| {
        let (entry, purl) = candidate.unique_candidate(key)?;
        Some(json!({"name": key.0, "version": key.1, "reference": labels, "candidate": entry, "candidate_purl": purl}))
    }).collect();
    let name_version_candidates: Vec<_> = reference
        .unmatchable
        .iter()
        .filter_map(|label| {
            let (name, version) = label.rsplit_once(" @ ")?;
            let (entry, _) = candidate.unique_candidate(&normalized_key(name, version))?;
            Some(json!({"reference": label, "candidate": entry}))
        })
        .collect();
    Ok(serde_json::to_string_pretty(&json!({
        "matching": "case-sensitive versioned PURL without qualifiers or subpath",
        "reference_coverage": coverage,
        "counts": {
            "matched": matched.len(),
            "normalized_matches": normalized_matches.len(),
            "reference_only": reference_only.len(),
            "candidate_only": candidate_only.len(),
            "reference_unmatchable": reference.unmatchable.len(),
            "candidate_unmatchable": candidate.unmatchable.len(),
        },
        "matched": matched,
        "reference_only": reference_only,
        "candidate_only": candidate_only,
        "reference_unmatchable": reference.unmatchable,
        "candidate_unmatchable": candidate.unmatchable,
        "name_version_candidates": name_version_candidates,
        "normalized_matches": normalized_matches,
    }))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_vendor_names_and_version_decorations() {
        for (name, version, expected_name, expected_version) in [
            ("CMSIS_5", "v5.9.0", "cmsis", "5.9.0"),
            (
                "FreeRTOS Real Time Kernel_STM32",
                "V11.2.0 / ST modified 20250620",
                "freertos",
                "11.2.0",
            ),
            ("FreeRTOS-Kernel", "v11.2.0_20250620", "freertos", "11.2.0"),
            ("MbedTLS", "mbed-tls-v3.6.4_20250701", "mbedtls", "3.6.4"),
            ("mbed TLS", "mbedtls-3.6.4", "mbedtls", "3.6.4"),
            ("azure-rtos/filex", "v6.4.0_rel", "filex", "6.4.0"),
            ("LevelX", "levelx-6.4.0.241011", "levelx", "6.4.0"),
            (
                "eclipse-threadx/threadx_STM32",
                "threadx-v6.4.0_rel / ST modified 241011",
                "threadx",
                "6.4.0",
            ),
            ("USBX", "usbx-6.4.0", "usbx", "6.4.0"),
            ("lwIP", "STABLE-2_2_1_RELEASE", "lwip", "2.2.1"),
        ] {
            assert_eq!(
                normalized_key(name, version),
                (expected_name.into(), expected_version.into())
            );
        }
        assert_ne!(
            normalized_key("littlefs", "v2.11"),
            normalized_key("littlefs", "v2.11.1")
        );
    }

    #[test]
    fn strict_coverage_ignores_alias_matches_and_normalized_candidates_must_be_unique() {
        let dir = tempfile::tempdir().unwrap();
        let reference = dir.path().join("reference.json");
        let candidate = dir.path().join("candidate.json");
        let mbed = json!({"name":"mbedtls","version":"mbedtls-3.6.6","purl":"pkg:github/Mbed-TLS/mbedtls@mbedtls-3.6.6"});
        let jquery =
            json!({"name":"jquery","version":"1.7.1","purl":"pkg:github/jquery/jquery@1.7.1"});
        std::fs::write(
            &reference,
            json!({"bomFormat":"CycloneDX","components":[
                {"name":"Mbed TLS","version":"v3.6.6","purl":"pkg:github/mbed-tls/mbedtls@v3.6.6"},
                {"name":"Mbed TLS_STM32","version":"3.6.6 / ST modified 20260511"},
                jquery
            ]})
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            &candidate,
            json!({"bomFormat":"CycloneDX","components":[mbed, jquery]}).to_string(),
        )
        .unwrap();
        let doc: Value =
            serde_json::from_str(&compare_json(&reference, &candidate).unwrap()).unwrap();
        assert_eq!(doc["counts"]["matched"], 1);
        assert_eq!(doc["reference_coverage"], 0.5);
        assert_eq!(doc["counts"]["normalized_matches"], 2);
        assert_eq!(doc["name_version_candidates"].as_array().unwrap().len(), 1);

        let inv = parse(&json!({"bomFormat":"CycloneDX","components":[mbed,
            {"name":"mbedtls","version":"v3.6.6","purl":"pkg:generic/mbedtls@3.6.6"}
        ]}))
        .unwrap();
        assert!(
            inv.unique_candidate(&normalized_key("mbed TLS", "3.6.6"))
                .is_none()
        );
    }
}
