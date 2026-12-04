use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::model::{Category, Location, Report, RunStatus};

type AdvisoryIndex = BTreeMap<String, BTreeSet<String>>;

#[derive(Default)]
struct Inventory {
    purls: BTreeSet<String>,
    unmatchable: Vec<String>,
    named: BTreeMap<(String, String), BTreeSet<String>>,
    purl_by_label: BTreeMap<String, BTreeSet<String>>,
    licenses: BTreeMap<String, BTreeSet<String>>,
    package_names: BTreeMap<(String, String), BTreeSet<String>>,
    refs: BTreeMap<String, BTreeSet<String>>,
    advisories: Option<AdvisoryIndex>,
    unresolved_advisories: usize,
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
            let mut names = vec![name.to_owned()];
            if let Some(group) = component["group"].as_str() {
                names.push(format!("{group}/{name}"));
                names.push(format!("{group}:{name}"));
            }
            for name in names {
                self.package_names
                    .entry((name, version.to_owned()))
                    .or_default()
                    .extend(component_purls.iter().cloned());
            }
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
        if let Some(reference) = component["bom-ref"].as_str() {
            self.refs
                .entry(reference.to_owned())
                .or_default()
                .extend(component_purls.iter().cloned());
        }
        let licenses = license_labels(component);
        for purl in &component_purls {
            self.licenses
                .entry(purl.clone())
                .or_default()
                .extend(licenses.iter().cloned());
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

fn license_labels(component: &Value) -> BTreeSet<String> {
    let cdx = component["licenses"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| {
            item["expression"]
                .as_str()
                .or_else(|| item["license"]["id"].as_str())
                .or_else(|| item["license"]["name"].as_str())
        });
    cdx.chain(component["licenseDeclared"].as_str())
        .filter(|value| !matches!(value.trim(), "" | "NOASSERTION" | "NONE"))
        .map(|value| value.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

fn cdx_advisories(doc: &Value, inventory: &mut Inventory) -> Result<()> {
    let Some(entries) = doc.get("vulnerabilities") else {
        return Ok(());
    };
    let mut advisories = AdvisoryIndex::new();
    for advisory in entries
        .as_array()
        .context("invalid CycloneDX vulnerabilities")?
    {
        let id = advisory["id"].as_str().filter(|id| !id.trim().is_empty());
        if matches!(
            advisory["analysis"]["state"].as_str(),
            Some("resolved" | "resolved_with_pedigree" | "false_positive" | "not_affected")
        ) {
            continue;
        }
        let mut resolved = false;
        for affected in advisory["affects"].as_array().into_iter().flatten() {
            let purls = affected["ref"]
                .as_str()
                .and_then(|key| inventory.refs.get(key));
            if let (Some(id), Some(purls)) = (id, purls)
                && purls.len() == 1
                && affected.get("versions").is_none()
            {
                for purl in purls {
                    advisories
                        .entry(purl.clone())
                        .or_default()
                        .insert(id.trim().to_ascii_uppercase());
                }
                resolved = true;
            } else {
                inventory.unresolved_advisories += 1;
                resolved = true;
            }
        }
        if !resolved {
            inventory.unresolved_advisories += 1;
        }
    }
    inventory.advisories = Some(advisories);
    Ok(())
}

fn report_advisories(report: &Report, inventory: &mut Inventory) {
    let mut advisories = AdvisoryIndex::new();
    for finding in &report.findings {
        if finding.scanner != "deps" || finding.category != Category::Vulnerability {
            continue;
        }
        let Location::Package { name, version, .. } = &finding.location else {
            continue;
        };
        let purls = inventory
            .package_names
            .get(&(name.clone(), version.clone()));
        if let Some(purls) = purls.filter(|purls| purls.len() == 1) {
            for purl in purls {
                advisories.entry(purl.clone()).or_default().extend(
                    std::iter::once(&finding.rule_id)
                        .chain(&finding.cve)
                        .map(|id| id.to_ascii_uppercase()),
                );
            }
        } else {
            inventory.unresolved_advisories += 1;
        }
    }
    inventory.advisories = Some(advisories);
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
        cdx_advisories(doc, &mut inventory)?;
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityMap {
    mappings: Vec<IdentityMatch>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct IdentityMatch {
    reference_purl: String,
    candidate_purl: String,
    source: String,
    note: String,
}

fn load_identity_map(
    path: &Path,
    reference: &Inventory,
    candidate: &Inventory,
) -> Result<Vec<IdentityMatch>> {
    let data =
        std::fs::read(path).with_context(|| format!("read identity map {}", path.display()))?;
    let data = data.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&data);
    let mut map: IdentityMap = serde_json::from_slice(data)
        .with_context(|| format!("parse identity map {}", path.display()))?;
    let mut seen_references = BTreeSet::new();
    let mut seen_candidates = BTreeSet::new();
    for entry in &map.mappings {
        let reference_purl = &entry.reference_purl;
        let candidate_purl = &entry.candidate_purl;
        if entry.source.trim().is_empty() || entry.note.trim().is_empty() {
            bail!("identity mapping for {reference_purl} requires a source and note");
        }
        if !reference.purls.contains(reference_purl) || candidate.purls.contains(reference_purl) {
            bail!("identity map reference PURL is not reference-only: {reference_purl}");
        }
        if !candidate.purls.contains(candidate_purl) || reference.purls.contains(candidate_purl) {
            bail!("identity map candidate PURL is not candidate-only: {candidate_purl}");
        }
        if !seen_references.insert(reference_purl) || !seen_candidates.insert(candidate_purl) {
            bail!("identity map must be one-to-one: {reference_purl} -> {candidate_purl}");
        }
    }
    map.mappings
        .sort_by(|a, b| a.reference_purl.cmp(&b.reference_purl));
    Ok(map.mappings)
}

pub fn compare_with_report(
    reference: &Path,
    candidate: &Path,
    candidate_report: Option<&Path>,
    identity_map: Option<&Path>,
) -> Result<String> {
    let reference = load(reference)?;
    let mut candidate_inventory = load(candidate)?;
    let mut candidate_scan = None;
    if let Some(path) = candidate_report {
        let report = super::load(path)?;
        let canonical = candidate.canonicalize()?;
        if !report
            .runs
            .iter()
            .flat_map(|run| &run.artifacts)
            .any(|path| Path::new(path).canonicalize().ok().as_ref() == Some(&canonical))
        {
            bail!("candidate SBOM must be an artifact of the candidate report run");
        }
        let status = report
            .runs
            .iter()
            .find(|run| run.scanner == "deps")
            .map(|run| &run.status);
        candidate_scan = Some(json!({
            "scan_id": report.scan_id,
            "deps": status,
            "deps_completed": matches!(status, Some(RunStatus::Completed)),
        }));
        if matches!(
            status,
            Some(RunStatus::Completed | RunStatus::Partial { .. })
        ) {
            report_advisories(&report, &mut candidate_inventory);
        }
    }
    let candidate = candidate_inventory;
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
    let license_comparison: Vec<_> = matched
        .iter()
        .map(|purl| {
            let left = &reference.licenses[*purl];
            let right = &candidate.licenses[*purl];
            let status = if left.is_empty() || right.is_empty() {
                "missing_data"
            } else if left == right {
                "same_labels"
            } else {
                "different_labels"
            };
            json!({"purl": purl, "status": status, "reference": left, "candidate": right})
        })
        .collect();
    let advisory_comparison = reference
        .advisories
        .as_ref()
        .zip(candidate.advisories.as_ref())
        .map(|(left, right)| {
            matched
                .iter()
                .filter_map(|purl| {
                    let a = left.get(*purl);
                    let b = right.get(*purl);
                    if a.is_none() && b.is_none() {
                        return None;
                    }
                    let empty = BTreeSet::new();
                    let a = a.unwrap_or(&empty);
                    let b = b.unwrap_or(&empty);
                    Some(json!({
                        "purl": purl,
                        "shared_ids": a.intersection(b).collect::<Vec<_>>(),
                        "reference_only_ids": a.difference(b).collect::<Vec<_>>(),
                        "candidate_only_ids": b.difference(a).collect::<Vec<_>>(),
                    }))
                })
                .collect::<Vec<_>>()
        });
    let mut result = json!({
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
        "license_comparison": license_comparison,
        "advisory_comparison": advisory_comparison,
        "advisory_inputs": {
            "reference_provided": reference.advisories.is_some(),
            "candidate_provided": candidate.advisories.is_some(),
            "reference_unresolved_entries": reference.unresolved_advisories,
            "candidate_unresolved_entries": candidate.unresolved_advisories,
            "candidate_scan": candidate_scan,
        },
    });
    if let Some(path) = identity_map {
        let mappings = load_identity_map(path, &reference, &candidate)?;
        let resolved: BTreeSet<_> = mappings.iter().map(|entry| &entry.reference_purl).collect();
        let unresolved: Vec<_> = reference_only
            .iter()
            .filter(|purl| !resolved.contains(*purl))
            .collect();
        result["counts"]["identity_matches"] = json!(mappings.len());
        result["identity_matches"] = json!(mappings);
        result["unresolved_reference_purls"] = json!(unresolved);
    }
    Ok(serde_json::to_string_pretty(&result)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_sbom(path: &Path, purls: &[&str]) {
        let components: Vec<_> = purls.iter().map(|purl| json!({"purl": purl})).collect();
        std::fs::write(
            path,
            json!({"bomFormat": "CycloneDX", "components": components}).to_string(),
        )
        .unwrap();
    }

    #[test]
    fn stm32cuben6_identity_matches_leave_exact_coverage_intact() {
        let dir = tempfile::tempdir().unwrap();
        let reference = dir.path().join("reference.json");
        let candidate = dir.path().join("candidate.json");
        let exact = [
            "pkg:github/azure-rtos/filex@v6.4.0_rel",
            "pkg:github/azure-rtos/threadx@v6.4.0_rel",
            "pkg:github/azure-rtos/usbx@v6.4.0_rel",
        ];
        let azure_sdk = "pkg:github/azure/azure-sdk-for-c@1.5.0";
        let mut reference_purls = exact.to_vec();
        reference_purls.extend([
            azure_sdk,
            "pkg:github/eclipse-threadx/levelx@v6.4.0_rel",
            "pkg:github/eclipse-threadx/netxduo@v6.4.0_rel",
            "pkg:github/mbed-tls/mbedtls@v3.6.6",
            "pkg:github/mcu-tools/mcuboot@v1.7.2",
        ]);
        let mut candidate_purls = exact.to_vec();
        candidate_purls.extend([
            "pkg:github/STMicroelectronics/stm32-mw-levelx@d672b69543320d0c9263983cdc0d249baf2ac739",
            "pkg:github/STMicroelectronics/stm32-mw-netxduo@b69efb70496e1c45f15a2bdcd2571ca714cd9b2d",
            "pkg:github/STMicroelectronics/stm32-mw-mbedtls@v3.6.6_20260511",
            "pkg:github/STMicroelectronics/stm32-mw-mcuboot@2c60cea6899301de819e2a44b088296bcd4abe3a",
        ]);
        write_sbom(&reference, &reference_purls);
        write_sbom(&candidate, &candidate_purls);
        let map = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("bench/sbom/stm32cuben6-v1.4.1-identities.json");
        let output = compare_with_report(&reference, &candidate, None, Some(&map)).unwrap();
        let doc: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(doc["matched"], json!(exact));
        assert_eq!(doc["counts"]["reference_only"], 5);
        assert_eq!(doc["reference_coverage"], 0.375);
        assert_eq!(doc["counts"]["identity_matches"], 4);
        assert_eq!(doc["unresolved_reference_purls"], json!([azure_sdk]));
        assert!(doc["advisory_comparison"].is_null());
    }

    #[test]
    fn identity_map_rejects_stale_overlapping_or_ambiguous_entries() {
        let dir = tempfile::tempdir().unwrap();
        let map = dir.path().join("map.json");
        let upstream = "pkg:github/project/upstream@1";
        let shared = "pkg:github/project/shared@1";
        let fork = "pkg:github/project/fork@1";
        let entry = |reference_purl, candidate_purl, note| {
            json!({"reference_purl": reference_purl, "candidate_purl": candidate_purl,
                "source": "README.md#L1", "note": note})
        };
        let reference = Inventory {
            purls: [upstream.into(), shared.into()].into(),
            ..Default::default()
        };
        let candidate = Inventory {
            purls: [fork.into(), shared.into()].into(),
            ..Default::default()
        };
        for (rows, error) in [
            (
                vec![entry(upstream, fork, " ")],
                "requires a source and note",
            ),
            (
                vec![entry(upstream, "pkg:github/project/fork@2", "reviewed")],
                "not candidate-only",
            ),
            (vec![entry(shared, fork, "reviewed")], "not reference-only"),
            (
                vec![entry(upstream, fork, "reviewed"); 2],
                "must be one-to-one",
            ),
        ] {
            std::fs::write(&map, json!({"mappings": rows}).to_string()).unwrap();
            assert!(
                load_identity_map(&map, &reference, &candidate)
                    .err()
                    .expect("invalid identity map")
                    .to_string()
                    .contains(error)
            );
        }
    }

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
            serde_json::from_str(&compare_with_report(&reference, &candidate, None, None).unwrap())
                .unwrap();
        assert_eq!(doc["counts"]["matched"], 1);
        assert_eq!(doc["reference_coverage"], 0.5);
        assert_eq!(doc["counts"]["normalized_matches"], 2);
        assert_eq!(doc["name_version_candidates"].as_array().unwrap().len(), 1);
        assert!(doc["advisory_comparison"].is_null());

        let inv = parse(&json!({"bomFormat":"CycloneDX","components":[mbed,
            {"name":"mbedtls","version":"v3.6.6","purl":"pkg:generic/mbedtls@3.6.6"}
        ]}))
        .unwrap();
        assert!(
            inv.unique_candidate(&normalized_key("mbed TLS", "3.6.6"))
                .is_none()
        );
    }

    #[test]
    fn compares_licenses_and_advisory_ids_on_the_same_package() {
        let dir = tempfile::tempdir().unwrap();
        let reference = dir.path().join("reference.json");
        let candidate = dir.path().join("candidate.json");
        for (path, license, id) in [
            (&reference, "MIT", "CVE-2099-1001"),
            (&candidate, "Apache-2.0", "CVE-2099-1002"),
        ] {
            let doc = json!({
                "bomFormat": "CycloneDX",
                "components": [{"bom-ref": "demo", "name": "demo", "version": "1.0",
                    "purl": "pkg:generic/demo@1.0", "licenses": [{"license": {"id": license}}]}],
                "vulnerabilities": [
                    {"id": "CVE-2099-1000", "affects": [{"ref": "demo"}]},
                    {"id": id, "affects": [{"ref": "demo"}]},
                    {"id": "CVE-2099-1003", "analysis": {"state": "not_affected"},
                        "affects": [{"ref": "demo"}]},
                    {"id": "CVE-2099-1004", "affects": [{"ref": "unknown"}]},
                ],
            });
            std::fs::write(path, doc.to_string()).unwrap();
        }
        let output = compare_with_report(&reference, &candidate, None, None).unwrap();
        let output: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(
            output["license_comparison"][0]["status"],
            "different_labels"
        );
        assert_eq!(
            output["advisory_comparison"][0]["shared_ids"],
            json!(["CVE-2099-1000"])
        );
        assert_eq!(
            output["advisory_comparison"][0]["reference_only_ids"],
            json!(["CVE-2099-1001"])
        );
        assert_eq!(
            output["advisory_comparison"][0]["candidate_only_ids"],
            json!(["CVE-2099-1002"])
        );
        assert_eq!(output["advisory_inputs"]["reference_unresolved_entries"], 1);
    }
}
