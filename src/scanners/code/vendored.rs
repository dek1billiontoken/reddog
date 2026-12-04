//! Offline inventory from source headers and pinned component declarations.

use std::collections::BTreeMap;
use std::path::{Component, Path};
use std::process::Command;

use super::inventory::{Package, pkg};
use super::{license, walk};

pub(super) fn cmsis_pack(xml: &str, source: String) -> Option<Package> {
    use quick_xml::{Reader, events::Event};

    let mut reader = Reader::from_str(xml);
    let mut path = Vec::<String>::new();
    let (mut vendor, mut name, mut version) = (None, None, None);
    loop {
        let event = reader.read_event().ok()?;
        match &event {
            Event::Start(tag) | Event::Empty(tag) => {
                let parent = path.iter().map(String::as_str);
                let tag_name = tag.name();
                let local = tag_name.as_ref();
                if parent.clone().eq(["package"])
                    && matches!(local, "vendor" | "name")
                    && matches!(event, Event::Start(_))
                {
                    let value = reader.read_text(tag_name).ok()?.trim().to_string();
                    if local == "vendor" {
                        vendor = Some(value);
                    } else {
                        name = Some(value);
                    }
                    continue;
                }
                if parent.eq(["package", "releases"]) && local == "release" && version.is_none() {
                    version = Some(tag.try_get_attribute("version").ok()??.value.into_owned());
                }
                if matches!(event, Event::Start(_)) {
                    path.push(local.to_owned());
                }
            }
            Event::End(_) => {
                path.pop()?;
            }
            Event::DocType(_) => return None,
            Event::Eof => break,
            _ => {}
        }
    }
    let (vendor, name, version) = (vendor?, name?, version?);
    // Keep the synthesized generic PURL unambiguous and URI-safe.
    if !path.is_empty()
        || [&vendor, &name, &version].iter().any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
    {
        return None;
    }
    Some(Package {
        ecosystem: "generic",
        name: format!("{vendor}/{name}"),
        version,
        source,
        license: None,
        purl_qualifiers: None,
    })
}

type Macros<'a> = std::collections::HashMap<&'a str, &'a str>;

fn version_macros(text: &str) -> Macros<'_> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim_start().strip_prefix('#')?.trim_start();
            let (directive, rest) = line.split_once(char::is_whitespace)?;
            if directive != "define" {
                return None;
            }
            let (name, value) = rest.trim_start().split_once(char::is_whitespace)?;
            Some((name, value.trim()))
        })
        .collect()
}

fn numeric_version(defs: &Macros<'_>, prefix: &str, parts: &[&str]) -> Option<String> {
    let parts: Option<Vec<_>> = parts
        .iter()
        .map(|part| {
            let value = defs.get(format!("{prefix}{part}").as_str())?;
            let value = value.split("//").next()?.split("/*").next()?.trim();
            let value = value
                .trim_matches(['(', ')', ' '])
                .trim_end_matches(['u', 'U', 'l', 'L']);
            value.parse::<u32>().ok().map(|n| n.to_string())
        })
        .collect();
    Some(parts?.join("."))
}

fn version_literal(raw: &str, parts: usize) -> Option<&str> {
    let raw = raw.strip_prefix(['v', 'V']).unwrap_or(raw);
    let mut numbers = raw.split('.');
    if numbers
        .by_ref()
        .take(parts)
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .count()
        != parts
        || numbers.next().is_some()
    {
        return None;
    }
    Some(raw)
}

fn quoted(raw: &str) -> Option<&str> {
    raw.trim_start_matches([' ', '('])
        .strip_prefix('"')?
        .split_once('"')
        .map(|(value, _)| value)
}

fn banner_version<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    text.lines().take(20).find_map(|line| {
        let value = line.split_once(marker)?.1.split_whitespace().next()?;
        version_literal(value.trim_end_matches(['*', ';']), 3)
    })
}

fn threadx_version(defs: &Macros<'_>, name: &str, short: &str) -> Option<String> {
    let parts = ["MAJOR_VERSION", "MINOR_VERSION", "PATCH_VERSION"];
    let prefix = format!("{}_", name.to_ascii_uppercase());
    numeric_version(defs, &prefix, &parts)
        .or_else(|| numeric_version(defs, short, &parts))
        .or_else(|| {
            let raw = [
                format!("{prefix}G_VERSION_STRING"),
                format!("{short}G_VERSION_STRING"),
                "G_VERSION_STRING".to_owned(),
            ]
            .iter()
            .find_map(|key| defs.get(key.as_str()))?;
            quoted(raw)?
                .split(|c: char| !c.is_ascii_digit() && c != '.')
                .find_map(|part| version_literal(part.trim_end_matches('.'), 3))
                .map(str::to_owned)
        })
}

fn mqtt_project_version(text: &str) -> Option<&str> {
    use std::sync::LazyLock;
    static PROJECT: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r#"(?im)^[ \t]*project\s*\(\s*"?MQTT-C"?\s+VERSION\s+([0-9]+\.[0-9]+\.[0-9]+)(?:\s|\))"#).unwrap()
    });
    Some(PROJECT.captures(text)?.get(1)?.as_str())
}

fn source_component(file: &str, path: &Path, text: &str, source: &str) -> Option<Package> {
    let mut package = header_identity(file, text, source)?;
    package.license = text
        .lines()
        .take(30)
        .find_map(license::spdx_header)
        .map(str::to_owned);
    if package.license.is_none()
        && let Some(dir) = path.parent()
    {
        package.license = ["LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING"]
            .iter()
            .find_map(|name| {
                let license_path = dir.join(name);
                if license_path.symlink_metadata().ok()?.is_symlink() {
                    return None;
                }
                license::detect_text(&walk::read_text(&license_path)?)
            });
    }
    Some(package)
}

fn header_identity(file: &str, text: &str, source: &str) -> Option<Package> {
    let defs = version_macros(text);
    let three = ["MAJOR", "MINOR", "PATCH"];
    let (name, version) = match file {
        "task.h" => {
            let version = defs
                .get("tskKERNEL_VERSION_NUMBER")
                .and_then(|raw| version_literal(quoted(raw)?, 3))
                .map(str::to_owned)
                .or_else(|| {
                    numeric_version(&defs, "tskKERNEL_VERSION_", &["MAJOR", "MINOR", "BUILD"])
                })?;
            ("FreeRTOS/FreeRTOS-Kernel", format!("V{version}"))
        }
        "version.h" | "build_info.h" => {
            let version = version_literal(quoted(defs.get("MBEDTLS_VERSION_STRING")?)?, 3)?;
            ("Mbed-TLS/mbedtls", format!("mbedtls-{version}"))
        }
        "init.h" => {
            let version = numeric_version(&defs, "LWIP_VERSION_", &["MAJOR", "MINOR", "REVISION"])?;
            return Some(pkg("generic", "lwip/lwip", &version, source));
        }
        "cjson.h" => (
            "DaveGamble/cJSON",
            format!("v{}", numeric_version(&defs, "CJSON_VERSION_", &three)?),
        ),
        "lfs.h" => {
            let version =
                numeric_version(&defs, "LFS_VERSION_", &["MAJOR", "MINOR"]).or_else(|| {
                    let hex = defs
                        .get("LFS_VERSION")?
                        .split_whitespace()
                        .next()?
                        .strip_prefix("0x")?;
                    let packed = u32::from_str_radix(hex, 16).ok()?;
                    Some(format!("{}.{}", packed >> 16, packed & 0xffff))
                })?;
            ("littlefs-project/littlefs", format!("v{version}"))
        }
        "tx_api.h" | "fx_api.h" | "lx_api.h" | "ux_api.h" => {
            let (name, short) = match file {
                "tx_api.h" => ("threadx", "TX_"),
                "fx_api.h" => ("filex", "FX_"),
                "lx_api.h" => ("levelx", "LX_"),
                _ => ("usbx", "UX_"),
            };
            let version = threadx_version(&defs, name, short)?;
            return Some(pkg(
                "github",
                &format!("azure-rtos/{name}"),
                &format!("v{version}_rel"),
                source,
            ));
        }
        "trcrecorder.h" | "trcconfig.h" => {
            let version = banner_version(text, "Trace Recorder for Tracealyzer ")
                .map(str::to_owned)
                .or_else(|| numeric_version(&defs, "TRC_VERSION_", &three))?;
            ("percepio/TraceRecorderSource", format!("v{version}"))
        }
        "mqtt.h" | "cmakelists.txt" => {
            let version = if file == "mqtt.h" {
                defs.get("MQTT_C_VERSION")
                    .and_then(|raw| version_literal(quoted(raw)?, 3))
                    .map(str::to_owned)
                    .or_else(|| numeric_version(&defs, "MQTT_C_VERSION_", &three))?
            } else {
                mqtt_project_version(text)?.to_owned()
            };
            ("LiamBindle/MQTT-C", format!("v{version}"))
        }
        _ => {
            let version = banner_version(text, "jQuery JavaScript Library ")
                .or_else(|| banner_version(text, "jQuery "))
                .or_else(|| {
                    let version = file.strip_prefix("jquery-")?.strip_suffix(".js")?;
                    version_literal(version.strip_suffix(".min").unwrap_or(version), 3)
                })?;
            ("jquery/jquery", version.to_owned())
        }
    };
    Some(pkg("github", name, &version, source))
}

pub(super) fn supports(path: &Path, name: &str) -> bool {
    let parent = path.parent().and_then(Path::file_name);
    match name.to_ascii_lowercase().as_str() {
        "version.h" | "build_info.h" => {
            parent.is_some_and(|name| name.eq_ignore_ascii_case("mbedtls"))
        }
        "init.h" => parent.is_some_and(|name| name.eq_ignore_ascii_case("lwip")),
        "task.h" | "cjson.h" | "lfs.h" | "tx_api.h" | "fx_api.h" | "lx_api.h" | "ux_api.h"
        | "trcrecorder.h" | "trcconfig.h" | "mqtt.h" | "cmakelists.txt" | ".gitmodules"
        | "vcpkg.json" | "conanfile.txt" => true,
        name => name.ends_with(".pdsc") || (name.starts_with("jquery") && name.ends_with(".js")),
    }
}

pub(super) fn parse_file(path: &Path, name: &str, source: &str, text: &str) -> Vec<Package> {
    let name = name.to_ascii_lowercase();
    match name.as_str() {
        ".gitmodules" => submodules(path, text, source),
        "vcpkg.json" => vcpkg(text, source),
        "conanfile.txt" => conan(text, source),
        name if name.ends_with(".pdsc") => {
            cmsis_pack(text, source.to_owned()).into_iter().collect()
        }
        _ => source_component(&name, path, text, source)
            .into_iter()
            .collect(),
    }
}

fn identifier(value: &str) -> bool {
    !matches!(value, "" | "." | "..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
}

fn vcpkg(text: &str, source: &str) -> Vec<Package> {
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    doc["dependencies"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(doc["overrides"].as_array().into_iter().flatten())
        .filter_map(|entry| {
            let name = entry["name"].as_str().filter(|name| identifier(name))?;
            let version = [
                "version",
                "version-semver",
                "version-date",
                "version-string",
                "version=",
            ]
            .iter()
            .find_map(|key| entry[key].as_str())
            .filter(|v| identifier(v))?;
            let mut package = pkg("vcpkg", name, version, source);
            package.purl_qualifiers = entry["port-version"]
                .as_u64()
                .filter(|n| *n != 0)
                .map(|n| format!("port_version={n}"));
            Some((name, package))
        })
        .collect::<BTreeMap<_, _>>()
        .into_values()
        .collect()
}

fn conan(text: &str, source: &str) -> Vec<Package> {
    let mut requires = false;
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.starts_with('[') {
                requires = matches!(line, "[requires]" | "[tool_requires]" | "[build_requires]");
            }
            if !requires || line.starts_with(['#', ';']) {
                return None;
            }
            conan_reference(line.split_whitespace().next()?, source)
        })
        .collect()
}

fn conan_reference(reference: &str, source: &str) -> Option<Package> {
    let (reference, revision) = reference
        .split_once('#')
        .map_or((reference, None), |(r, v)| (r, Some(v)));
    let (reference, owner) = reference
        .split_once('@')
        .map_or((reference, None), |(r, u)| (r, Some(u)));
    let (name, version) = reference.split_once('/')?;
    if !identifier(name) || !identifier(version) {
        return None;
    }
    let mut qualifiers = BTreeMap::new();
    if let Some(owner) = owner.filter(|owner| !owner.is_empty()) {
        let (user, channel) = owner.split_once('/')?;
        if !identifier(user) || !identifier(channel) {
            return None;
        }
        qualifiers.extend([("user", user), ("channel", channel)]);
    }
    if let Some(revision) = revision {
        if !identifier(revision) {
            return None;
        }
        qualifiers.insert("rrev", revision);
    }
    let mut package = pkg("conan", name, version, source);
    if !qualifiers.is_empty() {
        package.purl_qualifiers = Some(
            qualifiers
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("&"),
        );
    }
    Some(package)
}

fn gitmodule_entries(text: &str) -> Vec<(&str, &str)> {
    let mut entries = Vec::new();
    let mut in_submodule = false;
    let (mut path, mut url) = (None, None);
    for line in text.lines().chain(["[]"]) {
        let line = line.trim();
        if line.starts_with('[') {
            if let (Some(path), Some(url)) = (path.take(), url.take()) {
                entries.push((path, url));
            }
            in_submodule = line.starts_with("[submodule \"");
        } else if in_submodule && let Some((key, value)) = line.split_once('=') {
            let value = value.trim().trim_matches('"');
            match key.trim().to_ascii_lowercase().as_str() {
                "path" => path = Some(value),
                "url" => url = Some(value),
                _ => {}
            }
        }
    }
    entries
}

fn repository_identity(url: &str) -> Option<(&'static str, String)> {
    let (host, repo) = if let Some((_, rest)) = url.split_once("://") {
        rest.split_once('/')?
    } else {
        url.split_once(':')?
    };
    let host = host.rsplit('@').next()?;
    let repo = repo.trim_end_matches('/');
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    if !identifier(host) || repo.split('/').count() < 2 || !repo.split('/').all(identifier) {
        return None;
    }
    if host.eq_ignore_ascii_case("github.com") && repo.split('/').count() == 2 {
        return Some(("github", repo.to_owned()));
    }
    Some(("generic", format!("{host}/{repo}")))
}

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("--no-lazy-fetch")
        .arg("--literal-pathspecs")
        .args(["-c", "core.fsmonitor=false", "-C"])
        .arg(dir)
        .args(args)
        .output()
        .ok()?;
    output.status.success().then(|| {
        String::from_utf8_lossy(&output.stdout)
            .trim_end()
            .to_owned()
    })
}

fn local_commit(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn submodule_version(dir: &Path, path: &str) -> Option<String> {
    let relative = Path::new(path);
    if !relative
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
    {
        return None;
    }
    let checkout = dir.join(relative);
    if checkout.join(".git").exists()
        && checkout
            .canonicalize()
            .ok()?
            .starts_with(dir.canonicalize().ok()?)
        && let Some(commit) =
            git(&checkout, &["rev-parse", "--verify", "HEAD"]).filter(|s| local_commit(s))
    {
        return git(&checkout, &["describe", "--tags", "--exact-match", &commit])
            .filter(|s| identifier(s))
            .or(Some(commit));
    }
    if !dir.join(".git").exists() {
        return None;
    }
    let entry = git(dir, &["ls-tree", "HEAD", "--", path])?;
    let (meta, _) = entry.split_once('\t')?;
    let commit = meta.strip_prefix("160000 commit ")?;
    local_commit(commit).then(|| commit.to_owned())
}

fn submodules(path: &Path, text: &str, source: &str) -> Vec<Package> {
    let Some(dir) = path.parent() else {
        return Vec::new();
    };
    gitmodule_entries(text)
        .into_iter()
        .filter_map(|(path, url)| {
            let (ecosystem, name) = repository_identity(url)?;
            let version = submodule_version(dir, path)?;
            Some(pkg(ecosystem, &name, &version, source))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanners::code::inventory;

    #[test]
    fn recognizes_versioned_headers_and_banners() {
        for (file, text, purl) in [
            (
                "task.h",
                "#define tskKERNEL_VERSION_NUMBER \"V11.2.0\"",
                "pkg:github/FreeRTOS/FreeRTOS-Kernel@V11.2.0",
            ),
            (
                "task.h",
                "#define tskKERNEL_VERSION_MAJOR 11\n#define tskKERNEL_VERSION_MINOR (2U)\n#define tskKERNEL_VERSION_BUILD 1 // note",
                "pkg:github/FreeRTOS/FreeRTOS-Kernel@V11.2.1",
            ),
            (
                "build_info.h",
                "#define MBEDTLS_VERSION_STRING \"3.6.4\"",
                "pkg:github/Mbed-TLS/mbedtls@mbedtls-3.6.4",
            ),
            (
                "init.h",
                "#define LWIP_VERSION_MAJOR 2\n#define LWIP_VERSION_MINOR 2\n#define LWIP_VERSION_REVISION 1",
                "pkg:generic/lwip/lwip@2.2.1",
            ),
            (
                "cjson.h",
                "#define CJSON_VERSION_MAJOR 1\n#define CJSON_VERSION_MINOR 7\n#define CJSON_VERSION_PATCH 19",
                "pkg:github/DaveGamble/cJSON@v1.7.19",
            ),
            (
                "lfs.h",
                "#define LFS_VERSION 0x0002000b\n#define LFS_VERSION_MAJOR (LFS_VERSION >> 16)\n#define LFS_VERSION_MINOR (LFS_VERSION & 0xffff)",
                "pkg:github/littlefs-project/littlefs@v2.11",
            ),
            (
                "fx_api.h",
                "#define FILEX_MAJOR_VERSION 6\n#define FILEX_MINOR_VERSION 4\n#define FILEX_PATCH_VERSION 0",
                "pkg:github/azure-rtos/filex@v6.4.0_rel",
            ),
            (
                "tx_api.h",
                "#define TX_G_VERSION_STRING \"Copyright ThreadX Version 6.4.1\"",
                "pkg:github/azure-rtos/threadx@v6.4.1_rel",
            ),
            (
                "lx_api.h",
                "#define G_VERSION_STRING \"Eclipse LevelX 6.4.2\"",
                "pkg:github/azure-rtos/levelx@v6.4.2_rel",
            ),
            (
                "ux_api.h",
                "#define UX_MAJOR_VERSION 6\n#define UX_MINOR_VERSION 4\n#define UX_PATCH_VERSION 3",
                "pkg:github/azure-rtos/usbx@v6.4.3_rel",
            ),
            (
                "trcconfig.h",
                "/* Trace Recorder for Tracealyzer v4.10.3 */",
                "pkg:github/percepio/TraceRecorderSource@v4.10.3",
            ),
            (
                "cmakelists.txt",
                "cmake_minimum_required(VERSION 3.5)\nproject(\nMQTT-C VERSION 1.1.6 LANGUAGES C)",
                "pkg:github/LiamBindle/MQTT-C@v1.1.6",
            ),
            (
                "mqtt.h",
                "#define MQTT_C_VERSION \"1.1.6\"",
                "pkg:github/LiamBindle/MQTT-C@v1.1.6",
            ),
            (
                "jquery.js",
                "/*! jQuery JavaScript Library v1.7.1 */",
                "pkg:github/jquery/jquery@1.7.1",
            ),
            (
                "jquery.js",
                "/*! jQuery v3.7.1 | (c) OpenJS Foundation */",
                "pkg:github/jquery/jquery@3.7.1",
            ),
            ("jquery-1.7.1.min.js", "", "pkg:github/jquery/jquery@1.7.1"),
        ] {
            assert_eq!(
                header_identity(file, text, file).unwrap().purl(),
                purl,
                "{file}"
            );
        }
        assert!(
            header_identity(
                "task.h",
                "#define tskKERNEL_VERSION_NUMBER \"not a version\"",
                "task.h"
            )
            .is_none()
        );
        assert!(
            header_identity("jquery-ui.js", "/*! jQuery UI v1.14.0 */", "jquery-ui.js").is_none()
        );
        assert!(!supports(Path::new("include/init.h"), "init.h"));
    }

    #[test]
    fn inventory_visits_vendor_and_dist_with_local_license_evidence() {
        let root = tempfile::tempdir().unwrap();
        for name in ["vendor", "dist"] {
            std::fs::create_dir(root.path().join(name)).unwrap();
        }
        std::fs::write(root.path().join("vendor/cJSON.h"), "#define CJSON_VERSION_MAJOR 1\n#define CJSON_VERSION_MINOR 7\n#define CJSON_VERSION_PATCH 19\n/* SPDX-License-Identifier: MIT */").unwrap();
        std::fs::write(root.path().join("dist/jquery-1.7.1.min.js"), "").unwrap();
        let inv = inventory::collect(&[root.path().into()], false);
        assert!(inv.lockfiles.is_empty());
        assert_eq!(inv.packages.len(), 2);
        assert_eq!(inv.packages[0].license.as_deref(), Some("MIT"));
        assert_eq!(inv.packages[1].purl(), "pkg:github/jquery/jquery@1.7.1");
    }

    #[test]
    fn manifest_versions_require_pins_and_preserve_qualifiers() {
        let versions = vcpkg(
            r#"{"dependencies":["zlib", {"name":"bzip2","version>=":"1.0.7"}],
            "overrides":[{"name":"bzip2","version":"1.0.8","port-version":6}]}"#,
            "vcpkg.json",
        );
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].purl(), "pkg:vcpkg/bzip2@1.0.8?port_version=6");
        let versions = conan(
            "[requires]\nzlib/1.3.1\nfmt/[>=9]\nopenssl/3.0.3@acme/stable#abc123\n[options]\nfoo/2.0",
            "conanfile.txt",
        );
        assert_eq!(versions.len(), 2);
        assert_eq!(versions[0].purl(), "pkg:conan/zlib@1.3.1");
        assert_eq!(
            versions[1].purl(),
            "pkg:conan/openssl@3.0.3?channel=stable&rrev=abc123&user=acme"
        );
    }

    #[test]
    fn submodule_sections_and_git_urls() {
        let text = "[submodule \"one\"]\n path = vendor/one\n url = git@github.com:Acme/one.git\n[other]\npath=ignored\n[submodule \"two\"]\n url = https://github.com/Acme/two\n path = vendor/two\n";
        let entries = gitmodule_entries(text);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0, "vendor/one");
        assert_eq!(
            repository_identity(entries[0].1),
            Some(("github", "Acme/one".into()))
        );
        assert_eq!(
            repository_identity(entries[1].1),
            Some(("github", "Acme/two".into()))
        );
        assert!(repository_identity("../another.git").is_none());
        assert!(submodule_version(Path::new("."), "../outside").is_none());
    }
}
