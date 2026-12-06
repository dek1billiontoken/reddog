//! Build manifests read when a project has no lockfile: Maven `pom.xml` and
//! Gradle build scripts. Only versions that are pinned exactly are taken
//! (literal, or a `${property}` that resolves to a literal); ranges, dynamic
//! versions (`1.+`, `latest.release`) and versions inherited from a parent or
//! BOM are skipped rather than guessed. Transitive dependencies need the
//! build tool to resolve and are not reported from manifests.

use std::collections::HashMap;

use quick_xml::{Reader, events::Event};

use super::inventory::{Package, pkg};

pub(crate) type ManifestParser = fn(&str, &str) -> Vec<Package>;

pub(crate) fn manifest_kind(lower: &str) -> Option<ManifestParser> {
    Some(match lower {
        "pom.xml" => pom,
        "build.gradle" | "build.gradle.kts" => gradle,
        _ => return None,
    })
}

/// A version is exact when it starts with a digit and carries no range,
/// wildcard or Maven/Gradle dynamic marker.
fn exact(version: &str) -> bool {
    let v = version.trim();
    v.chars().next().is_some_and(|c| c.is_ascii_digit())
        && !v.contains(['[', ']', '(', ')', ',', '+', '*', '$', ' '])
        && !v.ends_with("-SNAPSHOT")
}

fn valid_coord(part: &str) -> bool {
    !part.is_empty()
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

#[derive(Default)]
struct Dep {
    group: String,
    artifact: String,
    version: String,
    scope: String,
}

fn interpolate(raw: &str, props: &HashMap<String, String>) -> Option<String> {
    let raw = raw.trim();
    let Some(inner) = raw.strip_prefix("${").and_then(|r| r.strip_suffix('}')) else {
        return Some(raw.to_string());
    };
    // One level of indirection only; a property pointing at another
    // property is resolved once more, never recursively without bound.
    let v = props.get(inner)?.trim();
    match v.strip_prefix("${").and_then(|r| r.strip_suffix('}')) {
        Some(next) => props.get(next).map(|s| s.trim().to_string()),
        None => Some(v.to_string()),
    }
}

/// Direct dependencies and `dependencyManagement` pins of a single POM.
/// Test-scoped dependencies are kept: they still ship in build pipelines.
fn pom(text: &str, source: &str) -> Vec<Package> {
    let mut reader = Reader::from_str(text);
    let mut path: Vec<String> = Vec::new();
    let mut props: HashMap<String, String> = HashMap::new();
    let mut deps: Vec<Dep> = Vec::new();
    let mut current: Option<Dep> = None;
    loop {
        let Ok(event) = reader.read_event() else {
            return Vec::new();
        };
        match &event {
            Event::Start(tag) => {
                let name = tag.name();
                let local = name.as_ref().to_owned();
                let parent: Vec<&str> = path.iter().map(String::as_str).collect();
                let in_dep = matches!(
                    parent.as_slice(),
                    ["project", "dependencies", "dependency"]
                        | [
                            "project",
                            "dependencyManagement",
                            "dependencies",
                            "dependency"
                        ]
                );
                if parent.as_slice() == ["project", "properties"] {
                    let Ok(value) = reader.read_text(name) else {
                        return Vec::new();
                    };
                    props.insert(local, value.trim().to_string());
                    continue;
                }
                if matches!(parent.as_slice(), ["project"] | ["project", "parent"])
                    && local == "version"
                {
                    let Ok(value) = reader.read_text(name) else {
                        return Vec::new();
                    };
                    let key = if parent.len() == 1 {
                        "project.version"
                    } else {
                        "project.parent.version"
                    };
                    props.insert(key.into(), value.trim().to_string());
                    continue;
                }
                if in_dep && let Some(dep) = current.as_mut() {
                    let Ok(value) = reader.read_text(name) else {
                        return Vec::new();
                    };
                    let value = value.trim().to_string();
                    match local.as_str() {
                        "groupId" => dep.group = value,
                        "artifactId" => dep.artifact = value,
                        "version" => dep.version = value,
                        "scope" => dep.scope = value,
                        _ => {}
                    }
                    continue;
                }
                if local == "dependency"
                    && matches!(
                        parent.as_slice(),
                        ["project", "dependencies"]
                            | ["project", "dependencyManagement", "dependencies"]
                    )
                {
                    current = Some(Dep::default());
                }
                path.push(local);
            }
            Event::End(_) => {
                if path.last().map(String::as_str) == Some("dependency")
                    && let Some(dep) = current.take()
                {
                    deps.push(dep);
                }
                if path.pop().is_none() {
                    return Vec::new();
                }
            }
            // External entities are never resolved.
            Event::DocType(_) => return Vec::new(),
            Event::Eof => break,
            _ => {}
        }
    }
    if let Some(v) = props.get("project.parent.version").cloned() {
        props.entry("project.version".into()).or_insert(v);
    }
    deps.into_iter()
        .filter(|d| d.scope != "import" && d.scope != "system")
        .filter_map(|d| {
            let group = interpolate(&d.group, &props)?;
            let version = interpolate(&d.version, &props)?;
            (valid_coord(&group) && valid_coord(&d.artifact) && exact(&version)).then(|| {
                pkg(
                    "Maven",
                    &format!("{group}:{}", d.artifact),
                    &version,
                    source,
                )
            })
        })
        .collect()
}

/// String coordinates `"group:artifact:version"` in Gradle Groovy or Kotlin
/// DSL, with `$var` / `${var}` resolved from simple `def`/`val`/`ext`
/// assignments in the same file.
fn gradle(text: &str, source: &str) -> Vec<Package> {
    let mut vars: HashMap<String, String> = HashMap::new();
    for line in text.lines() {
        let l = line.trim();
        let l = l
            .strip_prefix("def ")
            .or_else(|| l.strip_prefix("val "))
            .or_else(|| l.strip_prefix("ext."))
            .or_else(|| l.strip_prefix("set(\""))
            .unwrap_or(l);
        let Some((k, v)) = l.split_once('=').or_else(|| l.split_once("\", ")) else {
            continue;
        };
        let k = k.trim().trim_end_matches('"').trim();
        let v = v.trim().trim_end_matches(')').trim();
        let Some(v) = v
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        else {
            continue;
        };
        if valid_coord(k) && exact(v) {
            vars.insert(k.to_string(), v.to_string());
        }
    }
    const CONFIGS: &[&str] = &[
        "implementation",
        "api",
        "compileOnly",
        "runtimeOnly",
        "testImplementation",
        "testRuntimeOnly",
        "annotationProcessor",
        "kapt",
        "compile",
        "runtime",
        "classpath",
    ];
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        let Some(rest) = CONFIGS.iter().find_map(|c| {
            l.strip_prefix(c)
                .filter(|r| r.starts_with([' ', '(', '"', '\'']))
        }) else {
            continue;
        };
        let rest = rest.trim_start_matches([' ', '(']);
        let quote = match rest.chars().next() {
            Some(q @ ('"' | '\'')) => q,
            _ => continue,
        };
        let Some(coords) = rest[1..].split(quote).next() else {
            continue;
        };
        let mut parts = coords.split(':');
        let (Some(g), Some(a), Some(v)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let v = match v.strip_prefix('$') {
            Some(var) => {
                let var = var.trim_start_matches('{').trim_end_matches('}');
                match vars.get(var) {
                    Some(v) => v.as_str(),
                    None => continue,
                }
            }
            None => v,
        };
        if valid_coord(g) && valid_coord(a) && exact(v) {
            out.push(pkg("Maven", &format!("{g}:{a}"), v, source));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coords(p: &[Package]) -> Vec<String> {
        p.iter()
            .map(|p| format!("{}@{}", p.name, p.version))
            .collect()
    }

    #[test]
    fn pom_resolves_properties_and_skips_unpinned() {
        let xml = r#"<?xml version="1.0"?>
<project>
  <parent><groupId>org.example</groupId><artifactId>parent</artifactId><version>3.0.1</version></parent>
  <properties>
    <log4j.version>2.14.1</log4j.version>
    <alias>${log4j.version}</alias>
  </properties>
  <dependencyManagement><dependencies>
    <dependency><groupId>com.fasterxml.jackson</groupId><artifactId>jackson-bom</artifactId><version>2.17.0</version><scope>import</scope></dependency>
    <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>1.33</version></dependency>
  </dependencies></dependencyManagement>
  <dependencies>
    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>${log4j.version}</version></dependency>
    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-api</artifactId><version>${alias}</version></dependency>
    <dependency><groupId>org.example</groupId><artifactId>sibling</artifactId><version>${project.version}</version></dependency>
    <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>[4.0,5.0)</version></dependency>
    <dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId></dependency>
    <dependency><groupId>x</groupId><artifactId>missing</artifactId><version>${nope}</version></dependency>
    <dependency><groupId>x</groupId><artifactId>snap</artifactId><version>1.0-SNAPSHOT</version></dependency>
  </dependencies>
  <build><plugins><plugin><dependencies><dependency><groupId>p</groupId><artifactId>q</artifactId><version>9</version></dependency></dependencies></plugin></plugins></build>
</project>"#;
        assert_eq!(
            coords(&pom(xml, "pom.xml")),
            vec![
                "org.yaml:snakeyaml@1.33",
                "org.apache.logging.log4j:log4j-core@2.14.1",
                "org.apache.logging.log4j:log4j-api@2.14.1",
                "org.example:sibling@3.0.1",
            ]
        );
    }

    #[test]
    fn pom_with_doctype_is_rejected() {
        let xml = r#"<!DOCTYPE project [<!ENTITY x SYSTEM "file:///etc/passwd">]><project><dependencies><dependency><groupId>a</groupId><artifactId>b</artifactId><version>1.0</version></dependency></dependencies></project>"#;
        assert!(pom(xml, "pom.xml").is_empty());
    }

    #[test]
    fn gradle_groovy_and_kotlin() {
        let groovy = r#"
def jacksonVersion = '2.13.0'
ext.springVersion = "5.3.9"
dependencies {
    implementation 'org.apache.commons:commons-text:1.9'
    implementation "com.fasterxml.jackson.core:jackson-databind:$jacksonVersion"
    api "org.springframework:spring-core:${springVersion}"
    testImplementation 'junit:junit:4.+'
    implementation project(':core')
    implementation 'com.google.guava:guava'
}"#;
        assert_eq!(
            coords(&gradle(groovy, "build.gradle")),
            vec![
                "org.apache.commons:commons-text@1.9",
                "com.fasterxml.jackson.core:jackson-databind@2.13.0",
                "org.springframework:spring-core@5.3.9",
            ]
        );
        let kts = r#"
val ktorVersion = "2.3.0"
dependencies {
    implementation("io.ktor:ktor-server-core:$ktorVersion")
    runtimeOnly("org.postgresql:postgresql:42.2.5")
    implementation(libs.foo)
}"#;
        assert_eq!(
            coords(&gradle(kts, "build.gradle.kts")),
            vec![
                "io.ktor:ktor-server-core@2.3.0",
                "org.postgresql:postgresql@42.2.5",
            ]
        );
    }
}
