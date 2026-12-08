//! Name-based call graph for Go, Rust, Python and JavaScript/TypeScript.
//!
//! Used by `reachability` to check whether a function that references a
//! vulnerable symbol can be reached from an entry point (`main`, `init`,
//! exported / public API, module-level code, decorated handlers). Edges are
//! name matches, not resolved calls: any identifier in a function body that
//! names another defined function is an edge, which also covers handlers
//! passed by name (`http.HandleFunc("/", h)`). That over-approximates, so a
//! path is "likely", and the absence of a path never removes or demotes a
//! finding: it only withholds the priority bump for a referenced symbol.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use crate::model::CallPath;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Go,
    Rust,
    Python,
    Js,
}

#[derive(Debug)]
struct Func {
    file: usize,
    name: String,
    /// Byte range of the body (for module nodes: the whole file).
    start: usize,
    end: usize,
    entry: bool,
    module: bool,
}

pub struct Graph {
    files: Vec<String>,
    funcs: Vec<Func>,
    edges: Vec<Vec<usize>>,
}

const KEYWORDS: &[&str] = &[
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "return",
    "function",
    "match",
    "loop",
    "else",
    "with",
    "elif",
    "try",
    "typeof",
    "new",
    "await",
    "constructor",
];

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

fn identifiers(text: &str) -> HashSet<&str> {
    let mut out = HashSet::new();
    let mut start = None;
    for (i, c) in text.char_indices() {
        if is_ident(c) {
            start.get_or_insert(i);
        } else if let Some(s) = start.take() {
            out.insert(&text[s..i]);
        }
    }
    if let Some(s) = start {
        out.insert(&text[s..]);
    }
    out
}

/// First identifier in `s` (after leading spaces).
fn lead_ident(s: &str) -> Option<&str> {
    let s = s.trim_start();
    let end = s.find(|c: char| !is_ident(c)).unwrap_or(s.len());
    (end > 0 && !s.starts_with(|c: char| c.is_ascii_digit())).then(|| &s[..end])
}

/// Index of the `}` matching the first `{` at or after `from`, skipping
/// string literals and `//` comments. None if no body follows the header
/// before a `;` (declarations without a body).
fn brace_body(text: &str, from: usize) -> Option<(usize, usize)> {
    let b = text.as_bytes();
    let mut i = from;
    let mut paren = 0i32;
    while i < b.len() {
        match b[i] {
            b'(' => paren += 1,
            b')' => paren -= 1,
            b';' if paren <= 0 => return None,
            b'{' if paren <= 0 => break,
            _ => {}
        }
        i += 1;
    }
    if i >= b.len() {
        return None;
    }
    let open = i;
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    while i < b.len() {
        let c = b[i];
        if let Some(q) = quote {
            if c == b'\\' {
                i += 1;
            } else if c == q {
                quote = None;
            }
        } else {
            match c {
                b'"' | b'`' => quote = Some(c),
                b'\'' => {
                    // Rust lifetimes ('a) are not strings; a char literal is short.
                    if b.get(i + 2) == Some(&b'\'') || b.get(i + 3) == Some(&b'\'') {
                        quote = Some(c);
                    }
                }
                b'/' if b.get(i + 1) == Some(&b'/') => {
                    while i < b.len() && b[i] != b'\n' {
                        i += 1;
                    }
                }
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some((open, i + 1));
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    Some((open, b.len()))
}

/// (name, header byte offset, entry?) for each function header in a brace
/// language file.
fn brace_headers(lang: Lang, path: &str, text: &str) -> Vec<(String, usize, bool)> {
    let go_main = lang == Lang::Go && text.lines().any(|l| l.trim() == "package main");
    let mut out = Vec::new();
    let mut offset = 0;
    let mut prev = "";
    for line in text.split_inclusive('\n') {
        let t = line.trim_start();
        let at = offset + (line.len() - t.len());
        let found: Option<(&str, bool)> = match lang {
            Lang::Go => t.strip_prefix("func ").and_then(|r| {
                let r = r.trim_start();
                // Method receiver: func (s *T) Name(
                let r = if r.starts_with('(') {
                    r.find(')').map(|i| &r[i + 1..])?
                } else {
                    r
                };
                let name = lead_ident(r)?;
                let exported = name.starts_with(|c: char| c.is_ascii_uppercase());
                let entry = if go_main {
                    name == "main" || name == "init"
                } else {
                    exported || name == "init"
                };
                Some((name, entry))
            }),
            Lang::Rust => {
                let idx = t.find("fn ").filter(|&i| {
                    let pre = &t[..i];
                    pre.split_whitespace().all(|w| {
                        matches!(w, "pub" | "async" | "const" | "unsafe" | "extern")
                            || w.starts_with("pub(")
                            || w.starts_with('"')
                    })
                });
                idx.and_then(|i| {
                    let name = lead_ident(&t[i + 3..])?;
                    if prev.contains("#[test]") || prev.contains("#[tokio::test]") {
                        return None;
                    }
                    let public = t.starts_with("pub fn") || t.starts_with("pub async fn");
                    Some((name, name == "main" || public))
                })
            }
            Lang::Js => {
                let exported = t.starts_with("export ");
                let t2 = t
                    .trim_start_matches("export ")
                    .trim_start_matches("default ")
                    .trim_start_matches("async ");
                if let Some(r) = t2.strip_prefix("function") {
                    lead_ident(r.trim_start_matches('*')).map(|n| (n, exported))
                } else if let Some(r) = t2
                    .strip_prefix("const ")
                    .or_else(|| t2.strip_prefix("let "))
                    .or_else(|| t2.strip_prefix("var "))
                {
                    let name = lead_ident(r);
                    let rest = name.map(|n| r.trim_start()[n.len()..].trim_start());
                    match (name, rest) {
                        (Some(n), Some(rest))
                            if rest.starts_with('=')
                                && (rest.contains("=>") || rest.contains("function")) =>
                        {
                            Some((n, exported))
                        }
                        _ => None,
                    }
                } else {
                    // Class / object method: `name(args) {`
                    let name = lead_ident(t2);
                    match name {
                        Some(n)
                            if !KEYWORDS.contains(&n)
                                && t2[n.len()..].starts_with('(')
                                && t.trim_end().ends_with('{') =>
                        {
                            Some((n, false))
                        }
                        _ => None,
                    }
                }
            }
            Lang::Python => None,
        };
        if let Some((name, entry)) = found {
            let skip = lang == Lang::Go && path.ends_with("_test.go");
            if !skip {
                out.push((name.to_string(), at, entry));
            }
        }
        if !t.trim().is_empty() {
            prev = line;
        }
        offset += line.len();
    }
    out
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn python_funcs(text: &str) -> Vec<(String, usize, usize, bool)> {
    let lines: Vec<(usize, &str)> = {
        let mut off = 0;
        text.split_inclusive('\n')
            .map(|l| {
                let o = off;
                off += l.len();
                (o, l)
            })
            .collect()
    };
    let mut out = Vec::new();
    for (i, (off, line)) in lines.iter().enumerate() {
        let t = line.trim_start();
        let Some(r) = t
            .strip_prefix("def ")
            .or_else(|| t.strip_prefix("async def "))
        else {
            continue;
        };
        let Some(name) = lead_ident(r) else { continue };
        let ind = indent(line);
        let decorated = i > 0 && lines[i - 1].1.trim_start().starts_with('@');
        let mut end = text.len();
        for (o, l) in &lines[i + 1..] {
            if !l.trim().is_empty() && !l.trim_start().starts_with('#') && indent(l) <= ind {
                end = *o;
                break;
            }
        }
        out.push((name.to_string(), *off, end, decorated));
    }
    out
}

fn is_test_path(lang: Lang, path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    path.split('/')
        .any(|c| matches!(c, "tests" | "test" | "__tests__" | "benches"))
        || match lang {
            Lang::Go => file.ends_with("_test.go"),
            Lang::Python => file.starts_with("test_") || file.ends_with("_test.py"),
            Lang::Js => file.contains(".test.") || file.contains(".spec."),
            Lang::Rust => false,
        }
}

impl Graph {
    /// Builds the graph from `(relative path, text)` pairs. Test files are
    /// left out: tests calling a function do not make it reachable.
    pub fn build(lang: Lang, sources: &[(&str, &str)]) -> Graph {
        let mut files = Vec::new();
        let mut funcs = Vec::new();
        for (path, text) in sources {
            if is_test_path(lang, path) {
                continue;
            }
            let fi = files.len();
            files.push(path.to_string());
            // Module-level code: an entry for scripting languages.
            funcs.push(Func {
                file: fi,
                name: "<module>".into(),
                start: 0,
                end: text.len(),
                entry: matches!(lang, Lang::Python | Lang::Js),
                module: true,
            });
            match lang {
                Lang::Python => {
                    for (name, start, end, decorated) in python_funcs(text) {
                        funcs.push(Func {
                            file: fi,
                            entry: decorated,
                            name,
                            start,
                            end,
                            module: false,
                        });
                    }
                }
                _ => {
                    for (name, at, entry) in brace_headers(lang, path, text) {
                        if let Some((_, close)) = brace_body(text, at) {
                            // The header belongs to the function, so its own
                            // name there is not a module-level reference.
                            funcs.push(Func {
                                file: fi,
                                name,
                                start: at,
                                end: close,
                                entry,
                                module: false,
                            });
                        }
                    }
                }
            }
        }
        let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, f) in funcs.iter().enumerate() {
            if !f.module {
                by_name.entry(f.name.as_str()).or_default().push(i);
            }
        }
        let texts: Vec<&str> = sources
            .iter()
            .filter(|(p, _)| !is_test_path(lang, p))
            .map(|(_, t)| *t)
            .collect();
        let mut edges = vec![Vec::new(); funcs.len()];
        for (i, f) in funcs.iter().enumerate() {
            let text = texts[f.file];
            // Module code: only what is outside every function body.
            let body: String = if f.module {
                let mut keep = vec![true; text.len()];
                for g in funcs.iter().filter(|g| g.file == f.file && !g.module) {
                    keep[g.start..g.end].iter_mut().for_each(|k| *k = false);
                }
                text.char_indices()
                    .map(|(j, c)| if keep[j] { c } else { ' ' })
                    .collect()
            } else {
                text[f.start..f.end].to_string()
            };
            for id in identifiers(&body) {
                if let Some(targets) = by_name.get(id) {
                    edges[i].extend(targets.iter().copied().filter(|&t| t != i));
                }
            }
        }
        Graph {
            files,
            funcs,
            edges,
        }
    }

    /// Innermost function containing byte `at` of `file`, else the module node.
    fn enclosing(&self, file: &str, at: usize) -> Option<usize> {
        let fi = self.files.iter().position(|f| f == file)?;
        self.funcs
            .iter()
            .enumerate()
            .filter(|(_, f)| f.file == fi && f.start <= at && at < f.end.max(f.start + 1))
            .min_by_key(|(_, f)| f.end - f.start)
            .map(|(i, _)| i)
    }

    fn label(&self, i: usize) -> String {
        let f = &self.funcs[i];
        format!("{}:{}", self.files[f.file], f.name)
    }

    /// Shortest entry → target path, as `file:function` labels.
    fn path_to(&self, target: usize) -> Option<Vec<String>> {
        let mut prev: BTreeMap<usize, usize> = BTreeMap::new();
        let mut seen = vec![false; self.funcs.len()];
        let mut q = VecDeque::new();
        for (i, f) in self.funcs.iter().enumerate() {
            if f.entry {
                seen[i] = true;
                q.push_back(i);
            }
        }
        while let Some(n) = q.pop_front() {
            if n == target {
                let mut path = vec![n];
                let mut cur = n;
                while let Some(&p) = prev.get(&cur) {
                    path.push(p);
                    cur = p;
                }
                path.reverse();
                return Some(path.into_iter().map(|i| self.label(i)).collect());
            }
            for &m in &self.edges[n] {
                if !seen[m] {
                    seen[m] = true;
                    prev.insert(m, n);
                    q.push_back(m);
                }
            }
        }
        None
    }
}

/// For `rel:line (symbol)` evidence entries, whether any is reachable from an
/// entry point, with the shortest path found. None when no evidence entry
/// falls in a file of the graph (nothing to say).
pub fn call_path(graph: &Graph, sources: &[(&str, &str)], evidence: &[String]) -> Option<CallPath> {
    let mut best: Option<Vec<String>> = None;
    let mut located = false;
    for e in evidence {
        let loc = e.split(" (").next().unwrap_or(e);
        let Some((file, line)) = loc.rsplit_once(':') else {
            continue;
        };
        let Ok(line) = line.parse::<usize>() else {
            continue;
        };
        let Some((_, text)) = sources.iter().find(|(p, _)| *p == file) else {
            continue;
        };
        let at = text
            .split_inclusive('\n')
            .take(line.saturating_sub(1))
            .map(str::len)
            .sum::<usize>();
        let at = at + text[at..].len() - text[at..].trim_start().len();
        let Some(node) = graph.enclosing(file, at) else {
            continue;
        };
        located = true;
        let sym = e.rsplit_once(" (").map(|(_, s)| s.trim_end_matches(')'));
        if let Some(mut p) = graph.path_to(node) {
            if let Some(s) = sym {
                p.push(s.to_string());
            }
            if best.as_ref().is_none_or(|b| p.len() < b.len()) {
                best = Some(p);
            }
        }
    }
    located.then(|| CallPath {
        reached: best.is_some(),
        path: best.unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(lang: Lang, srcs: &[(&str, &str)], ev: &str) -> Option<CallPath> {
        let g = Graph::build(lang, srcs);
        call_path(&g, srcs, &[ev.to_string()])
    }

    #[test]
    fn go_main_reaches_through_handler_reference() {
        let main = "package main\n\nimport \"net/http\"\n\nfunc main() {\n\thttp.HandleFunc(\"/\", handle)\n}\n\nfunc handle(w http.ResponseWriter, r *http.Request) {\n\tparse(r)\n}\n\nfunc parse(r *http.Request) {\n\tyaml.Unmarshal(b, &v)\n}\n\nfunc unused() {\n\tyaml.Unmarshal(b, &v)\n}\n";
        let srcs = [("cmd/main.go", main)];
        let r = run(Lang::Go, &srcs, "cmd/main.go:14 (Unmarshal)").unwrap();
        assert!(r.reached);
        assert_eq!(
            r.path,
            [
                "cmd/main.go:main",
                "cmd/main.go:handle",
                "cmd/main.go:parse",
                "Unmarshal"
            ]
        );
        let r = run(Lang::Go, &srcs, "cmd/main.go:18 (Unmarshal)").unwrap();
        assert!(!r.reached);
        assert!(r.path.is_empty());
    }

    #[test]
    fn go_library_exports_are_entries_and_tests_are_not() {
        let lib = "package lib\n\nfunc Load() {\n\thelper()\n}\n\nfunc helper() {\n\tyaml.Unmarshal(b, &v)\n}\n\nfunc orphan() {\n\tyaml.Unmarshal(b, &v)\n}\n";
        let test = "package lib\n\nfunc TestOrphan(t *testing.T) {\n\torphan()\n}\n";
        let srcs = [("lib.go", lib), ("lib_test.go", test)];
        assert!(
            run(Lang::Go, &srcs, "lib.go:8 (Unmarshal)")
                .unwrap()
                .reached
        );
        assert!(
            !run(Lang::Go, &srcs, "lib.go:12 (Unmarshal)")
                .unwrap()
                .reached
        );
    }

    #[test]
    fn rust_main_and_pub_fn() {
        let src = "fn main() {\n    run(\"{\");\n}\n\nfn run(s: &str) {\n    let x = 'a';\n    smallvec::SmallVec::insert_many(&mut v, 0, it);\n}\n\nfn dead<'a>(s: &'a str) {\n    smallvec::SmallVec::insert_many(&mut v, 0, it);\n}\n\n#[test]\nfn t() {\n    dead(\"\");\n}\n";
        let srcs = [("src/main.rs", src)];
        let r = run(Lang::Rust, &srcs, "src/main.rs:7 (insert_many)").unwrap();
        assert_eq!(
            r.path,
            ["src/main.rs:main", "src/main.rs:run", "insert_many"]
        );
        assert!(
            !run(Lang::Rust, &srcs, "src/main.rs:11 (insert_many)")
                .unwrap()
                .reached
        );
    }

    #[test]
    fn python_module_level_and_decorators() {
        let src = "import yaml\n\n@app.route('/')\ndef index():\n    return load_body(request.data)\n\ndef load_body(b):\n    return yaml.load(b)\n\ndef never():\n    return yaml.load(b)\n\nCONFIG = yaml.load(open('c'))\n";
        let srcs = [("app.py", src)];
        let r = run(Lang::Python, &srcs, "app.py:8 (load)").unwrap();
        assert!(r.reached);
        assert_eq!(r.path, ["app.py:index", "app.py:load_body", "load"]);
        assert!(
            !run(Lang::Python, &srcs, "app.py:11 (load)")
                .unwrap()
                .reached
        );
        let r = run(Lang::Python, &srcs, "app.py:13 (load)").unwrap();
        assert_eq!(r.path, ["app.py:<module>", "load"]);
    }

    #[test]
    fn js_exports_methods_and_arrows() {
        let src = "const _ = require('lodash')\n\nexport function api(x) {\n  return merge(x)\n}\n\nconst merge = (x) => {\n  return _.merge({}, x)\n}\n\nclass Old {\n  run(x) {\n    return _.merge({}, x)\n  }\n}\n";
        let srcs = [("src/index.js", src)];
        let r = run(Lang::Js, &srcs, "src/index.js:8 (merge)").unwrap();
        assert_eq!(r.path, ["src/index.js:api", "src/index.js:merge", "merge"]);
        assert!(
            !run(Lang::Js, &srcs, "src/index.js:13 (merge)")
                .unwrap()
                .reached
        );
    }

    #[test]
    fn unknown_file_says_nothing() {
        let srcs = [("a.go", "package main\nfunc main() {}\n")];
        assert!(run(Lang::Go, &srcs, "b.go:1 (X)").is_none());
    }
}
