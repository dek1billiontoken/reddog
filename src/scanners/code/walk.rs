//! Shared source-tree traversal for the native code scanners.

use std::io::Read;
use std::path::{Path, PathBuf};

/// Vendored, generated and dependency directories: scanned through their
/// lockfiles instead, and too large/noisy to scan file by file.
pub const ALWAYS_SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "vendor",
    "dist",
    "build",
    ".next",
    "__pycache__",
    ".venv",
    "venv",
    ".terraform",
];

pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Files under `root`, honouring .gitignore unless `include_ignored`.
pub fn files(root: &Path, include_ignored: bool) -> Vec<PathBuf> {
    walk(root, include_ignored, false)
}

pub fn inventory_files(root: &Path, include_ignored: bool) -> Vec<PathBuf> {
    walk(root, include_ignored, true)
}

fn walk(root: &Path, include_ignored: bool, inventory: bool) -> Vec<PathBuf> {
    let walker = ignore::WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(!include_ignored)
        .git_exclude(!include_ignored)
        .ignore(!include_ignored)
        .filter_entry(move |e| {
            let name = e.file_name().to_string_lossy();
            !(e.file_type().is_some_and(|t| t.is_dir())
                && ALWAYS_SKIP_DIRS.contains(&name.as_ref())
                && !(inventory && matches!(name.as_ref(), "vendor" | "dist")))
        })
        .build();
    let mut out = Vec::new();
    for entry in walker {
        match entry {
            Ok(e) if e.file_type().is_some_and(|t| t.is_file()) => out.push(e.into_path()),
            Ok(_) => {}
            Err(err) => eprintln!("warning: walk {}: {err}", root.display()),
        }
    }
    out
}

/// UTF-8 text content, or None for large, binary or unreadable files.
pub fn read_text(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > MAX_FILE_BYTES {
        return None;
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    std::fs::File::open(path).ok()?.read_to_end(&mut buf).ok()?;
    if buf.iter().take(8192).any(|b| *b == 0) {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Path relative to the scan root with forward slashes (stable across OSes,
/// so fingerprints match between Windows and Linux CI).
pub fn display(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}
