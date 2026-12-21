//! Crate public-surface visibility and Python bridge boundary tests.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[test]
fn crate_public_surface_exposes_only_doc_hidden_cli_and_architecture() {
    let lib_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("lib.rs");
    let lib_source = fs::read_to_string(&lib_path).expect("src/lib.rs must be readable");
    let surface = scan_lib_surface(&lib_source);
    assert_eq!(
        surface.public_decls,
        BTreeSet::from([
            "pub mod architecture;".to_owned(),
            "pub mod cli;".to_owned(),
        ])
    );
    assert_eq!(surface.macro_exports, Vec::<String>::new());
    assert_eq!(
        surface.unhidden_exports,
        Vec::<String>::new(),
        "CLI crates must mark all crate-root exports in src/lib.rs with `#[doc(hidden)]`"
    );
}

#[test]
fn py_manifest_depends_only_on_crate_and_pyo3() {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates")
        .join("minbox-py")
        .join("Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path).expect("py Cargo.toml must be readable");
    let dependency_headers = collect_toml_dependency_headers(&manifest);
    let lib_entries = collect_toml_section_entries(&manifest, "[lib]");
    let dependency_keys: BTreeSet<String> =
        collect_toml_section_entries(&manifest, "[dependencies]")
            .into_keys()
            .collect();
    assert_eq!(
        dependency_headers,
        BTreeSet::from(["[dependencies]".to_owned()])
    );
    assert_eq!(lib_entries.get("test").map(String::as_str), Some("false"));
    assert_eq!(
        dependency_keys,
        BTreeSet::from(["minbox".to_owned(), "pyo3".to_owned()])
    );
}

#[test]
fn py_bridge_calls_cli_only() {
    let py_src_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates")
        .join("minbox-py")
        .join("src");
    let rust_files = collect_rust_files(&py_src_dir).expect("py src directory must be readable");
    let (saw_cli_call, violations) =
        scan_crate_paths(&rust_files).expect("Python bridge Rust file must be readable");
    assert_ne!(rust_files, Vec::<PathBuf>::new());
    assert!(saw_cli_call);
    assert_eq!(violations, Vec::<String>::new());
}

struct LibSurface {
    public_decls: BTreeSet<String>,
    macro_exports: Vec<String>,
    unhidden_exports: Vec<String>,
}

fn scan_lib_surface(lib_source: &str) -> LibSurface {
    let mut public_decls = BTreeSet::new();
    let mut macro_exports = Vec::new();
    let mut unhidden_exports = Vec::new();
    let mut saw_doc_hidden = false;
    for raw_line in lib_source.lines() {
        let line = strip_line_comment(raw_line);
        if line.is_empty() {
            continue;
        }
        if line.starts_with("#[") {
            saw_doc_hidden |= line == "#[doc(hidden)]";
            if line.contains("#[macro_export") {
                macro_exports.push(line.to_owned());
            }
            continue;
        }
        if line.starts_with("pub ") || line.contains(" pub ") {
            public_decls.insert(line.to_owned());
            if !saw_doc_hidden {
                unhidden_exports.push(line.to_owned());
            }
        }
        saw_doc_hidden = false;
    }
    LibSurface {
        public_decls,
        macro_exports,
        unhidden_exports,
    }
}

fn collect_toml_dependency_headers(toml_source: &str) -> BTreeSet<String> {
    toml_source
        .lines()
        .filter_map(|raw_line| {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || !trimmed.starts_with('[') {
                return None;
            }
            let header = trimmed.split('#').next().unwrap_or("").trim();
            header
                .to_ascii_lowercase()
                .contains("dependencies")
                .then(|| header.to_owned())
        })
        .collect()
}

fn collect_toml_section_entries(
    toml_source: &str,
    section_header: &str,
) -> BTreeMap<String, String> {
    let mut in_section = false;
    let mut entries = BTreeMap::new();
    for trimmed in toml_source.lines().map(str::trim) {
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            let header = trimmed.split('#').next().unwrap_or("").trim();
            in_section = header == section_header;
            continue;
        }
        if in_section && let Some((key, value)) = trimmed.split_once('=') {
            let clean_value = value.split('#').next().unwrap_or("").trim();
            entries.insert(key.trim().to_owned(), clean_value.to_owned());
        }
    }
    entries
}

fn collect_rust_files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            files.extend(collect_rust_files(&path)?);
        } else if path.extension().and_then(|extension| extension.to_str()) == Some("rs") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn scan_crate_paths(rust_files: &[PathBuf]) -> io::Result<(bool, Vec<String>)> {
    const PREFIX: &str = "minbox::";
    let mut saw_cli_call = false;
    let mut violations = Vec::new();
    for path in rust_files {
        let source = fs::read_to_string(path)?;
        for (index, raw_line) in source.lines().enumerate() {
            let line = strip_line_comment(raw_line);
            let mut offset = 0usize;
            while let Some(rel_pos) = line[offset..].find(PREFIX) {
                let pos = offset + rel_pos;
                let prev = line[..pos].chars().next_back();
                let at_path_start = prev.is_none_or(|character| {
                    !character.is_ascii_alphanumeric() && character != '_' && character != ':'
                });
                let after = &line[pos + PREFIX.len()..];
                if at_path_start {
                    if after.starts_with("cli::") {
                        saw_cli_call = true;
                        offset = pos + PREFIX.len() + "cli::".len();
                        continue;
                    }
                    violations.push(format!("{}:{}: {line}", path.display(), index + 1));
                }
                offset = pos + PREFIX.len();
            }
        }
    }
    Ok((saw_cli_call, violations))
}

fn strip_line_comment(line: &str) -> &str {
    line.split_once("//").map_or(line, |(head, _)| head).trim()
}
