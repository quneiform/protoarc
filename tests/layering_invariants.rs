// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Structural layering invariant: `protoarc` is a standalone workspace with zero
//! machine-local or external-repository path dependencies.
//!
//! No `Cargo.toml` anywhere inside `protoarc` may:
//!   1. Declare a machine-local absolute `path = "/..."` dependency, or
//!   2. Declare a relative `path = "..."` dependency that escapes the `protoarc` repository root.

use std::fs;
use std::path::{Path, PathBuf};

const EXCLUDED_DIRS: &[&str] = &[".git", ".test", "target", "node_modules", "dist", "gen"];

fn walk_manifests(dir: &Path, filename: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if path.is_dir() {
            if !EXCLUDED_DIRS.contains(&name) {
                walk_manifests(&path, filename, out);
            }
        } else if name == filename {
            out.push(path);
        }
    }
}

fn check_cargo_manifest(repo_root: &Path, manifest_path: &Path, violations: &mut Vec<String>) {
    let text = fs::read_to_string(manifest_path).unwrap_or_default();
    let rel = manifest_path
        .strip_prefix(repo_root)
        .unwrap_or(manifest_path);
    let mut in_dep_section = false;
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let hdr = &line[1..line.len() - 1];
            in_dep_section = hdr.ends_with("dependencies")
                || hdr.contains("dependencies.")
                || hdr.starts_with("patch.")
                || hdr == "replace";
            continue;
        }
        if !in_dep_section {
            continue;
        }
        if let Some((_lhs, rhs)) = line.split_once('=')
            && let Some(path_val) = extract_quoted_field(rhs, "path")
        {
            let p = Path::new(&path_val);
            if p.is_absolute() {
                violations.push(format!(
                    "{}:{}: forbidden absolute path dependency `{path_val}`",
                    rel.display(),
                    idx + 1
                ));
            } else {
                let resolved = manifest_path
                    .parent()
                    .unwrap_or(repo_root)
                    .join(p)
                    .canonicalize();
                match resolved {
                    Ok(canon) if !canon.starts_with(repo_root) => {
                        violations.push(format!(
                            "{}:{}: path dependency `{path_val}` escapes protoarc root ({})",
                            rel.display(),
                            idx + 1,
                            canon.display()
                        ));
                    }
                    Err(_) if path_val.starts_with("../") => {
                        let logical =
                            normalize_logical(&manifest_path.parent().unwrap_or(repo_root).join(p));
                        if !logical.starts_with(repo_root) {
                            violations.push(format!(
                                "{}:{}: path dependency `{path_val}` escapes protoarc root",
                                rel.display(),
                                idx + 1
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

fn extract_quoted_field(s: &str, field: &str) -> Option<String> {
    let needle = field.to_string();
    let mut rest = s;
    while let Some(pos) = rest.find(&needle) {
        let before_ok = pos == 0
            || !rest[..pos]
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        let after = rest[pos + needle.len()..].trim_start();
        if before_ok && let Some(after_eq) = after.strip_prefix('=') {
            let v = after_eq.trim_start();
            if let Some(stripped) = v.strip_prefix('"')
                && let Some(end) = stripped.find('"')
            {
                return Some(stripped[..end].to_string());
            }
            if let Some(stripped) = v.strip_prefix('\'')
                && let Some(end) = stripped.find('\'')
            {
                return Some(stripped[..end].to_string());
            }
        }
        rest = &rest[pos + needle.len()..];
    }
    None
}

fn normalize_logical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

#[test]
fn protoarc_never_depends_on_external_or_absolute_paths() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .expect("canonicalize CARGO_MANIFEST_DIR");
    let mut cargo_manifests = Vec::new();
    walk_manifests(&repo_root, "Cargo.toml", &mut cargo_manifests);
    assert!(
        !cargo_manifests.is_empty(),
        "expected at least root Cargo.toml in protoarc"
    );

    let mut violations = Vec::new();
    for m in &cargo_manifests {
        check_cargo_manifest(&repo_root, m, &mut violations);
    }
    assert!(
        violations.is_empty(),
        "protoarc layering violations detected:\n{}",
        violations.join("\n")
    );
}
