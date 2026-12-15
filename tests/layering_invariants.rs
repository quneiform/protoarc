//! Structural layering invariant: `protoarc` sits at the bottom of the Qune dependency DAG
//! (`protoarc` <- `qune` <- `std` <- `qm` <- `evals/qune-eval`).
//!
//! No `Cargo.toml` or `Qrate.toml` anywhere inside `protoarc` may:
//!   1. Depend on any upper-layer crate (`qune*`, `qm*`, `qn-*`),
//!   2. Declare a machine-local absolute `path = "/..."` dependency,
//!   3. Declare a relative `path = "..."` dependency that escapes the `protoarc` repository root, or
//!   4. Declare a `Qrate.toml` `[requires]` entry on `qune*`, `qm*`, `q.*`, or `qn.*` (excluding
//!      declared build providers).

use std::fs;
use std::path::{Path, PathBuf};

const EXCLUDED_DIRS: &[&str] = &[
    ".git",
    ".test",
    "target",
    "node_modules",
    "dist",
    "gen",
    ".beads",
];
const FORBIDDEN_CRATE_PREFIXES: &[&str] = &["qune-", "qune_", "qm-", "qm_", "qn-", "qn_"];
const FORBIDDEN_QRATE_PREFIXES: &[&str] = &["qune", "qm", "q.", "qn."];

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
        if let Some((lhs, rhs)) = line.split_once('=') {
            let key = lhs.trim().trim_matches('"').trim_matches('\'');
            if FORBIDDEN_CRATE_PREFIXES.iter().any(|p| key.starts_with(p))
                || key == "qune"
                || key == "qm"
            {
                violations.push(format!(
                    "{}:{}: forbidden upper-layer crate dependency `{key}`",
                    rel.display(),
                    idx + 1
                ));
            }
            if let Some(path_val) = extract_quoted_field(rhs, "path") {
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
                            // Also catch non-existent relative paths that climb out of repo_root.
                            let logical = normalize_logical(
                                &manifest_path.parent().unwrap_or(repo_root).join(p),
                            );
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
}

fn check_qrate_manifest(repo_root: &Path, manifest_path: &Path, violations: &mut Vec<String>) {
    let text = fs::read_to_string(manifest_path).unwrap_or_default();
    let rel = manifest_path
        .strip_prefix(repo_root)
        .unwrap_or(manifest_path);
    let mut providers = Vec::new();
    let mut in_build = false;
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') && line.ends_with(']') {
            let hdr = &line[1..line.len() - 1];
            in_build = hdr.starts_with("build.");
            continue;
        }
        if in_build && let Some(p) = extract_quoted_field(line, "provider") {
            providers.push(p);
        }
    }
    let mut in_requires = false;
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_requires = &line[1..line.len() - 1] == "requires";
            continue;
        }
        if !in_requires {
            continue;
        }
        if let Some((lhs, _)) = line.split_once('=') {
            let req = lhs.trim().trim_matches('"').trim_matches('\'');
            if providers.iter().any(|p| p == req) {
                continue;
            }
            if FORBIDDEN_QRATE_PREFIXES.iter().any(|p| req.starts_with(p)) {
                violations.push(format!(
                    "{}:{}: protoarc Qrate must not require upper-layer qrate `{req}`",
                    rel.display(),
                    idx + 1
                ));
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
fn protoarc_never_depends_on_upper_layers_or_absolute_paths() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .expect("canonicalize CARGO_MANIFEST_DIR");
    let mut cargo_manifests = Vec::new();
    walk_manifests(&repo_root, "Cargo.toml", &mut cargo_manifests);
    assert!(
        !cargo_manifests.is_empty(),
        "expected at least root Cargo.toml in protoarc"
    );
    let mut qrate_manifests = Vec::new();
    walk_manifests(&repo_root, "Qrate.toml", &mut qrate_manifests);

    let mut violations = Vec::new();
    for m in &cargo_manifests {
        check_cargo_manifest(&repo_root, m, &mut violations);
    }
    for m in &qrate_manifests {
        check_qrate_manifest(&repo_root, m, &mut violations);
    }
    assert!(
        violations.is_empty(),
        "protoarc layering violations detected:\n{}",
        violations.join("\n")
    );
}
