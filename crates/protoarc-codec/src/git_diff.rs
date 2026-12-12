//! Deterministic unified `git diff` → strongly-typed `git.v1.GitDiff` [`ProtoArc`] parser
//! and live `git diff` repository connector.
//!
//! Zero `serde`, `#![forbid(unsafe_code)]`. Enables field-path projection (`project_arc_for_paths`)
//! so agents can inspect `{summary, total_files, total_added, total_removed}` (~40 tokens) and
//! fetch individual `files[i].hunks` without loading untouched files or lockfiles into context.

use std::path::Path;
use std::process::Command;

use buffa_descriptor::DescriptorPool;
use bytes::BytesMut;
use protoarc_tree::{ProtoArc, RedactionMode};

use crate::json_scanner::write_json_str;
use crate::{CodecError, json_schema_to_descriptor_pool, json_to_protoarc};

/// Canonical JSON Schema for `git.v1.GitDiff`.
pub const GIT_DIFF_SCHEMA: &[u8] = br##"{
  "$defs": {
    "Hunk": {
      "type": "object",
      "properties": {
        "header": { "type": "string" },
        "body": { "type": "string" }
      }
    },
    "FileDiff": {
      "type": "object",
      "properties": {
        "path": { "type": "string" },
        "added": { "type": "integer" },
        "removed": { "type": "integer" },
        "hunks": {
          "type": "array",
          "items": { "$ref": "#/$defs/Hunk" }
        }
      }
    }
  },
  "type": "object",
  "properties": {
    "summary": { "type": "string" },
    "totalFiles": { "type": "integer" },
    "totalAdded": { "type": "integer" },
    "totalRemoved": { "type": "integer" },
    "files": {
      "type": "array",
      "items": { "$ref": "#/$defs/FileDiff" }
    }
  }
}"##;

/// Compile the `git.v1.GitDiff` [`DescriptorPool`].
pub fn git_diff_descriptor_pool() -> Result<DescriptorPool, CodecError> {
    json_schema_to_descriptor_pool("git.v1", "GitDiff", GIT_DIFF_SCHEMA)
}

#[derive(Default)]
struct ParsedHunk {
    header: String,
    body: String,
}

#[derive(Default)]
struct ParsedFile {
    path: String,
    added: i64,
    removed: i64,
    hunks: Vec<ParsedHunk>,
}

fn parse_unified_diff(diff_text: &str) -> Vec<ParsedFile> {
    let mut files: Vec<ParsedFile> = Vec::new();
    let mut cur_file: Option<ParsedFile> = None;
    let mut cur_hunk: Option<ParsedHunk> = None;

    let flush_hunk = |f: &mut Option<ParsedFile>, h: &mut Option<ParsedHunk>| {
        if let (Some(file), Some(hunk)) = (f.as_mut(), h.take()) {
            file.hunks.push(hunk);
        }
    };
    let flush_file =
        |files: &mut Vec<ParsedFile>, f: &mut Option<ParsedFile>, h: &mut Option<ParsedHunk>| {
            flush_hunk(f, h);
            if let Some(file) = f.take() {
                files.push(file);
            }
        };

    for line in diff_text.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            flush_file(&mut files, &mut cur_file, &mut cur_hunk);
            let path = rest
                .split_whitespace()
                .nth(1)
                .map(|p| p.strip_prefix("b/").unwrap_or(p))
                .unwrap_or("unknown")
                .to_owned();
            cur_file = Some(ParsedFile {
                path,
                ..ParsedFile::default()
            });
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            if cur_file.is_none() {
                cur_file = Some(ParsedFile::default());
            }
            if let Some(f) = cur_file.as_mut()
                && f.path.is_empty()
            {
                let p = rest.strip_prefix("b/").unwrap_or(rest).trim();
                f.path = p.to_owned();
            }
        } else if line.starts_with("--- ") {
            // Skip old-file header.
        } else if line.starts_with("@@ ") {
            if cur_file.is_none() {
                cur_file = Some(ParsedFile {
                    path: "unknown".to_owned(),
                    ..ParsedFile::default()
                });
            }
            flush_hunk(&mut cur_file, &mut cur_hunk);
            cur_hunk = Some(ParsedHunk {
                header: line.to_owned(),
                body: String::new(),
            });
        } else if let Some(h) = cur_hunk.as_mut() {
            if !h.body.is_empty() {
                h.body.push('\n');
            }
            h.body.push_str(line);
            if let Some(f) = cur_file.as_mut() {
                if line.starts_with('+') {
                    f.added += 1;
                } else if line.starts_with('-') {
                    f.removed += 1;
                }
            }
        }
    }
    flush_file(&mut files, &mut cur_file, &mut cur_hunk);
    files
}

fn push_json_str(out: &mut String, s: &str) {
    let mut buf = BytesMut::with_capacity(s.len() + 2);
    write_json_str(&mut buf, s);
    out.push_str(std::str::from_utf8(&buf).expect("valid utf-8"));
}

/// Parse unified `git diff` text into a strongly-typed `git.v1.GitDiff` [`ProtoArc`].
pub fn unified_diff_to_protoarc(diff_text: &str) -> Result<(DescriptorPool, ProtoArc), CodecError> {
    let pool = git_diff_descriptor_pool()?;
    let desc = pool
        .message_by_name("git.v1.GitDiff")
        .ok_or_else(|| CodecError::Schema("git.v1.GitDiff missing".into()))?;
    let files = parse_unified_diff(diff_text);
    let total_files = files.len() as i64;
    let total_added: i64 = files.iter().map(|f| f.added).sum();
    let total_removed: i64 = files.iter().map(|f| f.removed).sum();
    let file_names: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
    let summary = format!(
        "{total_files} files (+{total_added}/-{total_removed}): {}",
        file_names.join(", ")
    );

    let mut json = String::with_capacity(diff_text.len() + 256);
    json.push_str("{\"summary\":");
    push_json_str(&mut json, &summary);
    json.push_str(&format!(
        ",\"totalFiles\":{total_files},\"totalAdded\":{total_added},\"totalRemoved\":{total_removed},\"files\":["
    ));
    for (fi, f) in files.iter().enumerate() {
        if fi > 0 {
            json.push(',');
        }
        json.push_str("{\"path\":");
        push_json_str(&mut json, &f.path);
        json.push_str(&format!(
            ",\"added\":{},\"removed\":{},\"hunks\":[",
            f.added, f.removed
        ));
        for (hi, h) in f.hunks.iter().enumerate() {
            if hi > 0 {
                json.push(',');
            }
            json.push_str("{\"header\":");
            push_json_str(&mut json, &h.header);
            json.push_str(",\"body\":");
            push_json_str(&mut json, &h.body);
            json.push('}');
        }
        json.push_str("]}");
    }
    json.push_str("]}");

    let arc = json_to_protoarc(&pool, desc, json.as_bytes(), RedactionMode::None)?;
    Ok((pool, arc))
}

/// Run `git -C <repo_dir> diff <git_args...>` and ingest the unified diff into a typed
/// `git.v1.GitDiff` [`ProtoArc`].
pub fn git_diff_from_repo(
    repo_dir: &Path,
    git_args: &[&str],
) -> Result<(DescriptorPool, ProtoArc), CodecError> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .arg("diff")
        .args(git_args)
        .output()
        .map_err(|e| CodecError::Unsupported(format!("failed to invoke git diff: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(CodecError::Unsupported(format!(
            "git diff exited {}: {}",
            out.status,
            stderr.trim()
        )));
    }
    let text = std::str::from_utf8(&out.stdout)?;
    unified_diff_to_protoarc(text)
}
