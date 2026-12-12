//! Deterministic `grep -n` / `rg -n` output → strongly-typed `grep.v1.GrepResult` [`ProtoArc`]
//! parser and repository connector.
//!
//! Zero `serde`, `#![forbid(unsafe_code)]`. Groups matches by file path with exact line
//! coordinates so agents can project `{summary, total_matches, total_files}` (~30 tokens)
//! and fetch only `files[i].matches` for the file they care about.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use buffa_descriptor::DescriptorPool;
use bytes::BytesMut;
use protoarc_tree::{ProtoArc, RedactionMode};

use crate::json_scanner::write_json_str;
use crate::{CodecError, json_schema_to_descriptor_pool, json_to_protoarc};

/// Canonical JSON Schema for `grep.v1.GrepResult`.
pub const GREP_RESULT_SCHEMA: &[u8] = br##"{
  "$defs": {
    "LineMatch": {
      "type": "object",
      "properties": {
        "line": { "type": "integer" },
        "text": { "type": "string" }
      }
    },
    "FileMatches": {
      "type": "object",
      "properties": {
        "path": { "type": "string" },
        "count": { "type": "integer" },
        "matches": {
          "type": "array",
          "items": { "$ref": "#/$defs/LineMatch" }
        }
      }
    }
  },
  "type": "object",
  "properties": {
    "query": { "type": "string" },
    "summary": { "type": "string" },
    "totalFiles": { "type": "integer" },
    "totalMatches": { "type": "integer" },
    "files": {
      "type": "array",
      "items": { "$ref": "#/$defs/FileMatches" }
    }
  }
}"##;

/// Compile the `grep.v1.GrepResult` [`DescriptorPool`].
pub fn grep_result_descriptor_pool() -> Result<DescriptorPool, CodecError> {
    json_schema_to_descriptor_pool("grep.v1", "GrepResult", GREP_RESULT_SCHEMA)
}

fn push_json_str(out: &mut String, s: &str) {
    let mut buf = BytesMut::with_capacity(s.len() + 2);
    write_json_str(&mut buf, s);
    out.push_str(std::str::from_utf8(&buf).expect("valid utf-8"));
}

/// Parse standard `path:line:text` grep/ripgrep output into a typed `grep.v1.GrepResult` [`ProtoArc`].
pub fn grep_output_to_protoarc(
    query: &str,
    grep_text: &str,
) -> Result<(DescriptorPool, ProtoArc), CodecError> {
    let pool = grep_result_descriptor_pool()?;
    let desc = pool
        .message_by_name("grep.v1.GrepResult")
        .ok_or_else(|| CodecError::Schema("grep.v1.GrepResult missing".into()))?;

    let mut by_file: BTreeMap<String, Vec<(i64, String)>> = BTreeMap::new();
    let mut total_matches: i64 = 0;

    for raw in grep_text.lines() {
        let mut parts = raw.splitn(3, ':');
        let (Some(path), Some(line_str), Some(text)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Ok(line_no) = line_str.trim().parse::<i64>() else {
            continue;
        };
        by_file
            .entry(path.to_owned())
            .or_default()
            .push((line_no, text.to_owned()));
        total_matches += 1;
    }

    let total_files = by_file.len() as i64;
    let file_summary: Vec<String> = by_file
        .iter()
        .map(|(p, ms)| format!("{p}({})", ms.len()))
        .collect();
    let summary = format!(
        "{total_matches} matches across {total_files} files: {}",
        file_summary.join(", ")
    );

    let mut json = String::with_capacity(grep_text.len() + 256);
    json.push_str("{\"query\":");
    push_json_str(&mut json, query);
    json.push_str(",\"summary\":");
    push_json_str(&mut json, &summary);
    json.push_str(&format!(
        ",\"totalFiles\":{total_files},\"totalMatches\":{total_matches},\"files\":["
    ));
    for (fi, (path, matches)) in by_file.iter().enumerate() {
        if fi > 0 {
            json.push(',');
        }
        json.push_str("{\"path\":");
        push_json_str(&mut json, path);
        json.push_str(&format!(",\"count\":{},\"matches\":[", matches.len()));
        for (mi, (line_no, text)) in matches.iter().enumerate() {
            if mi > 0 {
                json.push(',');
            }
            json.push_str(&format!("{{\"line\":{line_no},\"text\":"));
            push_json_str(&mut json, text);
            json.push('}');
        }
        json.push_str("]}");
    }
    json.push_str("]}");

    let arc = json_to_protoarc(&pool, desc, json.as_bytes(), RedactionMode::None)?;
    Ok((pool, arc))
}

/// Run `git -C <repo_dir> grep -n <pattern>` and ingest results into a typed `grep.v1.GrepResult`
/// [`ProtoArc`].
pub fn git_grep_from_repo(
    repo_dir: &Path,
    pattern: &str,
) -> Result<(DescriptorPool, ProtoArc), CodecError> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(["grep", "-n", pattern])
        .output()
        .map_err(|e| CodecError::Unsupported(format!("failed to invoke git grep: {e}")))?;
    // `git grep` exits 1 when there are 0 matches; treat 0 and 1 as valid.
    if !out.status.success() && out.status.code() != Some(1) {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(CodecError::Unsupported(format!(
            "git grep exited {}: {}",
            out.status,
            stderr.trim()
        )));
    }
    let text = std::str::from_utf8(&out.stdout)?;
    grep_output_to_protoarc(pattern, text)
}
