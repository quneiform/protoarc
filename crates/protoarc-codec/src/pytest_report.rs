//! Deterministic `pytest` output → strongly-typed `test.v1.PytestReport` [`ProtoArc`] parser.
//!
//! Zero `serde`, `#![forbid(unsafe_code)]`. Splits verbose pytest logs into compact summary
//! counts (`passed`, `failed`, `errors`, `skipped`) plus structured `failures[{nodeid, file,
//! line, message, traceback_tail}]` so agents can project only failing test coordinates instead
//! of swallowing 30–60 KiB of pytest output.

use buffa_descriptor::DescriptorPool;
use bytes::BytesMut;
use protoarc_tree::{ProtoArc, RedactionMode};

use crate::json_scanner::write_json_str;
use crate::{CodecError, json_schema_to_descriptor_pool, json_to_protoarc};

/// Canonical JSON Schema for `test.v1.PytestReport`.
pub const PYTEST_REPORT_SCHEMA: &[u8] = br##"{
  "$defs": {
    "TestFailure": {
      "type": "object",
      "properties": {
        "nodeid": { "type": "string" },
        "file": { "type": "string" },
        "line": { "type": "integer" },
        "message": { "type": "string" },
        "tracebackTail": { "type": "string" }
      }
    }
  },
  "type": "object",
  "properties": {
    "summary": { "type": "string" },
    "passed": { "type": "integer" },
    "failed": { "type": "integer" },
    "errors": { "type": "integer" },
    "skipped": { "type": "integer" },
    "failures": {
      "type": "array",
      "items": { "$ref": "#/$defs/TestFailure" }
    }
  }
}"##;

/// Compile the `test.v1.PytestReport` [`DescriptorPool`].
pub fn pytest_report_descriptor_pool() -> Result<DescriptorPool, CodecError> {
    json_schema_to_descriptor_pool("test.v1", "PytestReport", PYTEST_REPORT_SCHEMA)
}

#[derive(Default)]
struct ParsedFailure {
    nodeid: String,
    file: String,
    line: i64,
    message: String,
    traceback_tail: String,
}

fn extract_count(summary_line: &str, keyword: &str) -> i64 {
    let tokens: Vec<&str> = summary_line
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    for pair in tokens.windows(2) {
        if pair[1].eq_ignore_ascii_case(keyword)
            && let Ok(n) = pair[0].parse::<i64>()
        {
            return n;
        }
    }
    0
}

fn push_json_str(out: &mut String, s: &str) {
    let mut buf = BytesMut::with_capacity(s.len() + 2);
    write_json_str(&mut buf, s);
    out.push_str(std::str::from_utf8(&buf).expect("valid utf-8"));
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for next_c in chars.by_ref() {
                if ('@'..='~').contains(&next_c) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Parse standard `pytest` stdout/stderr into a strongly-typed `test.v1.PytestReport` [`ProtoArc`].
pub fn pytest_output_to_protoarc(
    pytest_text: &str,
) -> Result<(DescriptorPool, ProtoArc), CodecError> {
    let clean_text = strip_ansi(pytest_text);
    let pytest_text = clean_text.as_str();
    let pool = pytest_report_descriptor_pool()?;
    let desc = pool
        .message_by_name("test.v1.PytestReport")
        .ok_or_else(|| CodecError::Schema("test.v1.PytestReport missing".into()))?;

    let mut passed = 0i64;
    let mut failed = 0i64;
    let mut errors = 0i64;
    let mut skipped = 0i64;
    let mut failures: Vec<ParsedFailure> = Vec::new();
    let mut cur_section_name: Option<String> = None;
    let mut cur_section_lines: Vec<&str> = Vec::new();

    let flush_section =
        |name: &mut Option<String>, lines: &mut Vec<&str>, failures: &mut Vec<ParsedFailure>| {
            if let Some(sec_name) = name.take() {
                let mut file = String::new();
                let mut line_no = 0i64;
                let mut message = String::new();
                for &l in lines.iter() {
                    if let Some(rest) = l.strip_prefix("E   ")
                        && message.is_empty()
                    {
                        message = rest.trim().to_owned();
                    }
                    // Match `path/to/test.py:123: AssertionError`
                    let parts: Vec<&str> = l.splitn(3, ':').collect();
                    if parts.len() == 3
                        && parts[0].ends_with(".py")
                        && let Ok(n) = parts[1].trim().parse::<i64>()
                    {
                        file = parts[0].trim().to_owned();
                        line_no = n;
                        if message.is_empty() {
                            message = parts[2].trim().to_owned();
                        }
                    }
                }
                let tail_start = lines.len().saturating_sub(12);
                let traceback_tail = lines[tail_start..].join("\n");
                failures.push(ParsedFailure {
                    nodeid: sec_name,
                    file,
                    line: line_no,
                    message,
                    traceback_tail,
                });
                lines.clear();
            }
        };

    for raw in pytest_text.lines() {
        let trimmed = raw.trim();
        // Failure section header: `____ test_something ____`
        if trimmed.starts_with("___") && trimmed.ends_with("___") && trimmed.len() > 8 {
            flush_section(&mut cur_section_name, &mut cur_section_lines, &mut failures);
            let name = trimmed.trim_matches('_').trim();
            if !name.is_empty() {
                cur_section_name = Some(name.to_owned());
            }
            continue;
        }
        // Summary line: `=== 1 failed, 42 passed in 3.12s ===`
        if trimmed.starts_with("===") && trimmed.ends_with("===") {
            flush_section(&mut cur_section_name, &mut cur_section_lines, &mut failures);
            let p = extract_count(trimmed, "passed");
            let f = extract_count(trimmed, "failed");
            let e = extract_count(trimmed, "error") + extract_count(trimmed, "errors");
            let s = extract_count(trimmed, "skipped");
            if p + f + e + s > 0 {
                passed = p;
                failed = f;
                errors = e;
                skipped = s;
            }
            continue;
        }
        // Short test summary info line: `FAILED tests/test_foo.py::test_bar - AssertionError: ...`
        if let Some(rest) = trimmed.strip_prefix("FAILED ") {
            flush_section(&mut cur_section_name, &mut cur_section_lines, &mut failures);
            let (nodeid, msg) = rest
                .split_once(" - ")
                .map(|(a, b)| (a.trim(), b.trim()))
                .unwrap_or((rest.trim(), ""));
            if let Some(existing) = failures
                .iter_mut()
                .find(|f| nodeid.ends_with(&f.nodeid) || f.nodeid == nodeid)
            {
                existing.nodeid = nodeid.to_owned();
                if existing.message.is_empty() && !msg.is_empty() {
                    existing.message = msg.to_owned();
                }
            } else {
                let file = nodeid.split("::").next().unwrap_or("").to_owned();
                failures.push(ParsedFailure {
                    nodeid: nodeid.to_owned(),
                    file,
                    line: 0,
                    message: msg.to_owned(),
                    traceback_tail: String::new(),
                });
            }
            continue;
        }
        if cur_section_name.is_some() {
            cur_section_lines.push(raw);
        }
    }
    flush_section(&mut cur_section_name, &mut cur_section_lines, &mut failures);

    if failed == 0 && !failures.is_empty() {
        failed = failures.len() as i64;
    }

    let failed_ids: Vec<&str> = failures.iter().map(|f| f.nodeid.as_str()).collect();
    let summary = if failed_ids.is_empty() {
        format!("{passed} passed, {failed} failed, {errors} errors, {skipped} skipped")
    } else {
        format!(
            "{passed} passed, {failed} failed, {errors} errors, {skipped} skipped | failures: {}",
            failed_ids.join(", ")
        )
    };

    let mut json = String::with_capacity(1024 + failures.len() * 256);
    json.push_str("{\"summary\":");
    push_json_str(&mut json, &summary);
    json.push_str(&format!(
        ",\"passed\":{passed},\"failed\":{failed},\"errors\":{errors},\"skipped\":{skipped},\"failures\":["
    ));
    for (i, f) in failures.iter().enumerate() {
        if i > 0 {
            json.push(',');
        }
        json.push_str("{\"nodeid\":");
        push_json_str(&mut json, &f.nodeid);
        json.push_str(",\"file\":");
        push_json_str(&mut json, &f.file);
        json.push_str(&format!(",\"line\":{},\"message\":", f.line));
        push_json_str(&mut json, &f.message);
        json.push_str(",\"tracebackTail\":");
        push_json_str(&mut json, &f.traceback_tail);
        json.push('}');
    }
    json.push_str("]}");

    let arc = json_to_protoarc(&pool, desc, json.as_bytes(), RedactionMode::None)?;
    Ok((pool, arc))
}
