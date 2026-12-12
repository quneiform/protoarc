use std::path::Path;

use protoarc_codec::{
    git_grep_from_repo, grep_output_to_protoarc, protoarc_to_json, protoarc_to_json_projected,
};
use protoarc_wire::project_arc_for_paths;

#[test]
fn grep_result_projects_summary_and_single_file_coordinates() {
    let mut raw = String::new();
    for i in 1..=800 {
        raw.push_str(&format!(
            "generated/huge_table.rs:{i}:const ENTRY_{i}: &str = \"needle_match_noise_padding\";\n"
        ));
    }
    raw.push_str("src/authz.rs:42:    enforce_grant_envelope(src, dst)?; // needle\n");
    raw.push_str("src/authz.rs:88:    assert_grant_valid(&grant); // needle\n");

    let (pool, arc) = grep_output_to_protoarc("needle", &raw).expect("parse grep");
    let desc = pool.message_by_name("grep.v1.GrepResult").unwrap();
    let full = protoarc_to_json(&arc, &pool, desc).unwrap();
    assert!(full.len() > 50_000, "full grep json should exceed 50 KiB");

    // 1. Compact eager summary (<200 bytes instead of 50+ KiB).
    let hdr_sel = project_arc_for_paths(
        &pool,
        desc,
        &arc,
        &["query", "summary", "total_files", "total_matches"],
    )
    .expect("project header");
    let hdr_json = protoarc_to_json_projected(hdr_sel.arc(), &pool, desc).unwrap();
    let hdr_str = std::str::from_utf8(&hdr_json).unwrap();
    assert!(hdr_str.contains("src/authz.rs(2)"));
    assert!(hdr_json.len() < 250, "got {} bytes", hdr_json.len());

    // 2. Project ONLY file #1 (`src/authz.rs`) line coordinates — skipping 800 generated matches!
    let file_sel = project_arc_for_paths(
        &pool,
        desc,
        &arc,
        &["files[1].path", "files[1].count", "files[1].matches"],
    )
    .expect("project authz matches");
    let file_json = protoarc_to_json_projected(file_sel.arc(), &pool, desc).unwrap();
    let file_str = std::str::from_utf8(&file_json).unwrap();
    assert!(file_str.contains("src/authz.rs"));
    assert!(file_str.contains("\"line\":42"));
    assert!(file_str.contains("\"line\":88"));
    assert!(!file_str.contains("huge_table"));
    assert!(file_json.len() < 300, "got {} bytes", file_json.len());
}

#[test]
fn live_git_grep_from_repo_works() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let (pool, arc) = git_grep_from_repo(repo_root, "FragmentCache").expect("live git grep");
    let desc = pool.message_by_name("grep.v1.GrepResult").unwrap();
    let sel = project_arc_for_paths(&pool, desc, &arc, &["summary", "total_matches"]).unwrap();
    let json = protoarc_to_json_projected(sel.arc(), &pool, desc).unwrap();
    let s = std::str::from_utf8(&json).unwrap();
    assert!(s.contains("totalMatches"), "got: {s}");
}
