use std::path::Path;

use protoarc_codec::{
    git_diff_from_repo, protoarc_to_json, protoarc_to_json_projected, unified_diff_to_protoarc,
};
use protoarc_wire::project_arc_for_paths;

#[test]
fn unified_diff_projects_summary_and_single_file_hunks_skipping_lockfile() {
    let big_lock_lines = "+checksum = \"deadbeef0123456789abcdef\"\n".repeat(1200); // ~48 KiB
    let diff = format!(
        "\
diff --git a/Cargo.lock b/Cargo.lock
--- a/Cargo.lock
+++ b/Cargo.lock
@@ -1,2 +1,1202 @@
 name = \"demo\"
{big_lock_lines}diff --git a/src/authz.rs b/src/authz.rs
--- a/src/authz.rs
+++ b/src/authz.rs
@@ -40,3 +40,4 @@
 pub fn connect(src: Frontier, dst: Frontier) -> Result<()> {{
+    enforce_grant_envelope(src, dst)?;
     Ok(())
 }}
"
    );

    let (pool, arc) = unified_diff_to_protoarc(&diff).expect("parse unified diff");
    let desc = pool.message_by_name("git.v1.GitDiff").unwrap();
    let full = protoarc_to_json(&arc, &pool, desc).unwrap();
    assert!(full.len() > 45_000, "full diff should exceed 45 KiB");

    // 1. Eager compact header (~100 bytes instead of ~48 KiB!).
    let header_sel = project_arc_for_paths(
        &pool,
        desc,
        &arc,
        &["summary", "total_files", "total_added", "total_removed"],
    )
    .expect("project header");
    let header_json = protoarc_to_json_projected(header_sel.arc(), &pool, desc).unwrap();
    let header_str = std::str::from_utf8(&header_json).unwrap();
    assert!(header_str.contains("Cargo.lock"));
    assert!(header_str.contains("src/authz.rs"));
    assert!(
        header_json.len() < 250,
        "header should be <250 bytes, got {}",
        header_json.len()
    );

    // 2. Project ONLY file #1 (`src/authz.rs`) hunks — skipping the 48 KiB `Cargo.lock` completely!
    let fix_sel = project_arc_for_paths(
        &pool,
        desc,
        &arc,
        &["files[1].path", "files[1].added", "files[1].hunks"],
    )
    .expect("project single file hunks");
    let fix_json = protoarc_to_json_projected(fix_sel.arc(), &pool, desc).unwrap();
    let fix_str = std::str::from_utf8(&fix_json).unwrap();
    assert!(fix_str.contains("src/authz.rs"));
    assert!(fix_str.contains("enforce_grant_envelope"));
    assert!(
        !fix_str.contains("deadbeef"),
        "48 KiB lockfile must not appear in projected authz.rs hunks"
    );
    assert!(
        fix_json.len() < 400,
        "projected fix should be <400 bytes, got {}",
        fix_json.len()
    );
}

#[test]
fn live_git_diff_from_repo_parses_commit_range() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let (pool, arc) = git_diff_from_repo(repo_root, &["HEAD~1..HEAD"]).expect("live git diff");
    let desc = pool.message_by_name("git.v1.GitDiff").unwrap();
    let header_sel =
        project_arc_for_paths(&pool, desc, &arc, &["summary", "total_files"]).expect("project");
    let json = protoarc_to_json_projected(header_sel.arc(), &pool, desc).unwrap();
    let s = std::str::from_utf8(&json).unwrap();
    assert!(s.contains("totalFiles"), "got: {s}");
}
