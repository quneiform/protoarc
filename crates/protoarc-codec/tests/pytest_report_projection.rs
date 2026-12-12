use protoarc_codec::{protoarc_to_json_projected, pytest_output_to_protoarc};
use protoarc_wire::project_arc_for_paths;

#[test]
fn pytest_report_projects_summary_and_single_failure_without_noise() {
    let passing_noise = "astropy/nddata/tests/test_nddata.py::test_ok PASSED\n".repeat(900); // ~47 KiB
    let raw = format!(
        "\
============================= test session starts ==============================
{passing_noise}=================================== FAILURES ===================================
___________________________ test_nddata_bitmask_none ___________________________

    def test_nddata_bitmask_none():
        a = NDDataRef([1, 2], mask=np.array([True, False]))
>       res = a.multiply(NDDataRef([3, 4]))
E       TypeError: unsupported operand type(s) for &: 'bool' and 'NoneType'

astropy/nddata/mixins/ndarithmetic.py:522: TypeError
=========================== short test summary info ============================
FAILED astropy/nddata/tests/test_nddata.py::test_nddata_bitmask_none - TypeError: unsupported operand type(s) for &: 'bool' and 'NoneType'
======================== 1 failed, 900 passed in 4.21s =========================
"
    );

    let (pool, arc) = pytest_output_to_protoarc(&raw).expect("parse pytest");
    let desc = pool.message_by_name("test.v1.PytestReport").unwrap();

    // 1. Eager compact summary (<250 bytes vs 47 KiB raw pytest log!).
    let hdr = project_arc_for_paths(&pool, desc, &arc, &["summary", "passed", "failed"])
        .expect("project header");
    let hdr_json = protoarc_to_json_projected(hdr.arc(), &pool, desc).unwrap();
    let hdr_str = std::str::from_utf8(&hdr_json).unwrap();
    assert!(hdr_str.contains("\"passed\":900"), "got: {hdr_str}");
    assert!(hdr_str.contains("\"failed\":1"), "got: {hdr_str}");
    assert!(hdr_json.len() < 260, "got {} bytes", hdr_json.len());

    // 2. Project exact failure coordinates (`failures[0].file`, `line`, `message`).
    let fail = project_arc_for_paths(
        &pool,
        desc,
        &arc,
        &[
            "failures[0].nodeid",
            "failures[0].file",
            "failures[0].line",
            "failures[0].message",
        ],
    )
    .expect("project failure");
    let fail_json = protoarc_to_json_projected(fail.arc(), &pool, desc).unwrap();
    let fail_str = std::str::from_utf8(&fail_json).unwrap();
    assert!(fail_str.contains("ndarithmetic.py"), "got: {fail_str}");
    assert!(fail_str.contains("\"line\":522"), "got: {fail_str}");
    assert!(fail_str.contains("NoneType"), "got: {fail_str}");
    assert!(!fail_str.contains("test_ok PASSED"));
}

#[test]
fn pytest_report_strips_ansi_escape_codes() {
    let raw = "\x1b[1m============================= test session starts ==============================\x1b[0m\n\
\x1b[31m\x1b[1m___________________________ test_mask_propagate ________________________________\x1b[0m\n\
\x1b[31mE       TypeError: unsupported operand\x1b[0m\n\
astropy/nddata/mixins/ndarithmetic.py:522: TypeError\n\
\x1b[31mFAILED\x1b[0m astropy/nddata/tests/test_ccddata.py::test_mask_propagate - TypeError: unsupported operand\n\
\x1b[31m======================== \x1b[31m\x1b[1m1 failed\x1b[0m, \x1b[32m20 passed\x1b[0m\x1b[31m in 1.42s =========================\x1b[0m\n";
    let (pool, arc) = pytest_output_to_protoarc(raw).expect("parse ansi pytest");
    let desc = pool.message_by_name("test.v1.PytestReport").unwrap();
    let sel = project_arc_for_paths(&pool, desc, &arc, &["passed", "failed", "failures[0].line"])
        .expect("project");
    let json = protoarc_to_json_projected(sel.arc(), &pool, desc).unwrap();
    let s = std::str::from_utf8(&json).unwrap();
    assert!(s.contains("\"passed\":20"), "got: {s}");
    assert!(s.contains("\"failed\":1"), "got: {s}");
    assert!(s.contains("\"line\":522"), "got: {s}");
}
