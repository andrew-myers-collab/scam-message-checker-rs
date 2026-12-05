//! Golden tests: the port must give the same output as the original on the same input.
//! The files in golden/ were made by running the original (see golden/README.md).

use std::fs;
use std::path::PathBuf;

use scamcheck_core::cli::run;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Read a text file and normalize CRLF to LF (git can change line ends at checkout).
fn read_text(path: PathBuf) -> String {
    let text = fs::read_to_string(&path).unwrap_or_else(|_| panic!("cannot read {:?}", path));
    text.replace("\r\n", "\n")
}

fn run_cli(args: &[&str], stdin: &[u8]) -> (i32, String, String) {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let mut input: &[u8] = stdin;
    let mut out: Vec<u8> = Vec::new();
    let mut err: Vec<u8> = Vec::new();
    let code = run(&args, &mut input, &mut out, &mut err);
    let out = String::from_utf8(out).expect("stdout is UTF-8");
    let err = String::from_utf8(err).expect("stderr is UTF-8");
    (code, out, err)
}

/// The exit code that the original gave for this case (golden/cases.txt).
fn expected_exit(name: &str) -> i32 {
    let cases = read_text(root().join("golden").join("cases.txt"));
    for line in cases.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() == 2 && parts[0] == name {
            return parts[1].parse().expect("exit code is a number");
        }
    }
    panic!("case {} is not in golden/cases.txt", name);
}

fn check_golden(name: &str) {
    let golden = root().join("golden");
    let input_path = golden.join("inputs").join(format!("{}.txt", name));
    let input = fs::read(&input_path).unwrap_or_else(|_| panic!("cannot read {:?}", input_path));
    let expected = golden.join("expected");
    let want_code = expected_exit(name);

    let (code, out, err) = run_cli(&["check", "--format", "json"], &input);
    assert_eq!(out, read_text(expected.join(format!("{}.json", name))), "JSON report of {}", name);
    assert_eq!(code, want_code, "exit code of {}", name);
    assert_eq!(err, "", "stderr of {}", name);

    let (code, out, _) = run_cli(&["check"], &input);
    assert_eq!(out, read_text(expected.join(format!("{}.text.txt", name))), "text report of {}", name);
    assert_eq!(code, want_code);

    let (code, out, _) = run_cli(&["check", "--format", "json", "--no-snippets"], &input);
    assert_eq!(out, read_text(expected.join(format!("{}.nosnip.json", name))), "no-snippets report of {}", name);
    assert_eq!(code, want_code);
}

#[test]
fn golden_clinic_reminder() {
    check_golden("clinic-reminder");
}

#[test]
fn golden_fake_invoice_attachment() {
    check_golden("fake-invoice-attachment");
}

#[test]
fn golden_gift_card_grandchild() {
    check_golden("gift-card-grandchild");
}

#[test]
fn golden_library_due_date() {
    check_golden("library-due-date");
}

#[test]
fn golden_lunch_plan() {
    check_golden("lunch-plan");
}

#[test]
fn golden_parcel_fee_link() {
    check_golden("parcel-fee-link");
}

#[test]
fn golden_prize_and_fee() {
    check_golden("prize-and-fee");
}

#[test]
fn golden_recipe() {
    check_golden("recipe");
}

#[test]
fn golden_remote_support_popup() {
    check_golden("remote-support-popup");
}

#[test]
fn golden_reply_to_mismatch() {
    check_golden("reply-to-mismatch");
}

#[test]
fn golden_tax_threat_callback() {
    check_golden("tax-threat-callback");
}

#[test]
fn golden_utility_bill_notice() {
    check_golden("utility-bill-notice");
}

#[test]
fn golden_edge_empty() {
    check_golden("edge-empty");
}

#[test]
fn golden_edge_email_clean() {
    check_golden("edge-email-clean");
}

#[test]
fn golden_edge_html_email() {
    check_golden("edge-html-email");
}

#[test]
fn golden_edge_links_long() {
    check_golden("edge-links-long");
}

#[test]
fn golden_edge_bom_crlf() {
    check_golden("edge-bom-crlf");
}

#[test]
fn golden_demo_output() {
    let (code, out, err) = run_cli(&["demo"], b"");
    assert_eq!(code, 0);
    assert_eq!(err, "");
    assert_eq!(out, read_text(root().join("golden").join("demo.txt")));
}

#[test]
fn golden_rules_text_and_json() {
    let (code, out, _) = run_cli(&["rules"], b"");
    assert_eq!(code, 0);
    assert_eq!(out, read_text(root().join("golden").join("rules.txt")));
    let (code, out, _) = run_cli(&["rules", "--format", "json"], b"");
    assert_eq!(code, 0);
    assert_eq!(out, read_text(root().join("golden").join("rules.json")));
}

#[test]
fn golden_explain_lower_case_id() {
    let (code, out, _) = run_cli(&["explain", "scm003"], b"");
    assert_eq!(code, 0);
    assert_eq!(out, read_text(root().join("golden").join("explain-SCM003.txt")));
}

#[test]
fn every_golden_case_has_a_test() {
    let cases = read_text(root().join("golden").join("cases.txt"));
    assert_eq!(cases.lines().count(), 17);
}
