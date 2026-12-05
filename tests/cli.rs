//! Input and command-line tests: each case gives the documented exit code.
//! Exit codes: 0 no warning sign, 1 at least one, 2 usage or input error.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use scamcheck_core::cli::run;
use scamcheck_core::{LIMIT, NOTE};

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

/// A new empty folder for one test, inside the build folder.
fn work_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create work folder");
    dir
}

#[test]
fn missing_file_exits_2() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("no-such-file.txt");
    let (code, out, err) = run_cli(&["check", path.to_str().unwrap()], b"");
    assert_eq!(code, 2);
    assert_eq!(out, "");
    assert!(err.contains("Cannot read file"), "{}", err);
}

#[test]
fn empty_file_exits_0() {
    let dir = work_dir("empty_file");
    let path = dir.join("empty.txt");
    fs::write(&path, b"").unwrap();
    let (code, out, err) = run_cli(&["check", "--format", "json", path.to_str().unwrap()], b"");
    assert_eq!(code, 0);
    assert_eq!(err, "");
    assert!(out.contains("\"band\": \"none\""));
    assert!(out.contains("\"score\": 0"));
}

#[test]
fn bad_utf8_exits_2() {
    let (code, out, err) = run_cli(&["check"], b"\xff\xfe\xfa");
    assert_eq!(code, 2);
    assert_eq!(out, "");
    assert!(err.contains("not valid UTF-8"));
}

#[test]
fn oversize_input_exits_2_and_hides_text() {
    let data = vec![b'a'; LIMIT + 1];
    let (code, out, err) = run_cli(&["check"], &data);
    assert_eq!(code, 2);
    assert_eq!(out, "");
    assert!(err.contains("100 KB"));
    assert!(!err.contains("aaaa"));
}

#[test]
fn input_at_limit_is_read() {
    let data = vec![b'a'; LIMIT];
    assert_eq!(run_cli(&["check"], &data).0, 0);
}

#[test]
fn wrong_option_exits_2() {
    let (code, out, err) = run_cli(&["check", "--colour"], b"");
    assert_eq!(code, 2);
    assert_eq!(out, "");
    assert!(err.contains("usage:"));
}

#[test]
fn bad_format_value_exits_2() {
    assert_eq!(run_cli(&["check", "--format", "xml"], b"").0, 2);
    assert_eq!(run_cli(&["rules", "--format=csv"], b"").0, 2);
}

#[test]
fn missing_or_unknown_command_exits_2() {
    assert_eq!(run_cli(&[], b"").0, 2);
    assert_eq!(run_cli(&["scan"], b"").0, 2);
    assert_eq!(run_cli(&["explain"], b"").0, 2);
}

#[test]
fn unknown_rule_exits_2() {
    let (code, _, err) = run_cli(&["explain", "SCM999"], b"");
    assert_eq!(code, 2);
    assert!(err.contains("Unknown rule: SCM999"));
}

#[test]
fn stdin_with_findings_exits_1() {
    let (code, out, _) = run_cli(&["check", "-"], b"Act now. Buy gift cards.");
    assert_eq!(code, 1);
    assert!(out.contains("MANY warning signs found (score 5)"));
}

#[test]
fn option_prefix_and_equals_work() {
    let (code, out, _) = run_cli(&["check", "--form=json", "--no-snip"], b"Act now.");
    assert_eq!(code, 1);
    assert!(out.starts_with("{\n  \"band\": \"some\""));
    assert!(!out.contains("snippet"));
}

#[test]
fn no_snippets_hides_message_text() {
    let data = fs::read(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("samples").join("gift-card-grandchild.txt"))
        .unwrap();
    for fmt in ["text", "json"] {
        let (code, out, _) = run_cli(&["check", "--no-snippets", "--format", fmt], &data);
        assert_eq!(code, 1);
        assert!(!out.contains("Found:"));
        assert!(!out.contains("Grandma"));
        assert!(!out.contains("snippet"));
    }
}

#[test]
fn note_is_always_present() {
    for data in [&b""[..], &b"Hello Pat."[..], &b"Act now."[..]] {
        let (_, out, _) = run_cli(&["check"], data);
        let flat = out.split_whitespace().collect::<Vec<&str>>().join(" ");
        assert!(flat.contains(NOTE));
        assert!(!flat.to_lowercase().contains("this is a scam"));
    }
}

#[test]
fn out_file_holds_only_report() {
    let dir = work_dir("out_file");
    let target = dir.join("report.json");
    let target_str = target.to_str().unwrap();
    let (code, out, _) = run_cli(&["check", "--format", "json", "--out", target_str], b"Act now.");
    assert_eq!(code, 1);
    assert_eq!(out, format!("Report written to {}\n", target_str));
    let written = fs::read_to_string(&target).unwrap().replace("\r\n", "\n");
    assert!(written.contains("\"band\": \"some\""));
}

#[test]
fn out_file_in_missing_folder_exits_2() {
    let dir = work_dir("out_missing");
    let target = dir.join("no-folder").join("report.txt");
    let (code, _, err) = run_cli(&["check", "--out", target.to_str().unwrap()], b"Act now.");
    assert_eq!(code, 2);
    assert!(err.contains("Cannot write file"));
}

#[test]
fn demo_binary_exits_0() {
    let output = Command::new(env!("CARGO_BIN_EXE_scamcheck"))
        .arg("demo")
        .output()
        .expect("run the demo");
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8_lossy(&output.stdout).to_string();
    assert!(text.contains("12 samples checked. No warning signs does not mean a message is safe."));
    assert!(output.stderr.is_empty());
}

#[test]
fn binary_check_writes_no_file_and_no_stderr() {
    let dir = work_dir("no_file");
    let sample = dir.join("m.txt");
    fs::write(&sample, "Act now and buy gift cards.").unwrap();
    let before = fs::read_dir(&dir).unwrap().count();
    let output = Command::new(env!("CARGO_BIN_EXE_scamcheck"))
        .arg("check")
        .arg(&sample)
        .current_dir(&dir)
        .output()
        .expect("run check");
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), before);
}
