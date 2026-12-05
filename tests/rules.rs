//! Rule tests: each rule ID fires on one text and does not fire on another.

use scamcheck_core::{analyze, band_for};

fn fired(text: &str) -> Vec<String> {
    analyze(text).rule_ids()
}

fn fires(rule: &str, text: &str) -> bool {
    fired(text).iter().any(|r| r == rule)
}

const EMAIL_BAD: &str = "From: Acme Support <help@example.com>\nReply-To: <billing@example.net>\n\
Subject: Hello\n\nHi Sam,\nSee [www.example.com/statement](https://portal.example.net/login)\n";

const EMAIL_GOOD: &str = "From: Acme Support <help@example.com>\nReply-To: <help@example.com>\n\
Subject: Hello\n\nHi Sam,\nSee [www.example.com/statement](https://www.example.com/statement)\n";

/// (rule, text that must fire it, text that must not fire it)
const CASES: [(&str, &str, &str); 14] = [
    ("SCM001", "Please act now to keep your seat.", "Please take your time with this."),
    ("SCM002", "We will send police to make an arrest.", "We will send a friendly note."),
    ("SCM003", "Buy 4 gift cards at the store.", "Buy 4 apples at the store."),
    ("SCM004", "Read me the verification code.", "Read me the story."),
    ("SCM005", "Please install our software so we can help.", "Please install the shelf on the wall."),
    ("SCM006", "Do not tell anyone about this.", "Please tell everyone about the picnic."),
    ("SCM007", "You have won a prize in a lottery.", "You have a lunch plan for Friday."),
    ("SCM008", "Your bank says act now.", "Your bank sent a plain statement."),
    ("SCM009", "Visit https://192.168.4.7/login today.", "Visit https://www.example.com/login today."),
    ("SCM010", EMAIL_BAD, EMAIL_GOOD),
    ("SCM011", "Please call 555-0142 now.", "Please call me tomorrow."),
    ("SCM012", EMAIL_BAD, EMAIL_GOOD),
    ("SCM013", "Open the file invoice.pdf.exe now.", "Open the file invoice.pdf today."),
    ("SCM014", "Dear customer, hello.", "Dear Sam, hello."),
];

fn case(rule: &str) {
    for (id, yes, no) in CASES.iter() {
        if *id == rule {
            assert!(fires(rule, yes), "{} must fire on {:?}", rule, yes);
            assert!(!fires(rule, no), "{} must not fire on {:?}", rule, no);
            return;
        }
    }
    panic!("no case for {}", rule);
}

#[test]
fn scm001_rushes() {
    case("SCM001");
}

#[test]
fn scm002_threat() {
    case("SCM002");
}

#[test]
fn scm003_odd_payment() {
    case("SCM003");
}

#[test]
fn scm004_secret() {
    case("SCM004");
}

#[test]
fn scm005_remote_access() {
    case("SCM005");
}

#[test]
fn scm006_keep_secret() {
    case("SCM006");
}

#[test]
fn scm007_too_good() {
    case("SCM007");
}

#[test]
fn scm008_authority_with_pressure() {
    case("SCM008");
}

#[test]
fn scm009_odd_link() {
    case("SCM009");
}

#[test]
fn scm010_link_mismatch() {
    case("SCM010");
}

#[test]
fn scm011_call_number() {
    case("SCM011");
}

#[test]
fn scm012_sender_mismatch() {
    case("SCM012");
}

#[test]
fn scm013_risky_attachment() {
    case("SCM013");
}

#[test]
fn scm014_generic_greeting() {
    case("SCM014");
}

#[test]
fn scm009_link_variants() {
    let urls = [
        "https://xn--abc.example/x",
        "https://a.b.c.d.example/x",
        "https://my-bank-login-now.example/x",
        "https://acmeb0nk.example/x",
        "https://user@example.com@evil.example/x",
        "https://bit.ly/abc123",
        "https://short.example/x",
    ];
    for url in urls.iter() {
        assert!(fires("SCM009", &format!("Go to {} now", url)), "SCM009 on {}", url);
    }
}

#[test]
fn scm010_needs_raw_email() {
    assert!(!fires("SCM010", "See [www.example.com/a](https://portal.example.net/login)"));
}

#[test]
fn scm011_needs_a_number() {
    assert!(!fires("SCM011", "Call the clinic."));
}

#[test]
fn scm008_does_not_fire_alone() {
    assert!(!fires("SCM008", "Please contact tech support at the bank."));
    assert_eq!(analyze("Your bank says hello.").score, 0);
}

#[test]
fn band_none() {
    let r = analyze("See you at lunch.");
    assert_eq!((r.band.as_str(), r.score), ("none", 0));
}

#[test]
fn band_some() {
    let r = analyze("Please act now.");
    assert_eq!((r.band.as_str(), r.score), ("some", 2));
}

#[test]
fn band_many() {
    let r = analyze("Act now and buy gift cards.");
    assert_eq!((r.band.as_str(), r.score), ("many", 5));
}

#[test]
fn weight3_forces_some() {
    assert_eq!(analyze("Buy a gift card.").band, "some");
    assert_eq!(band_for(0, true), "some");
}

#[test]
fn findings_are_sorted_by_rule_id() {
    let ids = fired("Dear customer, act now. Buy gift cards. Do not tell anyone.");
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted);
    assert_eq!(ids, vec!["SCM001", "SCM003", "SCM006", "SCM014"]);
}
