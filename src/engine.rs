//! Read one message and list the warning signs. No network, no storage.

use std::collections::BTreeMap;
use std::collections::HashMap;

use fancy_regex::{Captures, Regex, RegexBuilder};

use crate::json::Value;
use crate::rules::{Rule, RULES};
use crate::wrap::is_py_space;

/// Largest input, in bytes.
pub const LIMIT: usize = 100 * 1024;

pub const NOTE: &str =
    "No warning signs found does not mean the message is safe. Check with someone you trust.";

pub const ADVICE: [&str; 5] = [
    "Do not click, reply, or call the number in the message (CISA, Recognize and Report Phishing).",
    "Contact the organization with a phone number or site you already trust, such as the \
     number on your card or your bill (FTC consumer advice).",
    "Never pay with gift cards, a wire transfer, or crypto because someone demands it \
     (FTC consumer advice).",
    "If you paid or gave a code, call your bank or card issuer at once.",
    "Report scams to the FTC (ReportFraud.ftc.gov) in the United States, \
     or to your national consumer authority elsewhere.",
];

/// Link-shortener hosts, one per line. Lines that start with `#` are comments.
const SHORTENERS: &str = include_str!("../data/shorteners.txt");

#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub rule: String,
    pub weight: u32,
    pub title: String,
    pub why: String,
    pub snippet: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub band: String,
    pub score: u32,
    pub findings: Vec<Finding>,
}

impl Report {
    /// The JSON report: band, score, findings, advice, note (in this order).
    pub fn to_json(&self, snippets: bool) -> Value {
        let mut findings = Vec::new();
        for f in &self.findings {
            let mut fields = vec![
                ("rule".to_string(), Value::Str(f.rule.clone())),
                ("weight".to_string(), Value::Int(f.weight as i64)),
                ("title".to_string(), Value::Str(f.title.clone())),
                ("why".to_string(), Value::Str(f.why.clone())),
            ];
            if snippets {
                fields.push(("snippet".to_string(), Value::Str(f.snippet.clone())));
            }
            findings.push(Value::Object(fields));
        }
        let advice = ADVICE.iter().map(|a| Value::Str(a.to_string())).collect();
        Value::Object(vec![
            ("band".to_string(), Value::Str(self.band.clone())),
            ("score".to_string(), Value::Int(self.score as i64)),
            ("findings".to_string(), Value::List(findings)),
            ("advice".to_string(), Value::List(advice)),
            ("note".to_string(), Value::Str(NOTE.to_string())),
        ])
    }

    /// The rule IDs that fired, in report order.
    pub fn rule_ids(&self) -> Vec<String> {
        self.findings.iter().map(|f| f.rule.clone()).collect()
    }
}

/// Map a score to a band. A weight-3 rule makes the band "some" at least.
pub fn band_for(score: u32, has_weight3: bool) -> &'static str {
    if score >= 5 {
        "many"
    } else if score >= 1 || has_weight3 {
        "some"
    } else {
        "none"
    }
}

fn compile(pattern: &str) -> Regex {
    // A high limit: the patterns have bounded repeats, so this only guards odd input.
    RegexBuilder::new(pattern)
        .backtrack_limit(100_000_000)
        .build()
        .expect("built-in pattern must compile")
}

/// Byte span of the first match, or None (also on a regex run error).
fn find(re: &Regex, text: &str) -> Option<(usize, usize)> {
    match re.find(text) {
        Ok(Some(m)) => Some((m.start(), m.end())),
        _ => None,
    }
}

fn is_match(re: &Regex, text: &str) -> bool {
    find(re, text).is_some()
}

fn group(caps: &Captures<'_>, i: usize) -> String {
    match caps.get(i) {
        Some(m) => m.as_str().to_string(),
        None => String::new(),
    }
}

/// Python `str.strip()`.
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(is_py_space)
}

/// Python `" ".join(s.split())`.
fn squeeze(s: &str) -> String {
    let words: Vec<&str> = s.split(is_py_space).filter(|w| !w.is_empty()).collect();
    words.join(" ")
}

/// The first `n` characters of `s`.
fn take_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Python `str.splitlines()`.
fn split_lines(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                lines.push(std::mem::take(&mut current));
            }
            '\n' | '\u{0b}' | '\u{0c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}'
            | '\u{2028}' | '\u{2029}' => {
                lines.push(std::mem::take(&mut current));
            }
            _ => current.push(c),
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

/// Lower case, then drop a leading "www.".
fn norm_host(host: &str) -> String {
    let lower = host.to_lowercase();
    match lower.strip_prefix("www.") {
        Some(rest) => rest.to_string(),
        None => lower,
    }
}

/// Quote the match with a little context, on one line.
fn snippet(text: &str, start: usize, end: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    let m_start = text[..start].chars().count();
    let m_end = m_start + text[start..end].chars().count();
    let n = chars.len();
    let mut s = m_start.saturating_sub(15);
    let mut e = (m_end + 15).min(n);
    // Start and end on whole words.
    while 0 < s && s < m_start && !is_py_space(chars[s - 1]) {
        s += 1;
    }
    while m_end < e && e < n && !is_py_space(chars[e]) {
        e -= 1;
    }
    let piece: String = chars[s..e].iter().collect();
    let out = squeeze(&piece);
    if out.chars().count() <= 100 {
        out
    } else {
        format!("{}...", take_chars(&out, 97))
    }
}

struct CompiledRule {
    rule: &'static Rule,
    patterns: Vec<Regex>,
}

/// The parsed header lines of a raw email (names in lower case) and its body.
struct Email {
    headers: HashMap<String, String>,
    body: String,
}

impl Email {
    fn header(&self, name: &str) -> String {
        self.headers.get(name).cloned().unwrap_or_default()
    }
}

/// Checker holds the compiled patterns. Build it once and check many messages.
pub struct Checker {
    rules: Vec<CompiledRule>,
    shorteners: Vec<String>,
    header: Regex,
    url: Regex,
    ipv4: Regex,
    digit_in_word: Regex,
    short_path: Regex,
    port: Regex,
    md_link: Regex,
    html_link: Regex,
    tag: Regex,
    host_in_text: Regex,
    address: Regex,
}

impl Default for Checker {
    fn default() -> Self {
        Checker::new()
    }
}

impl Checker {
    pub fn new() -> Checker {
        let mut rules = Vec::new();
        for rule in RULES.iter() {
            let patterns = rule
                .patterns
                .iter()
                .map(|p| compile(&format!("(?i){}", p)))
                .collect();
            rules.push(CompiledRule { rule, patterns });
        }
        let shorteners = SHORTENERS
            .lines()
            .filter(|x| !py_strip(x).is_empty() && !x.starts_with('#'))
            .map(|x| py_strip(x).to_lowercase())
            .collect();
        Checker {
            rules,
            shorteners,
            header: compile(r"\A([A-Za-z][A-Za-z0-9-]*):[ \t]*(.*)\z"),
            url: compile(r#"(?i)(?:https?://|www\.)[^\s<>"')\]]+"#),
            ipv4: compile(r"\A\d{1,3}(?:\.\d{1,3}){3}\z"),
            digit_in_word: compile(r"[a-z][01][a-z]"),
            short_path: compile(r"\A[A-Za-z0-9]{4,10}\z"),
            port: compile(r":\d*\n?\z"),
            md_link: compile(r"(?i)\[([^\]\n]{1,200})\]\((https?://[^)\s]+)\)"),
            html_link: compile(
                r#"(?is)<a\s[^>]{0,300}?href=["']([^"']{1,300})["'][^>]{0,300}>(.{0,300}?)</a>"#,
            ),
            tag: compile(r"<[^>]+>"),
            host_in_text: compile(
                r"(?i)(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,})(?![a-z0-9-])",
            ),
            address: compile(r"[\w.+-]{1,64}@([\w-]+(?:\.[\w-]+)+)"),
        }
    }

    /// Check one message and build the report.
    pub fn analyze(&self, text: &str) -> Report {
        let email = self.split_email(text);
        let scan = match &email {
            Some(mail) => format!("{}\n{}", mail.header("subject"), mail.body),
            None => text.to_string(),
        };
        // BTreeMap keeps the rule IDs sorted, as the report needs.
        let mut fired: BTreeMap<String, String> = BTreeMap::new();
        for compiled in &self.rules {
            if !compiled.rule.needs.is_empty() {
                continue; // gated rules run after the others
            }
            if let Some(found) = self.first_hit(compiled, &scan, email.as_ref()) {
                fired.insert(compiled.rule.id.to_string(), found);
            }
        }
        for compiled in &self.rules {
            let gated = &compiled.rule.needs;
            if gated.is_empty() || !gated.iter().any(|id| fired.contains_key(*id)) {
                continue;
            }
            if let Some(found) = self.first_hit(compiled, &scan, email.as_ref()) {
                fired.insert(compiled.rule.id.to_string(), found);
            }
        }
        let mut findings = Vec::new();
        for (id, found) in fired {
            if let Some(rule) = RULES.iter().find(|r| r.id == id) {
                findings.push(Finding {
                    rule: id.clone(),
                    weight: rule.weight,
                    title: rule.title.to_string(),
                    why: rule.why.to_string(),
                    snippet: found,
                });
            }
        }
        let score: u32 = findings.iter().map(|f| f.weight).sum();
        let has_weight3 = findings.iter().any(|f| f.weight == 3);
        Report {
            band: band_for(score, has_weight3).to_string(),
            score,
            findings,
        }
    }

    fn first_hit(&self, compiled: &CompiledRule, scan: &str, email: Option<&Email>) -> Option<String> {
        match compiled.rule.id {
            "SCM009" => return self.odd_link_in(scan),
            "SCM010" => return email.and_then(|mail| self.link_mismatch(mail)),
            "SCM012" => return email.and_then(|mail| self.sender_mismatch(mail)),
            _ => {}
        }
        for re in &compiled.patterns {
            if let Some((start, end)) = find(re, scan) {
                return Some(snippet(scan, start, end));
            }
        }
        None
    }

    /// Return the headers and body, or None when the text is not a raw email.
    fn split_email(&self, text: &str) -> Option<Email> {
        let lines = split_lines(text);
        let mut headers: HashMap<String, String> = HashMap::new();
        let mut last: Option<String> = None;
        let mut i = 0;
        while i < lines.len() {
            let line = &lines[i];
            if py_strip(line).is_empty() {
                break;
            }
            let caps = match self.header.captures(line) {
                Ok(found) => found,
                Err(_) => None,
            };
            if let Some(caps) = caps {
                let name = group(&caps, 1).to_lowercase();
                let value = py_strip(&group(&caps, 2)).to_string();
                headers.entry(name.clone()).or_insert(value);
                last = Some(name);
            } else if (line.starts_with(' ') || line.starts_with('\t')) && last.is_some() {
                let key = last.clone().unwrap_or_default();
                if let Some(value) = headers.get_mut(&key) {
                    value.push(' ');
                    value.push_str(py_strip(line));
                }
            } else {
                return None;
            }
            i += 1;
        }
        let known = ["from", "reply-to", "subject"];
        if !known.iter().any(|k| headers.contains_key(*k)) {
            return None;
        }
        let body = if i + 1 < lines.len() {
            lines[i + 1..].join("\n")
        } else {
            String::new()
        };
        Some(Email { headers, body })
    }

    /// Split a URL into (host, path, has_at). Plain string work, no network.
    fn parse_url(&self, url: &str) -> (String, String, bool) {
        let mut rest = url;
        for scheme in ["https://", "http://"] {
            if let Some(head) = url.get(..scheme.len()) {
                if head.eq_ignore_ascii_case(scheme) {
                    rest = &url[scheme.len()..];
                    break;
                }
            }
        }
        let cut = rest.find(|c: char| c == '/' || c == '?' || c == '#').unwrap_or(rest.len());
        let auth = &rest[..cut];
        let tail = rest[cut..].split('\n').next().unwrap_or("");
        let after_at = match auth.rfind('@') {
            Some(at) => &auth[at + 1..],
            None => auth,
        };
        let mut host = after_at.to_string();
        if let Ok(Some(m)) = self.port.find(after_at) {
            let keep_newline = m.as_str().ends_with('\n');
            host = after_at[..m.start()].to_string();
            if keep_newline {
                host.push('\n');
            }
        }
        let host = host.to_lowercase();
        let tail = tail.strip_prefix('/').unwrap_or(tail);
        let path_end = tail.find(|c: char| c == '?' || c == '#').unwrap_or(tail.len());
        let path = tail[..path_end].to_string();
        (host, path, auth.contains('@'))
    }

    fn odd_link(&self, url: &str) -> bool {
        let (host, path, has_at) = self.parse_url(url);
        if has_at || host.starts_with('[') || is_match(&self.ipv4, &host) {
            return true;
        }
        if host.contains("xn--") || host.matches('.').count() >= 4 || host.matches('-').count() >= 3 {
            return true;
        }
        // A digit between two letters inside one label, such as a zero for an o.
        if is_match(&self.digit_in_word, &host) {
            return true;
        }
        if host.chars().count() <= 8 && is_match(&self.short_path, &path) {
            return true;
        }
        let bare = host.strip_prefix("www.").unwrap_or(&host);
        self.shorteners.iter().any(|s| s.as_str() == bare)
    }

    /// SCM009: the first link with an odd host.
    fn odd_link_in(&self, text: &str) -> Option<String> {
        for found in self.url.find_iter(text) {
            let m = match found {
                Ok(m) => m,
                Err(_) => break,
            };
            let url = m.as_str().trim_end_matches(|c: char| ".,;:!?".contains(c));
            if self.odd_link(url) {
                return Some(take_chars(url, 100));
            }
        }
        None
    }

    /// Python `re.sub(r"<[^>]+>", "", text)`.
    fn strip_tags(&self, text: &str) -> String {
        let mut out = String::new();
        let mut pos = 0;
        for found in self.tag.find_iter(text) {
            let m = match found {
                Ok(m) => m,
                Err(_) => break,
            };
            out.push_str(&text[pos..m.start()]);
            pos = m.end();
        }
        out.push_str(&text[pos..]);
        out
    }

    /// SCM010: link text names one host, link target names another.
    fn link_mismatch(&self, mail: &Email) -> Option<String> {
        let body = mail.body.as_str();
        let mut pairs: Vec<(String, String)> = Vec::new();
        for found in self.md_link.captures_iter(body) {
            if let Ok(caps) = found {
                pairs.push((group(&caps, 1), group(&caps, 2)));
            }
        }
        for found in self.html_link.captures_iter(body) {
            if let Ok(caps) = found {
                pairs.push((self.strip_tags(&group(&caps, 2)), group(&caps, 1)));
            }
        }
        for (visible, target) in &pairs {
            let shown = match self.host_in_text.captures(visible) {
                Ok(Some(caps)) => group(&caps, 1),
                _ => continue,
            };
            if !target.to_lowercase().starts_with("http") {
                continue;
            }
            let shown = norm_host(&shown);
            let real = norm_host(&self.parse_url(target).0);
            if shown != real {
                return Some(take_chars(&format!("{} -> {}", py_strip(visible), real), 100));
            }
        }
        None
    }

    fn domains(&self, text: &str) -> Vec<String> {
        let mut out = Vec::new();
        for found in self.address.captures_iter(text) {
            if let Ok(caps) = found {
                out.push(norm_host(&group(&caps, 1)));
            }
        }
        out
    }

    /// SCM012: From and Reply-To domains differ, or the sender name shows another address.
    fn sender_mismatch(&self, mail: &Email) -> Option<String> {
        let from = mail.header("from");
        let reply_to = mail.header("reply-to");
        let sender = self.domains(&from);
        let reply = self.domains(&reply_to);
        let differ = !sender.is_empty() && !reply.is_empty() && sender[0] != reply[0];
        let many_senders = sender.iter().any(|d| *d != sender[0]);
        if differ || many_senders {
            return Some(take_chars(&format!("From: {} / Reply-To: {}", from, reply_to), 100));
        }
        None
    }
}

/// Check one message with a new checker. Build a `Checker` to check many.
pub fn analyze(text: &str) -> Report {
    Checker::new().analyze(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn band_edges() {
        assert_eq!(band_for(0, false), "none");
        assert_eq!(band_for(0, true), "some");
        assert_eq!(band_for(4, false), "some");
        assert_eq!(band_for(5, false), "many");
    }

    #[test]
    fn split_lines_like_python() {
        assert_eq!(split_lines("a\r\nb\rc\n"), vec!["a", "b", "c"]);
        assert_eq!(split_lines("a\n\nb"), vec!["a", "", "b"]);
        assert!(split_lines("").is_empty());
    }

    #[test]
    fn parse_url_parts() {
        let c = Checker::new();
        let (host, path, at) = c.parse_url("HTTPS://User@Example.COM:8080/abc?x=1");
        assert_eq!((host.as_str(), path.as_str(), at), ("example.com", "abc", true));
    }

    #[test]
    fn snippet_starts_and_ends_on_words() {
        let text = "Grandma, it is me, your grandchild. I am in trouble";
        let start = text.find("your grandchild").unwrap();
        let end = start + "your grandchild".len();
        assert_eq!(snippet(text, start, end), "it is me, your grandchild. I am in");
    }

    #[test]
    fn email_split_needs_known_header() {
        let c = Checker::new();
        assert!(c.split_email("Note: hello\n\nbody").is_none());
        let mail = c.split_email("Subject: Hi\n  there\n\nbody\nline").unwrap();
        assert_eq!(mail.header("subject"), "Hi there");
        assert_eq!(mail.body, "body\nline");
    }
}
