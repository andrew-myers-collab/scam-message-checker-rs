//! Command line for scamcheck. The message text is never logged or kept.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use fancy_regex::Regex;

use crate::engine::{Checker, Report, ADVICE, LIMIT, NOTE};
use crate::json::{self, Value};
use crate::rules::{by_id, RULES};
use crate::wrap::Wrapper;

pub const WIDTH: usize = 72;

const USAGE: &str = "usage: scamcheck [-h] {check,rules,explain,demo} ...\n";

const HELP: &str = "usage: scamcheck [-h] {check,rules,explain,demo} ...

List warning signs in one message. Runs on this computer only.

commands:
  check [file] [--format {text,json}] [--no-snippets] [--out FILE]
                 check one message from a file or standard input (- or no file)
  rules [--format {text,json}]
                 list all rules
  explain RULE_ID
                 explain one rule in more detail
  demo           check the synthetic sample messages

Exit codes: 0 no warning sign found, 1 at least one found, 2 usage or input error.
";

/// The folder with the synthetic sample messages.
pub fn samples_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("samples")
}

/// Why a command stopped: a usage error (argparse style) or an input error.
enum Fail {
    Usage(String),
    Input(String),
}

/// Options after parsing one command line.
struct Options {
    positionals: Vec<String>,
    format: String,
    no_snippets: bool,
    out: Option<String>,
    help: bool,
}

/// Parse options. `long` lists the long options this command accepts.
/// A unique prefix of a long option works too, as in Python argparse.
fn parse_options(args: &[String], long: &[&str]) -> Result<Options, Fail> {
    let mut opts = Options {
        positionals: Vec::new(),
        format: "text".to_string(),
        no_snippets: false,
        out: None,
        help: false,
    };
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].clone();
        i += 1;
        if arg == "--" {
            opts.positionals.extend(args[i..].iter().cloned());
            break;
        }
        if arg == "-h" {
            opts.help = true;
            continue;
        }
        if !arg.starts_with("--") {
            if arg.starts_with('-') && arg.len() > 1 {
                return Err(Fail::Usage(format!("unrecognized arguments: {}", arg)));
            }
            opts.positionals.push(arg);
            continue;
        }
        let (name, inline) = match arg.find('=') {
            Some(eq) => (arg[..eq].to_string(), Some(arg[eq + 1..].to_string())),
            None => (arg.clone(), None),
        };
        let mut known: Vec<&str> = long.to_vec();
        known.push("--help");
        let full: String = if known.contains(&name.as_str()) {
            name.clone()
        } else {
            let hits: Vec<&str> = known.iter().copied().filter(|k| k.starts_with(&name)).collect();
            match hits.len() {
                1 => hits[0].to_string(),
                0 => return Err(Fail::Usage(format!("unrecognized arguments: {}", arg))),
                _ => {
                    return Err(Fail::Usage(format!(
                        "ambiguous option: {} could match {}",
                        name,
                        hits.join(", ")
                    )))
                }
            }
        };
        match full.as_str() {
            "--help" => opts.help = true,
            "--no-snippets" => {
                if inline.is_some() {
                    return Err(Fail::Usage(format!(
                        "argument --no-snippets: ignored explicit argument '{}'",
                        inline.unwrap_or_default()
                    )));
                }
                opts.no_snippets = true;
            }
            "--format" | "--out" => {
                let value = match inline {
                    Some(v) => v,
                    None => {
                        let next = args.get(i).cloned();
                        match next {
                            Some(v) if !(v.starts_with('-') && v.len() > 1) => {
                                i += 1;
                                v
                            }
                            _ => {
                                return Err(Fail::Usage(format!(
                                    "argument {}: expected one argument",
                                    full
                                )))
                            }
                        }
                    }
                };
                if full == "--format" {
                    if value != "text" && value != "json" {
                        return Err(Fail::Usage(format!(
                            "argument --format: invalid choice: '{}' (choose from text, json)",
                            value
                        )));
                    }
                    opts.format = value;
                } else {
                    opts.out = Some(value);
                }
            }
            _ => return Err(Fail::Usage(format!("unrecognized arguments: {}", arg))),
        }
    }
    Ok(opts)
}

/// Read up to LIMIT bytes of UTF-8 text from a file or standard input ("-").
fn read_input(path: &str, stdin: &mut dyn Read) -> Result<String, Fail> {
    let mut data: Vec<u8> = Vec::new();
    let limit = (LIMIT + 1) as u64;
    if path == "-" {
        if Read::take(&mut *stdin, limit).read_to_end(&mut data).is_err() {
            return Err(Fail::Input("Cannot read standard input.".to_string()));
        }
    } else {
        let cannot = || Fail::Input(format!("Cannot read file: {}", path));
        let file = fs::File::open(path).map_err(|_| cannot())?;
        if file.take(limit).read_to_end(&mut data).is_err() {
            return Err(cannot());
        }
    }
    if data.len() > LIMIT {
        return Err(Fail::Input("Input is larger than 100 KB.".to_string()));
    }
    decode(data).ok_or_else(|| Fail::Input("Input is not valid UTF-8 text.".to_string()))
}

/// UTF-8 with an optional byte order mark (Python "utf-8-sig").
fn decode(data: Vec<u8>) -> Option<String> {
    let body = if data.starts_with(&[0xEF, 0xBB, 0xBF]) {
        data[3..].to_vec()
    } else {
        data
    };
    String::from_utf8(body).ok()
}

/// Left-justify to `width` characters.
fn pad(text: &str, width: usize) -> String {
    let len = text.chars().count();
    if len >= width {
        text.to_string()
    } else {
        format!("{}{}", text, " ".repeat(width - len))
    }
}

fn band_words(band: &str) -> &'static str {
    match band {
        "many" => "MANY warning signs found",
        "some" => "SOME warning signs found",
        _ => "No warning signs found",
    }
}

/// The plain-text report.
pub fn format_text(report: &Report, snippets: bool, w: &Wrapper) -> String {
    let six = "      ";
    let mut lines: Vec<String> = vec![
        "MESSAGE CHECK".to_string(),
        format!("Result: {} (score {})", band_words(&report.band), report.score),
        String::new(),
    ];
    for f in &report.findings {
        let head = format!("{} (weight {})", f.title, f.weight);
        lines.push(w.fill(&head, WIDTH, &format!("[{}] ", f.rule), six));
        lines.push(w.fill(&f.why, WIDTH, six, six));
        if snippets {
            lines.push(w.fill(&format!("Found: \"{}\"", f.snippet), WIDTH, six, six));
        }
        lines.push(String::new());
    }
    let inner = WIDTH - 4;
    let border = format!("+{}+", "-".repeat(WIDTH - 2));
    lines.push(border.clone());
    lines.push(format!("| {} |", pad("WHAT TO DO NOW", inner)));
    for (i, item) in ADVICE.iter().enumerate() {
        for (j, line) in w.wrap(item, inner - 3, "", "").iter().enumerate() {
            let prefix = if j == 0 {
                format!("{}. ", i + 1)
            } else {
                "   ".to_string()
            };
            lines.push(format!("| {} |", pad(&format!("{}{}", prefix, line), inner)));
        }
    }
    lines.push(border);
    lines.push(String::new());
    lines.push(w.fill(NOTE, WIDTH, "", ""));
    format!("{}\n", lines.join("\n"))
}

/// The report as text or JSON.
pub fn render(report: &Report, format: &str, snippets: bool, w: &Wrapper) -> String {
    if format == "json" {
        format!("{}\n", json::to_string(&report.to_json(snippets)))
    } else {
        format_text(report, snippets, w)
    }
}

fn cmd_check(args: &[String], stdin: &mut dyn Read, out: &mut String) -> Result<i32, Fail> {
    let opts = parse_options(args, &["--format", "--no-snippets", "--out"])?;
    if opts.help {
        out.push_str(HELP);
        return Ok(0);
    }
    if opts.positionals.len() > 1 {
        let extra = opts.positionals[1..].join(" ");
        return Err(Fail::Usage(format!("unrecognized arguments: {}", extra)));
    }
    let file = opts.positionals.first().cloned().unwrap_or_else(|| "-".to_string());
    let text = read_input(&file, stdin)?;
    let report = Checker::new().analyze(&text);
    let rendered = render(&report, &opts.format, !opts.no_snippets, &Wrapper::new());
    // An empty --out value prints to standard output, as in the original.
    match opts.out.as_deref().filter(|p| !p.is_empty()) {
        Some(path) => {
            // Python writes text files with the line ends of the platform.
            let data = if cfg!(windows) {
                rendered.replace('\n', "\r\n")
            } else {
                rendered
            };
            if fs::write(path, data).is_err() {
                return Err(Fail::Input(format!("Cannot write file: {}", path)));
            }
            out.push_str(&format!("Report written to {}\n", path));
        }
        None => out.push_str(&rendered),
    }
    Ok(if report.findings.is_empty() { 0 } else { 1 })
}

fn cmd_rules(args: &[String], out: &mut String) -> Result<i32, Fail> {
    let opts = parse_options(args, &["--format"])?;
    if opts.help {
        out.push_str(HELP);
        return Ok(0);
    }
    if let Some(extra) = opts.positionals.first() {
        return Err(Fail::Usage(format!("unrecognized arguments: {}", extra)));
    }
    if opts.format == "json" {
        let list = RULES
            .iter()
            .map(|r| {
                Value::Object(vec![
                    ("rule".to_string(), Value::Str(r.id.to_string())),
                    ("weight".to_string(), Value::Int(r.weight as i64)),
                    ("title".to_string(), Value::Str(r.title.to_string())),
                    ("why".to_string(), Value::Str(r.why.to_string())),
                ])
            })
            .collect();
        out.push_str(&json::to_string(&Value::List(list)));
        out.push('\n');
        return Ok(0);
    }
    let w = Wrapper::new();
    let eight = "        ";
    for r in RULES.iter() {
        let head = format!("{} (weight {})", r.title, r.weight);
        out.push_str(&w.fill(&head, WIDTH, &format!("{}  ", r.id), eight));
        out.push('\n');
        out.push_str(&w.fill(r.why, WIDTH, eight, eight));
        out.push_str("\n\n");
    }
    Ok(0)
}

fn cmd_explain(args: &[String], out: &mut String) -> Result<i32, Fail> {
    let opts = parse_options(args, &[])?;
    if opts.help {
        out.push_str(HELP);
        return Ok(0);
    }
    let wanted = match opts.positionals.len() {
        0 => {
            return Err(Fail::Usage(
                "the following arguments are required: rule_id".to_string(),
            ))
        }
        1 => opts.positionals[0].clone(),
        _ => {
            let extra = opts.positionals[1..].join(" ");
            return Err(Fail::Usage(format!("unrecognized arguments: {}", extra)));
        }
    };
    let rule = match by_id(&wanted.to_uppercase()) {
        Some(rule) => rule,
        None => {
            return Err(Fail::Input(format!(
                "Unknown rule: {}. Run 'rules' to see the list.",
                wanted
            )))
        }
    };
    let w = Wrapper::new();
    out.push_str(&format!("{} - {} (weight {})\n\n", rule.id, rule.title, rule.weight));
    out.push_str(&w.fill(rule.why, WIDTH, "", ""));
    out.push_str("\n\n");
    out.push_str(&w.fill(rule.more, WIDTH, "", ""));
    out.push('\n');
    Ok(0)
}

/// Read a sample file like Python `read_text(encoding="utf-8-sig")`: universal line ends.
fn read_sample(path: &Path) -> Option<String> {
    let data = fs::read(path).ok()?;
    let text = decode(data)?;
    Some(text.replace("\r\n", "\n").replace('\r', "\n"))
}

/// Sample files in the order of expected.json, then any others by name.
pub fn sample_files(dir: &Path) -> Vec<(String, PathBuf)> {
    let mut found: Vec<String> = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".txt") && entry.path().is_file() {
                found.push(name);
            }
        }
    }
    let mut order: Vec<String> = Vec::new();
    if let Ok(text) = fs::read_to_string(dir.join("expected.json")) {
        if let Ok(key) = Regex::new(r#""([^"\\]*)"\s*:"#) {
            for caps in key.captures_iter(&text).flatten() {
                if let Some(m) = caps.get(1) {
                    order.push(m.as_str().to_string());
                }
            }
        }
    }
    let mut names: Vec<String> = order.iter().filter(|n| found.contains(*n)).cloned().collect();
    let mut rest: Vec<String> = found.iter().filter(|n| !order.contains(*n)).cloned().collect();
    rest.sort();
    names.extend(rest);
    names
        .into_iter()
        .map(|n| {
            let path = dir.join(&n);
            (n, path)
        })
        .collect()
}

fn cmd_demo(args: &[String], out: &mut String) -> Result<i32, Fail> {
    let opts = parse_options(args, &[])?;
    if opts.help {
        out.push_str(HELP);
        return Ok(0);
    }
    if let Some(extra) = opts.positionals.first() {
        return Err(Fail::Usage(format!("unrecognized arguments: {}", extra)));
    }
    let files = sample_files(&samples_dir());
    if files.is_empty() {
        return Err(Fail::Input("No samples found.".to_string()));
    }
    let width = files.iter().map(|(n, _)| n.chars().count()).max().unwrap_or(0) + 3;
    let checker = Checker::new();
    let mut first: Option<(String, Report)> = None;
    for (name, path) in &files {
        let text = match read_sample(path) {
            Some(text) => text,
            None => return Err(Fail::Input(format!("Cannot read file: {}", name))),
        };
        let report = checker.analyze(&text);
        let ids = report.rule_ids().join(" ");
        let line = format!("{}{}   score {}", pad(name, width), report.band.to_uppercase(), report.score);
        if ids.is_empty() {
            out.push_str(&format!("{}\n", line));
        } else {
            out.push_str(&format!("{}   {}\n", line, ids));
        }
        if first.is_none() {
            first = Some((name.clone(), report));
        }
    }
    out.push_str(&format!(
        "\n{} samples checked. No warning signs does not mean a message is safe.\n",
        files.len()
    ));
    if let Some((name, report)) = first {
        out.push_str(&format!("\nFull report for {}:\n\n", name));
        out.push_str(&format_text(&report, true, &Wrapper::new()));
    }
    Ok(0)
}

/// Run one command line (without the program name). Returns the exit code.
pub fn run(args: &[String], stdin: &mut dyn Read, stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let mut out = String::new();
    let result = match args.first().map(|s| s.as_str()) {
        None => Err(Fail::Usage(
            "the following arguments are required: command".to_string(),
        )),
        Some("-h") | Some("--help") => {
            out.push_str(HELP);
            Ok(0)
        }
        Some("check") => cmd_check(&args[1..], stdin, &mut out),
        Some("rules") => cmd_rules(&args[1..], &mut out),
        Some("explain") => cmd_explain(&args[1..], &mut out),
        Some("demo") => cmd_demo(&args[1..], &mut out),
        Some(other) => Err(Fail::Usage(format!(
            "argument command: invalid choice: '{}' (choose from check, rules, explain, demo)",
            other
        ))),
    };
    match result {
        Ok(code) => {
            let _ = stdout.write_all(out.as_bytes());
            let _ = stdout.flush();
            code
        }
        Err(Fail::Usage(msg)) => {
            let _ = stderr.write_all(format!("{}scamcheck: error: {}\n", USAGE, msg).as_bytes());
            2
        }
        Err(Fail::Input(msg)) => {
            let _ = stderr.write_all(format!("scamcheck: {}\n", msg).as_bytes());
            2
        }
    }
}
