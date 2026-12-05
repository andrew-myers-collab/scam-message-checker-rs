# scam-message-checker-rs

[![ci](https://github.com/andrew-myers-collab/scam-message-checker-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/andrew-myers-collab/scam-message-checker-rs/actions/workflows/ci.yml)

A Rust port of `scam-message-checker` (Python). Same 14 rules, same rule IDs, same scores, same reports, same exit codes.

## Problem

Scam texts, emails, and voicemail transcripts copy each other. They hurry the reader, ask for secrets or odd payments, and hide behind fake links. This tool reads one message on your own computer, lists the warning signs it finds with a plain explanation of each, and says what to do next. It uses fixed rules, makes no network call, and sends no data anywhere. It reports warning signs. It does not decide that a message is real or fake.

## Quick start

Rust stable (edition 2021). One dependency: `fancy-regex` (exact version in `Cargo.toml`).

```
cargo run --quiet -- demo                              # run the 12 synthetic samples
cargo run --quiet -- check samples/prize-and-fee.txt   # check a saved message
cat message.txt | cargo run --quiet -- check -         # or read standard input
cargo run --quiet -- check message.txt --format json --no-snippets
cargo run --quiet -- rules                             # list the 14 rules
cargo run --quiet -- explain SCM003                    # longer explanation of one rule
cargo test                                             # unit, rule, input and golden tests
```

Exit codes: `0` no warning sign found, `1` at least one found, `2` usage or input error (input over 100 KB, bad file, not UTF-8). `check --out FILE` writes the report to a file. Nothing else is ever written.

## Sample output

`cargo run --quiet -- demo` (first lines). This text is the golden file `golden/demo.txt`, made by the original; the test `golden_demo_output` requires the port to print the same text:

```
gift-card-grandchild.txt      MANY   score 8   SCM001 SCM003 SCM006 SCM008
tax-threat-callback.txt       MANY   score 7   SCM001 SCM002 SCM008 SCM011
parcel-fee-link.txt           SOME   score 4   SCM001 SCM009
remote-support-popup.txt      MANY   score 6   SCM004 SCM005
prize-and-fee.txt             MANY   score 5   SCM003 SCM007
fake-invoice-attachment.txt   SOME   score 3   SCM013 SCM014
reply-to-mismatch.txt         SOME   score 4   SCM010 SCM012
lunch-plan.txt                NONE   score 0
clinic-reminder.txt           NONE   score 0
library-due-date.txt          NONE   score 0
utility-bill-notice.txt       NONE   score 0
recipe.txt                    NONE   score 0

12 samples checked. No warning signs does not mean a message is safe.
```

`cargo run --quiet -- check samples/prize-and-fee.txt --format json` (first lines, from `golden/expected/prize-and-fee.json`):

```
{
  "band": "many",
  "score": 5,
  "findings": [
    {
      "rule": "SCM003",
      "weight": 3,
      "title": "Asks for an odd way to pay",
      "why": "The message names a payment method that is hard to undo, such as gift cards, a wire, or crypto. Scammers like these because the money is hard to get back.",
      "snippet": "fee with prepaid cards and send us"
    },
```

## What it looks for

Each rule fires once per message. Score is the sum of the weights. Band: `none` = 0, `some` = 1 to 4, `many` = 5 or more. Any weight-3 rule gives at least `some`.

| ID | Weight | Warning sign |
|---|---|---|
| SCM001 | 2 | Rushes you to act ("act now", "final notice", "within 24 hours") |
| SCM002 | 3 | Makes a threat (arrest, lawsuit, account suspended or locked) |
| SCM003 | 3 | Asks for an odd way to pay (gift cards, wire, crypto, payment app, cash by courier) |
| SCM004 | 3 | Asks for a secret (password, PIN, one-time code, Social Security number) |
| SCM005 | 3 | Asks for remote access (install software, share your screen) |
| SCM006 | 2 | Asks you to keep it secret |
| SCM007 | 2 | Offers something too good to be true (prize, lottery, refund owed) |
| SCM008 | 1 | Claims to be an authority or a relative; counts only with SCM001, SCM002, or SCM003 |
| SCM009 | 2 | Link host looks odd (IP address, `xn--`, many dots or hyphens, a digit inside a word, `@`, short link) |
| SCM010 | 2 | Link text names one host, link target names another (raw email only) |
| SCM011 | 1 | Asks you to call or text a number given in the message |
| SCM012 | 2 | From and Reply-To domains differ, or the sender name shows another address (raw email only) |
| SCM013 | 2 | Risky attachment name (`.exe`, `.scr`, `.js`, `.zip`, `.iso`, or `.pdf.exe`) |
| SCM014 | 1 | Generic greeting ("dear customer") |

A raw email is text that starts with header lines (`From:`, `Reply-To:`, `Subject:`), then a blank line, then the body.

## What to do if you got a scam message

These five steps print after every report. Sources: FTC consumer advice on scams (consumer.ftc.gov); CISA, "Recognize and Report Phishing" (cisa.gov).

1. Do not click, reply, or call the number in the message.
2. Contact the organization with a phone number or site you already trust, such as the number on your card or your bill.
3. Never pay with gift cards, a wire transfer, or crypto because someone demands it.
4. If you paid or gave a code, call your bank or card issuer at once.
5. Report scams to the FTC (ReportFraud.ftc.gov) in the United States, or to your national consumer authority elsewhere.

Check the current wording of these sources before you rely on this list.

## Privacy

- No network, DNS, or update check. The tool never opens a link; it reads the link text only.
- The message is not written to a file, a log, or stderr. The only file the tool can write is the report, and only with `--out`.
- The one dependency is a regex engine. The test `binary_check_writes_no_file_and_no_stderr` runs the binary in a work folder and checks that no new file appears and stderr stays empty.

## Design notes

- `src/rules.rs`: the rules as static data (ID, weight, title, plain text, patterns, gate). `src/engine.rs`: the `Checker` compiles the patterns once and holds the three rules that need code (SCM009, SCM010, SCM012 parse links and headers by hand). `src/cli.rs`: commands and exit codes. `src/wrap.rs`: line wrap. `src/json.rs`: a small JSON writer.
- Regex engine: `fancy-regex`. The original patterns use look-behind and look-ahead (SCM011, the link-text host), which the standard `regex` crate does not support. With a backtracking engine the patterns keep their text and their meaning, so the rule data is the same as in the original.
- Line wrap copies the behavior of Python `textwrap.fill` (break long words, break after hyphens). The text report must wrap at the same places as the original, so the golden text reports match line for line.
- JSON is written by hand in the same layout as Python `json.dumps(indent=2)`, with each non-ASCII character as `\uXXXX`. No serde.
- No machine learning and no brand list. Fixed rules give the same answer every time, and you can read every one.
- `data/shorteners.txt` holds link-shortener hosts as plain text. It ships with fake example hosts.
- Host comparison for SCM010 and SCM012 is exact after removing `www.`. A mail from a sub-domain with a reply to the main domain counts as a mismatch.

## Differences from the original

- All 14 rules are ported. No rule, command, or option was left out. The original has no HTML or SVG output, so nothing of that kind is missing.
- `data/shorteners.txt` is built into the binary. To add a host, edit the file and build again. The original reads the file at run time.
- `demo` reads `samples/` from the source folder of the build (Cargo sets this path at compile time). A binary moved to another computer prints "No samples found." and exits 2.
- Usage and help text are shorter than the Python `argparse` text. Usage errors still print `scamcheck: error: ...` and exit 2. Unique prefixes of long options (`--form json`) and `--option=value` work as in `argparse`.
- Standard output always uses LF line ends. Python on Windows writes CRLF to standard output. A `--out` file uses the line ends of the platform, as in the original.
- A read error on standard input gives the message "Cannot read standard input." and exit 2. The original has no handler for this case.
- The Python test that a 100 KB input of odd characters finishes in under 5 seconds is not ported.
- The Python privacy test scans its own source for network imports. The port has no such source scan; see Privacy.

## Limits

- English only. Fixed rules. Scammers change their wording, so a message with no warning signs can still be a scam.
- It cannot confirm that a message is real. It makes no accuracy claim.
- Plain words can fire a rule by chance (for example, a real "verification code" text fires SCM004). Read each sign in context.
- SCM010 and SCM012 need a raw email with link markup or header lines. A body pasted without headers skips them.
- Input is UTF-8 text up to 100 KB. Attachments are not opened; only a file name in the text is checked.
- Python `re` and `fancy-regex` can differ on rare Unicode case folds. The golden tests cover the sample data only.

All data is synthetic. All messages, names, hosts, and phone numbers in `samples/` and `golden/` are synthetic. Hosts use `example.com`, `example.net`, `example.org`, and `.example`; phone numbers are in the 555-0100 range.

## License

MIT. See `LICENSE`.
