# Golden files

These files were made by running the original Python project `scam-message-checker` (Python 3.14) on the
inputs in `inputs/`. The original ran in process: each input file went to `check` as bytes on standard input,
and the output was saved with LF line ends. No expected value was written by hand.

- `inputs/`: 12 sample messages of the original (copied unchanged) and 5 synthetic edge cases:
  - `edge-empty.txt`: an empty message (clean case, exit 0).
  - `edge-email-clean.txt`: a raw email whose link text and link target match (clean, exit 0).
  - `edge-html-email.txt`: a raw email with a folded header, an HTML link, two sender addresses, and a phone number.
  - `edge-links-long.txt`: a long odd link (tests line wrap and hyphen breaks), curly apostrophes, a double file ending.
  - `edge-bom-crlf.txt`: a byte order mark and CRLF line ends (marked `binary` in `.gitattributes`).
- `expected/<case>.json`: `check --format json`.
- `expected/<case>.text.txt`: `check` (text report).
- `expected/<case>.nosnip.json`: `check --format json --no-snippets`.
- `cases.txt`: the exit code of the original for each case.
- `demo.txt`, `rules.txt`, `rules.json`, `explain-SCM003.txt`: `demo`, `rules`, `rules --format json`, `explain scm003`.

All data is synthetic.
