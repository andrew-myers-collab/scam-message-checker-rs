//! Line wrap with the same result as Python `textwrap.fill` for the default options
//! (break long words, break on hyphens, drop whitespace at line ends).

use fancy_regex::Regex;

/// Split text into words, spaces and hyphen parts, like Python `TextWrapper.wordsep_re`.
/// The input has only plain spaces as whitespace (see `wrap`).
const WORDSEP: &str = concat!(
    r#"( +"#,
    r#"|(?<=[\w!"'&.,?])-{2,}(?=\w)"#,
    r#"|[^ ]+?(?:"#,
    r#"-(?:(?<=[^\d\W][^\d\W]-)|(?<=[^\d\W]-[^\d\W]-))(?=[^\d\W]-?[^\d\W])"#,
    r#"|(?= |\z)"#,
    r#"|(?<=[\w!"'&.,?])(?=-{2,}\w)"#,
    r#"))"#
);

/// Wrapper holds the compiled word-split pattern.
pub struct Wrapper {
    wordsep: Regex,
}

fn len(s: &str) -> usize {
    s.chars().count()
}

/// True for each character that Python `str.isspace()` accepts.
pub fn is_py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// True when Python `s.strip() == ''`.
fn is_blank(s: &str) -> bool {
    s.chars().all(is_py_space)
}

impl Wrapper {
    pub fn new() -> Wrapper {
        Wrapper {
            wordsep: Regex::new(WORDSEP).expect("word split pattern"),
        }
    }

    fn chunks(&self, text: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut pos = 0;
        for found in self.wordsep.find_iter(text) {
            let m = match found {
                Ok(m) => m,
                Err(_) => break,
            };
            if m.start() > pos {
                out.push(text[pos..m.start()].to_string());
            }
            if m.end() > m.start() {
                out.push(m.as_str().to_string());
            }
            pos = m.end();
        }
        if pos < text.len() {
            out.push(text[pos..].to_string());
        }
        out
    }

    /// Wrap text to lines of at most `width` characters.
    pub fn wrap(&self, text: &str, width: usize, first: &str, rest: &str) -> Vec<String> {
        // Python replaces each whitespace character with one space (tabs are never in our text).
        let plain: String = text
            .chars()
            .map(|c| match c {
                '\t' | '\n' | '\u{0b}' | '\u{0c}' | '\r' => ' ',
                other => other,
            })
            .collect();
        let mut chunks = self.chunks(&plain);
        chunks.reverse();
        let mut lines: Vec<String> = Vec::new();
        while !chunks.is_empty() {
            let indent = if lines.is_empty() { first } else { rest };
            let room: i64 = width as i64 - len(indent) as i64;
            let starts_blank = match chunks.last() {
                Some(last) => is_blank(last),
                None => false,
            };
            if !lines.is_empty() && starts_blank {
                chunks.pop();
            }
            let mut line: Vec<String> = Vec::new();
            let mut used: i64 = 0;
            loop {
                let size: i64 = match chunks.last() {
                    Some(last) => len(last) as i64,
                    None => break,
                };
                if used + size > room {
                    break;
                }
                used += size;
                if let Some(chunk) = chunks.pop() {
                    line.push(chunk);
                }
            }
            let too_long = match chunks.last() {
                Some(last) => len(last) as i64 > room,
                None => false,
            };
            if too_long {
                split_long_word(&mut chunks, &mut line, used, room);
            }
            let ends_blank = match line.last() {
                Some(last) => is_blank(last),
                None => false,
            };
            if ends_blank {
                line.pop();
            }
            if !line.is_empty() {
                lines.push(format!("{}{}", indent, line.concat()));
            }
        }
        lines
    }

    /// Like Python `textwrap.fill`: the wrapped lines joined with newlines.
    pub fn fill(&self, text: &str, width: usize, first: &str, rest: &str) -> String {
        self.wrap(text, width, first, rest).join("\n")
    }
}

impl Default for Wrapper {
    fn default() -> Self {
        Wrapper::new()
    }
}

/// Put the first part of a word that is too long on the current line.
fn split_long_word(chunks: &mut Vec<String>, line: &mut Vec<String>, used: i64, room: i64) {
    let space_left: usize = if room < 1 { 1 } else { (room - used).max(0) as usize };
    let chunk: Vec<char> = match chunks.pop() {
        Some(c) => c.chars().collect(),
        None => return,
    };
    let mut end = space_left;
    if chunk.len() > space_left {
        // Break after the last hyphen that fits, when text other than hyphens comes before it.
        let mut hyphen: Option<usize> = None;
        for (i, c) in chunk.iter().enumerate().take(space_left) {
            if *c == '-' {
                hyphen = Some(i);
            }
        }
        if let Some(h) = hyphen {
            if h > 0 && chunk[..h].iter().any(|c| *c != '-') {
                end = h + 1;
            }
        }
    }
    let end = end.min(chunk.len());
    let head: String = chunk[..end].iter().collect();
    let tail: String = chunk[end..].iter().collect();
    line.push(head);
    chunks.push(tail);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps_on_spaces() {
        let w = Wrapper::new();
        let lines = w.wrap("one two three four", 9, "", "");
        assert_eq!(lines, vec!["one two", "three", "four"]);
    }

    #[test]
    fn indents_first_and_rest() {
        let w = Wrapper::new();
        assert_eq!(w.fill("aa bb cc", 6, "> ", "  "), "> aa\n  bb\n  cc");
    }

    #[test]
    fn breaks_long_word_after_hyphen() {
        let w = Wrapper::new();
        let lines = w.wrap("xx abcdefgh-ijklmnop", 12, "", "");
        assert_eq!(lines, vec!["xx abcdefgh-", "ijklmnop"]);
    }

    #[test]
    fn empty_text_gives_no_lines() {
        let w = Wrapper::new();
        assert!(w.wrap("", 72, "", "").is_empty());
    }
}
