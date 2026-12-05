//! A tiny JSON writer. Output matches Python `json.dumps(..., indent=2)` with the
//! default `ensure_ascii=True`: each character outside printable ASCII becomes `\uXXXX`.

/// Value is the small JSON model that the reports need.
pub enum Value {
    Str(String),
    Int(i64),
    List(Vec<Value>),
    /// Keys keep their order.
    Object(Vec<(String, Value)>),
}

/// Quote a string as a JSON string literal.
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            _ => {
                // Characters above U+FFFF become a surrogate pair, as in Python.
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units).iter() {
                    out.push_str(&format!("\\u{:04x}", unit));
                }
            }
        }
    }
    out.push('"');
    out
}

/// Write a value with an indent of 2 spaces, like Python `json.dumps(v, indent=2)`.
pub fn to_string(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, 0, &mut out);
    out
}

fn write_value(value: &Value, level: usize, out: &mut String) {
    match value {
        Value::Str(s) => out.push_str(&quote(s)),
        Value::Int(n) => out.push_str(&n.to_string()),
        Value::List(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            for (i, item) in items.iter().enumerate() {
                out.push_str(&"  ".repeat(level + 1));
                write_value(item, level + 1, out);
                if i + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&"  ".repeat(level));
            out.push(']');
        }
        Value::Object(fields) => {
            if fields.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            for (i, (key, item)) in fields.iter().enumerate() {
                out.push_str(&"  ".repeat(level + 1));
                out.push_str(&quote(key));
                out.push_str(": ");
                write_value(item, level + 1, out);
                if i + 1 < fields.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&"  ".repeat(level));
            out.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_escapes_like_python() {
        assert_eq!(quote("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
        assert_eq!(quote("Don\u{2019}t"), "\"Don\\u2019t\"");
        assert_eq!(quote("\u{1F600}"), "\"\\ud83d\\ude00\"");
        assert_eq!(quote("\u{7f}"), "\"\\u007f\"");
    }

    #[test]
    fn empty_list_is_compact() {
        let v = Value::Object(vec![("findings".to_string(), Value::List(Vec::new()))]);
        assert_eq!(to_string(&v), "{\n  \"findings\": []\n}");
    }
}
