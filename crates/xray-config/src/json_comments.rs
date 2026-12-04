//! Comment stripping in front of the JSON decoder, ported from Xray-core
//! v26.11.9's `infra/conf/json/reader.go`, which `DecodeJSONConfig`
//! (`infra/conf/serial/loader.go`) runs over every local configuration.
//!
//! `//` and `#` start a comment that runs to the end of the line, `/* */`
//! encloses one. Double- and single-quoted strings, and a backslash outside a
//! string with the byte after it, pass through untouched. A comment's
//! newlines are kept, so line numbers in decoder errors stay those of the
//! input. A document that is valid strict JSON comes out unchanged and is
//! not copied.
//!
//! One deliberate difference: after a `/` that starts no comment, upstream
//! stays in its slash state and prefixes every later byte with another `/`.
//! Here the `/` and the byte after it are written and reading goes on as
//! content. A lone `/` outside a string is invalid JSON either way, so both
//! reject the same documents.

use std::borrow::Cow;

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Content,
    Escape,
    DoubleQuote,
    DoubleQuoteEscape,
    SingleQuote,
    SingleQuoteEscape,
    Comment,
    Slash,
    MultilineComment,
    MultilineCommentStar,
}

/// The output is always a subsequence of the input, so until the first byte
/// is dropped it is the input's prefix and needs no buffer of its own.
struct Output<'a> {
    raw: &'a [u8],
    written: usize,
    owned: Option<Vec<u8>>,
}

impl Output<'_> {
    fn push(&mut self, byte: u8) {
        match &mut self.owned {
            Some(owned) => owned.push(byte),
            None => {
                debug_assert_eq!(self.raw[self.written], byte);
                self.written += 1;
            }
        }
    }

    /// Called before the first byte that is not written.
    fn diverge(&mut self) {
        if self.owned.is_none() {
            let mut owned = Vec::with_capacity(self.raw.len());
            owned.extend_from_slice(&self.raw[..self.written]);
            self.owned = Some(owned);
        }
    }
}

/// Removes `//`, `#` and `/* */` comments outside strings from `raw` in one
/// pass, as Xray-core's configuration reader does, keeping their newlines.
/// Valid strict JSON is returned borrowed and unchanged. The configuration
/// parsers call this themselves; it is public for callers that inspect a
/// document before handing it to them.
pub fn strip(raw: &str) -> Cow<'_, str> {
    let mut output = Output {
        raw: raw.as_bytes(),
        written: 0,
        owned: None,
    };
    let mut state = State::Content;
    for &byte in raw.as_bytes() {
        state = match state {
            State::Content => match byte {
                b'"' => {
                    output.push(byte);
                    State::DoubleQuote
                }
                b'\'' => {
                    output.push(byte);
                    State::SingleQuote
                }
                b'\\' => State::Escape,
                b'#' => {
                    output.diverge();
                    State::Comment
                }
                b'/' => State::Slash,
                _ => {
                    output.push(byte);
                    State::Content
                }
            },
            State::Escape => {
                output.push(b'\\');
                output.push(byte);
                State::Content
            }
            State::DoubleQuote => match byte {
                b'"' => {
                    output.push(byte);
                    State::Content
                }
                b'\\' => State::DoubleQuoteEscape,
                _ => {
                    output.push(byte);
                    State::DoubleQuote
                }
            },
            State::DoubleQuoteEscape => {
                output.push(b'\\');
                output.push(byte);
                State::DoubleQuote
            }
            State::SingleQuote => match byte {
                b'\'' => {
                    output.push(byte);
                    State::Content
                }
                b'\\' => State::SingleQuoteEscape,
                _ => {
                    output.push(byte);
                    State::SingleQuote
                }
            },
            State::SingleQuoteEscape => {
                output.push(b'\\');
                output.push(byte);
                State::SingleQuote
            }
            State::Comment => {
                if byte == b'\n' {
                    output.push(byte);
                    State::Content
                } else {
                    State::Comment
                }
            }
            State::Slash => match byte {
                b'/' => {
                    output.diverge();
                    State::Comment
                }
                b'*' => {
                    output.diverge();
                    State::MultilineComment
                }
                _ => {
                    output.push(b'/');
                    output.push(byte);
                    State::Content
                }
            },
            State::MultilineComment => match byte {
                b'*' => State::MultilineCommentStar,
                b'\n' => {
                    output.push(byte);
                    State::MultilineComment
                }
                _ => State::MultilineComment,
            },
            State::MultilineCommentStar => match byte {
                b'/' => State::Content,
                b'*' => State::MultilineCommentStar,
                b'\n' => {
                    output.push(byte);
                    State::MultilineComment
                }
                _ => State::MultilineComment,
            },
        };
    }
    // As upstream, a pending `/` or backslash at the end is dropped, and so is
    // an unterminated comment.
    if matches!(
        state,
        State::Escape | State::DoubleQuoteEscape | State::SingleQuoteEscape | State::Slash
    ) {
        output.diverge();
    }
    match output.owned {
        None => Cow::Borrowed(raw),
        // Every dropped run starts and ends at an ASCII byte, so no UTF-8
        // sequence is cut and the conversion cannot fail.
        Some(owned) => Cow::Owned(
            String::from_utf8(owned)
                .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned()),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::strip;
    use std::borrow::Cow;

    /// Produced by Xray-core v26.11.9's own reader (`infra/conf/json`,
    /// commit 676eaf66) over each input, read to the end with `io.ReadAll`.
    const UPSTREAM: &[(&str, &str)] = &[
        ("{\"a\": 1}", "{\"a\": 1}"),
        ("{\"a\": 1} // trailing", "{\"a\": 1} "),
        ("{\"a\": 1} # trailing", "{\"a\": 1} "),
        ("{\"a\": 1 /* block */}", "{\"a\": 1 }"),
        ("{\"a\": 1 /* unterminated", "{\"a\": 1 "),
        ("{\"a\": 1} /* unterminated\nline2", "{\"a\": 1} \n"),
        (
            "{\r\n  \"a\": 1, // c\r\n  \"b\": 2\r\n}",
            "{\r\n  \"a\": 1, \n  \"b\": 2\r\n}",
        ),
        (
            "{\"a\": \"x\\\"y // not a comment\"}",
            "{\"a\": \"x\\\"y // not a comment\"}",
        ),
        (
            "{\"a\": \"x\\\\\"} // after escaped backslash",
            "{\"a\": \"x\\\\\"} ",
        ),
        ("{\"a\": 1 # comment after a value\n}", "{\"a\": 1 \n}"),
        (
            "{\"a\": \"# not // a /* comment */\"}",
            "{\"a\": \"# not // a /* comment */\"}",
        ),
        ("{'a': '# kept // too'}", "{'a': '# kept // too'}"),
        ("{\"a\": 1}/", "{\"a\": 1}"),
        ("{\"a\": 1}\\", "{\"a\": 1}"),
        ("{\"a\": \"x\\", "{\"a\": \"x"),
        (
            "{\"a\": 1 /* multi\nline\ncomment */, \"b\": 2}",
            "{\"a\": 1 \n\n, \"b\": 2}",
        ),
        ("{\"a\": 1 /** star **/}", "{\"a\": 1 }"),
        ("{\"a\": 1 /* a*b */}", "{\"a\": 1 }"),
        ("{\"a\": 1 /*/ still in comment */}", "{\"a\": 1 }"),
        ("// only a comment", ""),
        ("# hash at EOF", ""),
        (
            "{\"a\": \"\u{e9}\u{4e2d}\"} // \u{e9} comment \u{4e2d}",
            "{\"a\": \"\u{e9}\u{4e2d}\"} ",
        ),
        ("{\"a\": 1}\n#", "{\"a\": 1}\n"),
        (
            "{\"url\": \"http://example.com/a\"}",
            "{\"url\": \"http://example.com/a\"}",
        ),
        ("{\"a\": 1 /* c */ /* d */ }", "{\"a\": 1   }"),
        ("{\"a\": 1}//\n", "{\"a\": 1}\n"),
        ("\\\"#", "\\\""),
        ("\"a\\u0022#b\"", "\"a\\u0022#b\""),
    ];

    #[test]
    fn matches_xray_core_reader() {
        for (input, expected) in UPSTREAM {
            assert_eq!(strip(input), *expected, "{input:?}");
        }
    }

    /// Upstream prefixes every byte after a lone `/` with another `/`
    /// (`{"a": /x}` gives `{"a": /x/}`); here it does not, and the JSON
    /// decoder rejects both.
    #[test]
    fn a_lone_slash_is_rejected_as_upstream_rejects_it() {
        for (input, upstream) in [
            ("{\"a\": /x}", "{\"a\": /x/}"),
            ("{\"a\": 1}/#x\n", "{\"a\": 1}/#/x/\n"),
        ] {
            let stripped = strip(input);
            assert!(serde_json::from_str::<serde_json::Value>(&stripped).is_err());
            assert!(serde_json::from_str::<serde_json::Value>(upstream).is_err());
        }
        assert_eq!(strip("{\"a\": /x}"), "{\"a\": /x}");
    }

    #[test]
    fn strict_json_is_borrowed_unchanged() {
        let raw = r##"{"a": "# // /* */ \" \\", "b": [1, 2.5e3, null], "c": "x'y"}"##;
        assert!(matches!(strip(raw), Cow::Borrowed(text) if text == raw));
    }

    #[test]
    fn keeps_newlines_so_error_lines_stay_those_of_the_input() {
        let raw = "{\n  /* one\n two */\n  \"a\": 1, # c\n  \"b\": ,\n}";
        let error = serde_json::from_str::<serde_json::Value>(&strip(raw)).unwrap_err();
        assert_eq!(error.line(), 5);
    }
}
