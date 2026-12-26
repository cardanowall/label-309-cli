//! Text that did not originate in this binary, made safe to show a person.
//!
//! Record fields, gateway answers, certificate and leaves-list files, audit
//! trail URLs, file names and server error text are all written by someone
//! else. Printed raw, such a string can move the cursor, recolour the screen,
//! reorder what the reader sees (bidirectional controls) or fake extra output
//! lines. [`Foreign`] is the one wrapper that carries such a string to a human
//! stream: its `Display` writes every dangerous code point as a visible
//! `\u{hex}` escape, so the reader sees that something odd was there and the
//! terminal never interprets it.
//!
//! Renderers take [`Foreign`] for data of this kind, so the type system shows
//! where foreign text enters a line.

use std::borrow::Cow;
use std::fmt::{self, Write};
use std::path::Path;

/// Whether `c` must never reach a terminal unescaped.
///
/// The set covers the C0 and C1 control blocks (which hold ESC and the 8-bit
/// CSI), DEL, the bidirectional controls and isolates, the zero-width and
/// invisible formatting characters, the line and paragraph separators, the
/// byte-order mark and the tag block.
#[must_use]
pub fn is_unsafe_for_display(c: char) -> bool {
    matches!(
        u32::from(c),
        0x0000..=0x001F
            | 0x007F..=0x009F
            | 0x061C
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x206F
            | 0xFEFF
            | 0xE0000..=0xE007F
    )
}

/// A string from outside the binary, displayed with every dangerous code point
/// escaped as `\u{hex}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Foreign<'a>(Cow<'a, str>);

impl<'a> Foreign<'a> {
    /// Wrap foreign text.
    #[must_use]
    pub fn new(text: impl Into<Cow<'a, str>>) -> Self {
        Self(text.into())
    }

    /// Wrap a path. A path that is not valid UTF-8 is shown with the
    /// replacement character in place of the undecodable bytes.
    #[must_use]
    pub fn path(path: &'a Path) -> Self {
        Self(path.to_string_lossy())
    }

    /// Wrap the `Display` text of a value whose message can quote foreign
    /// input, such as a parser or transport error.
    #[must_use]
    pub fn display(value: &dyn fmt::Display) -> Foreign<'static> {
        Foreign(Cow::Owned(value.to_string()))
    }

    /// The wrapped text, unescaped. For comparisons and machine output only.
    #[must_use]
    pub fn raw(&self) -> &str {
        &self.0
    }
}

impl<'a> From<&'a str> for Foreign<'a> {
    fn from(text: &'a str) -> Self {
        Self(Cow::Borrowed(text))
    }
}

impl<'a> From<&'a String> for Foreign<'a> {
    fn from(text: &'a String) -> Self {
        Self(Cow::Borrowed(text.as_str()))
    }
}

impl From<String> for Foreign<'static> {
    fn from(text: String) -> Self {
        Self(Cow::Owned(text))
    }
}

impl fmt::Display for Foreign<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_escaped(f, &self.0, |_| false)
    }
}

/// Write `text` with every unsafe code point escaped, except those `keep`
/// lets through.
fn write_escaped(out: &mut dyn Write, text: &str, keep: impl Fn(char) -> bool) -> fmt::Result {
    for c in text.chars() {
        if is_unsafe_for_display(c) && !keep(c) {
            write!(out, "\\u{{{:x}}}", u32::from(c))?;
        } else {
            out.write_char(c)?;
        }
    }
    Ok(())
}

/// Escape a finished block of human text on its way to a terminal.
///
/// A line the binary composed may hold line breaks and tabs of its own, so
/// those two pass through. Everything else in the unsafe set is escaped. This
/// is the last check before a human stream; foreign fragments are expected to
/// have gone through [`Foreign`] already, which also escapes their line breaks.
#[must_use]
pub fn sanitize_human_text(text: &str) -> Cow<'_, str> {
    let keep = |c: char| c == '\n' || c == '\t';
    if !text.chars().any(|c| is_unsafe_for_display(c) && !keep(c)) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    // Writing to a String cannot fail.
    let _ = write_escaped(&mut out, text, keep);
    Cow::Owned(out)
}

/// Rewrite serialized JSON so no unsafe code point appears raw.
///
/// The serializer already escapes U+0000 to U+001F. The remaining members of
/// the unsafe set can only occur inside string literals, where a `\uXXXX`
/// escape decodes to the same string, so the document keeps its meaning while
/// a terminal that shows it stays in control of itself.
#[must_use]
pub fn sanitize_json_text(json: &str) -> Cow<'_, str> {
    let needs = |c: char| u32::from(c) >= 0x7F && is_unsafe_for_display(c);
    if !json.chars().any(needs) {
        return Cow::Borrowed(json);
    }
    let mut out = String::with_capacity(json.len() + 16);
    for c in json.chars() {
        if needs(c) {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_listed_range_is_escaped_and_ordinary_text_is_not() {
        for unsafe_char in [
            '\u{0}',
            '\u{1b}',
            '\n',
            '\t',
            '\u{7f}',
            '\u{9b}',
            '\u{61c}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{202e}',
            '\u{2060}',
            '\u{206f}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            let text = format!("a{unsafe_char}b");
            let shown = Foreign::from(&text).to_string();
            assert_eq!(
                shown,
                format!("a\\u{{{:x}}}b", u32::from(unsafe_char)),
                "U+{:04X} must be escaped",
                u32::from(unsafe_char)
            );
        }
        for ordinary in ["plain", "naïve café", "日本語", "ar://abc_DEF-123", "a b"] {
            assert_eq!(Foreign::from(ordinary).to_string(), ordinary);
        }
    }

    #[test]
    fn composed_text_keeps_its_own_line_breaks_but_nothing_else() {
        let composed = "line one\n\tindented\u{1b}[31m red\u{202e}";
        assert_eq!(
            sanitize_human_text(composed),
            "line one\n\tindented\\u{1b}[31m red\\u{202e}"
        );
        assert!(matches!(sanitize_human_text("clean\n"), Cow::Borrowed(_)));
    }

    #[test]
    fn sanitized_json_decodes_to_the_same_value() {
        let value = serde_json::json!({
            "uri": "ipfs://x\u{9b}31m\u{202e}\u{e0041}",
            "plain": "ok",
        });
        let text = serde_json::to_string(&value).unwrap();
        let safe = sanitize_json_text(&text);
        assert!(!safe.chars().any(|c| u32::from(c) >= 0x7F));
        let back: serde_json::Value = serde_json::from_str(&safe).unwrap();
        assert_eq!(back, value);
    }
}
