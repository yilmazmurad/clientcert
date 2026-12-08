//! The subset of HTTP Structured Fields ([RFC 9651]) needed by RFC 9440:
//! a single Byte Sequence item and a List of Byte Sequences.
//!
//! Parameters attached to items are syntactically validated and ignored,
//! because RFC 9440 defines none. Inner lists and non-binary items are
//! rejected.
//!
//! [RFC 9651]: https://www.rfc-editor.org/rfc/rfc9651

use crate::base64;
use std::fmt;

/// Why a Structured Field value could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SfError {
    /// The field value was empty (an Item must not be empty).
    Empty,
    /// Expected a Byte Sequence (`:base64:`) at the given byte offset.
    ExpectedByteSequence(usize),
    /// A Byte Sequence was not terminated by `:`.
    UnterminatedByteSequence(usize),
    /// The content of a Byte Sequence was not valid base64.
    InvalidBase64(usize),
    /// A parameter was malformed.
    InvalidParameter(usize),
    /// Inner lists are not allowed in `Client-Cert-Chain`.
    InnerList(usize),
    /// Unexpected trailing characters, or a missing/trailing comma.
    UnexpectedChar(usize),
}

impl fmt::Display for SfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty structured field value"),
            Self::ExpectedByteSequence(p) => write!(f, "expected byte sequence at offset {p}"),
            Self::UnterminatedByteSequence(p) => {
                write!(f, "unterminated byte sequence starting at offset {p}")
            }
            Self::InvalidBase64(p) => write!(f, "invalid base64 in byte sequence at offset {p}"),
            Self::InvalidParameter(p) => write!(f, "invalid parameter at offset {p}"),
            Self::InnerList(p) => write!(f, "inner list not allowed at offset {p}"),
            Self::UnexpectedChar(p) => write!(f, "unexpected character at offset {p}"),
        }
    }
}

impl std::error::Error for SfError {}

struct Parser<'a> {
    s: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn skip_sp(&mut self) {
        while self.peek() == Some(b' ') {
            self.pos += 1;
        }
    }

    fn skip_ows(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn eof(&self) -> bool {
        self.pos >= self.s.len()
    }

    fn byte_sequence(&mut self) -> Result<Vec<u8>, SfError> {
        let start = self.pos;
        match self.peek() {
            Some(b':') => {}
            Some(b'(') => return Err(SfError::InnerList(start)),
            _ => return Err(SfError::ExpectedByteSequence(start)),
        }
        self.pos += 1;
        let rest = &self.s[self.pos..];
        let end = rest
            .iter()
            .position(|&c| c == b':')
            .ok_or(SfError::UnterminatedByteSequence(start))?;
        let decoded = base64::decode(&rest[..end]).ok_or(SfError::InvalidBase64(self.pos))?;
        self.pos += end + 1;
        Ok(decoded)
    }

    /// Validate and discard `;key[=bare-item]` parameters.
    fn parameters(&mut self) -> Result<(), SfError> {
        while self.peek() == Some(b';') {
            self.pos += 1;
            self.skip_sp();
            let at = self.pos;
            match self.peek() {
                Some(c) if c.is_ascii_lowercase() || c == b'*' => self.pos += 1,
                _ => return Err(SfError::InvalidParameter(at)),
            }
            while matches!(self.peek(), Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-.*".contains(&c))
            {
                self.pos += 1;
            }
            if self.peek() == Some(b'=') {
                self.pos += 1;
                self.bare_item()
                    .map_err(|_| SfError::InvalidParameter(at))?;
            }
        }
        Ok(())
    }

    /// Skip any bare item (integer, decimal, string, token, byte sequence,
    /// boolean, date, display string).
    fn bare_item(&mut self) -> Result<(), SfError> {
        let at = self.pos;
        let bad = SfError::InvalidParameter(at);
        match self.peek().ok_or(bad.clone())? {
            b'-' | b'0'..=b'9' => {
                if self.peek() == Some(b'-') {
                    self.pos += 1;
                }
                self.number(at)
            }
            b'"' => self.string(at),
            b':' => self.byte_sequence().map(drop),
            b'?' => {
                self.pos += 1;
                match self.peek() {
                    Some(b'0' | b'1') => {
                        self.pos += 1;
                        Ok(())
                    }
                    _ => Err(bad),
                }
            }
            b'@' => {
                self.pos += 1;
                if self.peek() == Some(b'-') {
                    self.pos += 1;
                }
                self.number(at)
            }
            b'%' => {
                self.pos += 1;
                self.string(at)
            }
            c if c.is_ascii_alphabetic() || c == b'*' => {
                self.pos += 1;
                while matches!(self.peek(), Some(c) if is_tchar(c) || c == b':' || c == b'/') {
                    self.pos += 1;
                }
                Ok(())
            }
            _ => Err(bad),
        }
    }

    fn number(&mut self, at: usize) -> Result<(), SfError> {
        let digits_start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(SfError::InvalidParameter(at));
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let frac = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac {
                return Err(SfError::InvalidParameter(at));
            }
        }
        Ok(())
    }

    fn string(&mut self, at: usize) -> Result<(), SfError> {
        if self.peek() != Some(b'"') {
            return Err(SfError::InvalidParameter(at));
        }
        self.pos += 1;
        loop {
            match self.peek() {
                None => return Err(SfError::InvalidParameter(at)),
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(());
                }
                Some(b'\\') => {
                    self.pos += 1;
                    match self.peek() {
                        Some(b'"' | b'\\') => self.pos += 1,
                        _ => return Err(SfError::InvalidParameter(at)),
                    }
                }
                Some(0x20..=0x7e) => self.pos += 1,
                Some(_) => return Err(SfError::InvalidParameter(at)),
            }
        }
    }
}

fn is_tchar(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

/// Parse a Structured Field Item that must be a Byte Sequence (`Client-Cert`).
///
/// ```
/// assert_eq!(clientcert::sf::parse_byte_sequence(":aGVsbG8=:").unwrap(), b"hello");
/// ```
pub fn parse_byte_sequence(value: &str) -> Result<Vec<u8>, SfError> {
    let mut p = Parser {
        s: value.as_bytes(),
        pos: 0,
    };
    p.skip_sp();
    if p.eof() {
        return Err(SfError::Empty);
    }
    let bytes = p.byte_sequence()?;
    p.parameters()?;
    p.skip_sp();
    if !p.eof() {
        return Err(SfError::UnexpectedChar(p.pos));
    }
    Ok(bytes)
}

/// Parse a Structured Field List whose members are all Byte Sequences
/// (`Client-Cert-Chain`). An empty value yields an empty list.
///
/// ```
/// let list = clientcert::sf::parse_byte_sequence_list(":YQ==:, :Yg==:").unwrap();
/// assert_eq!(list, vec![b"a".to_vec(), b"b".to_vec()]);
/// ```
pub fn parse_byte_sequence_list(value: &str) -> Result<Vec<Vec<u8>>, SfError> {
    let mut p = Parser {
        s: value.as_bytes(),
        pos: 0,
    };
    let mut out = Vec::new();
    p.skip_sp();
    while !p.eof() {
        out.push(p.byte_sequence()?);
        p.parameters()?;
        p.skip_ows();
        if p.eof() {
            break;
        }
        if p.peek() != Some(b',') {
            return Err(SfError::UnexpectedChar(p.pos));
        }
        p.pos += 1;
        p.skip_ows();
        if p.eof() {
            return Err(SfError::UnexpectedChar(p.pos));
        }
    }
    Ok(out)
}

/// Serialize bytes as a Byte Sequence item: `:base64:`.
pub fn serialize_byte_sequence(bytes: &[u8]) -> String {
    format!(":{}:", base64::encode(bytes))
}

/// Serialize a List of Byte Sequences, separated by `", "`.
pub fn serialize_byte_sequence_list<I, B>(items: I) -> String
where
    I: IntoIterator<Item = B>,
    B: AsRef<[u8]>,
{
    items
        .into_iter()
        .map(|b| serialize_byte_sequence(b.as_ref()))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item_basic_and_whitespace() {
        assert_eq!(parse_byte_sequence(":aGVsbG8=:").unwrap(), b"hello");
        assert_eq!(parse_byte_sequence("  :aGVsbG8=:  ").unwrap(), b"hello");
        assert_eq!(parse_byte_sequence("::").unwrap(), b"");
        assert_eq!(parse_byte_sequence(":aGVsbG8:").unwrap(), b"hello");
    }

    #[test]
    fn item_errors() {
        assert_eq!(parse_byte_sequence(""), Err(SfError::Empty));
        assert_eq!(parse_byte_sequence("   "), Err(SfError::Empty));
        assert_eq!(
            parse_byte_sequence("aGVsbG8="),
            Err(SfError::ExpectedByteSequence(0))
        );
        assert_eq!(
            parse_byte_sequence(":aGVsbG8="),
            Err(SfError::UnterminatedByteSequence(0))
        );
        assert_eq!(
            parse_byte_sequence(":a$b=:"),
            Err(SfError::InvalidBase64(1))
        );
        assert!(matches!(
            parse_byte_sequence(":YQ==:, :Yg==:"),
            Err(SfError::UnexpectedChar(_))
        ));
        assert!(matches!(
            parse_byte_sequence(":YQ==: x"),
            Err(SfError::UnexpectedChar(_))
        ));
        assert!(matches!(
            parse_byte_sequence("\t:YQ==:"),
            Err(SfError::ExpectedByteSequence(0))
        ));
    }

    #[test]
    fn parameters_are_skipped() {
        for v in [
            ":YQ==:;a",
            ":YQ==:;a=1;b=-2.5",
            ":YQ==:; foo=\"x \\\"y\\\" z\"",
            ":YQ==:;t=tok/en:x;b=?0;c=?1",
            ":YQ==:;bin=:Yg==:",
            ":YQ==:;d=@1659578233;s=%\"f%c3%bc\"",
            ":YQ==:;*k=*",
        ] {
            assert_eq!(parse_byte_sequence(v).unwrap(), b"a", "{v}");
        }
    }

    #[test]
    fn bad_parameters() {
        for v in [
            ":YQ==:;",
            ":YQ==:;A=1",
            ":YQ==:;a=",
            ":YQ==:;a=\"unterminated",
            ":YQ==:;a=?2",
            ":YQ==:;a=1.",
            ":YQ==:;a=-",
            ":YQ==:;a=\"bad\\x\"",
            ":YQ==:;a=(1)",
        ] {
            assert!(
                matches!(parse_byte_sequence(v), Err(SfError::InvalidParameter(_))),
                "{v}"
            );
        }
    }

    #[test]
    fn list_basic() {
        assert_eq!(parse_byte_sequence_list("").unwrap(), Vec::<Vec<u8>>::new());
        assert_eq!(
            parse_byte_sequence_list("  ").unwrap(),
            Vec::<Vec<u8>>::new()
        );
        assert_eq!(
            parse_byte_sequence_list(":YQ==:,:Yg==:,\t:Yw==:;p=1 ").unwrap(),
            vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]
        );
    }

    #[test]
    fn list_errors() {
        assert!(matches!(
            parse_byte_sequence_list(":YQ==:,"),
            Err(SfError::UnexpectedChar(_))
        ));
        assert!(matches!(
            parse_byte_sequence_list(":YQ==: :Yg==:"),
            Err(SfError::UnexpectedChar(_))
        ));
        assert!(matches!(
            parse_byte_sequence_list(",:YQ==:"),
            Err(SfError::ExpectedByteSequence(0))
        ));
        assert!(matches!(
            parse_byte_sequence_list(":YQ==:, (:Yg==:)"),
            Err(SfError::InnerList(8))
        ));
        assert!(matches!(
            parse_byte_sequence_list(":YQ==:, 42"),
            Err(SfError::ExpectedByteSequence(8))
        ));
    }

    #[test]
    fn serialize_round_trip() {
        let items = vec![b"one".to_vec(), Vec::new(), vec![0, 255, 7]];
        let s = serialize_byte_sequence_list(&items);
        assert_eq!(s, ":b25l:, ::, :AP8H:");
        assert_eq!(parse_byte_sequence_list(&s).unwrap(), items);
        assert_eq!(serialize_byte_sequence(b"hello"), ":aGVsbG8=:");
        assert_eq!(serialize_byte_sequence_list(Vec::<Vec<u8>>::new()), "");
    }

    #[test]
    fn error_display() {
        assert_eq!(SfError::Empty.to_string(), "empty structured field value");
        assert!(SfError::InnerList(3).to_string().contains("offset 3"));
    }
}
