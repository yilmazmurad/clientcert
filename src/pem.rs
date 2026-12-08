//! PEM ([RFC 7468]) helpers for `CERTIFICATE` blocks.
//!
//! Many proxies (nginx `$ssl_client_cert`, HAProxy, Envoy) hand out the client
//! certificate as PEM; RFC 9440 wants DER inside a Byte Sequence.
//!
//! [RFC 7468]: https://www.rfc-editor.org/rfc/rfc7468

use crate::base64;
use std::fmt;

const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

/// Error returned by [`parse_certificates`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PemError {
    /// A `BEGIN CERTIFICATE` line had no matching `END CERTIFICATE` line.
    Unterminated,
    /// The body of the block at this index (0-based) was not valid base64.
    InvalidBase64(usize),
}

impl fmt::Display for PemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unterminated => f.write_str("unterminated PEM CERTIFICATE block"),
            Self::InvalidBase64(i) => write!(f, "invalid base64 in PEM block #{i}"),
        }
    }
}

impl std::error::Error for PemError {}

/// Extract every `CERTIFICATE` block (as DER) from PEM text, in order.
/// Text outside the blocks (comments, other block types) is ignored.
pub fn parse_certificates(pem: &str) -> Result<Vec<Vec<u8>>, PemError> {
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let end = after.find(END).ok_or(PemError::Unterminated)?;
        let body: Vec<u8> = after[..end]
            .bytes()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        out.push(base64::decode(&body).ok_or(PemError::InvalidBase64(out.len()))?);
        rest = &after[end + END.len()..];
    }
    Ok(out)
}

/// Encode DER bytes as a PEM `CERTIFICATE` block with 64-column lines.
pub fn encode_certificate(der: &[u8]) -> String {
    let b64 = base64::encode(der);
    let mut out = String::with_capacity(b64.len() + b64.len() / 64 + 60);
    out.push_str(BEGIN);
    out.push('\n');
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ascii"));
        out.push('\n');
    }
    out.push_str(END);
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_line_width() {
        let der: Vec<u8> = (0..200u8).collect();
        let pem = encode_certificate(&der);
        assert!(pem.lines().all(|l| l.len() <= 64));
        assert_eq!(parse_certificates(&pem).unwrap(), vec![der]);
    }

    #[test]
    fn multiple_blocks_and_noise() {
        let pem = format!(
            "subject=CN=leaf\n{}junk\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n{}",
            encode_certificate(b"leaf"),
            encode_certificate(b"ca")
        );
        assert_eq!(
            parse_certificates(&pem).unwrap(),
            vec![b"leaf".to_vec(), b"ca".to_vec()]
        );
        assert_eq!(
            parse_certificates("nothing here").unwrap(),
            Vec::<Vec<u8>>::new()
        );
    }

    #[test]
    fn crlf_and_errors() {
        let pem = encode_certificate(b"hello world").replace('\n', "\r\n");
        assert_eq!(
            parse_certificates(&pem).unwrap(),
            vec![b"hello world".to_vec()]
        );
        assert_eq!(
            parse_certificates("-----BEGIN CERTIFICATE-----\nAAAA\n"),
            Err(PemError::Unterminated)
        );
        assert_eq!(
            parse_certificates("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----"),
            Err(PemError::InvalidBase64(0))
        );
        assert!(PemError::InvalidBase64(2).to_string().contains("#2"));
    }
}
