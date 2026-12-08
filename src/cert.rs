use crate::pem::{self, PemError};
use crate::sf::{self, SfError};
use http::header::{HeaderMap, HeaderName, HeaderValue};
use std::fmt;

/// The `Client-Cert` header name (RFC 9440 §2.2).
pub const CLIENT_CERT: HeaderName = HeaderName::from_static("client-cert");
/// The `Client-Cert-Chain` header name (RFC 9440 §2.3).
pub const CLIENT_CERT_CHAIN: HeaderName = HeaderName::from_static("client-cert-chain");

/// Errors produced while reading RFC 9440 fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// `Client-Cert` is a singleton field but occurred more than once.
    MultipleClientCert,
    /// A field value contained bytes that are not visible ASCII.
    NotAscii(HeaderName),
    /// `Client-Cert` was not a valid Byte Sequence.
    InvalidClientCert(SfError),
    /// `Client-Cert-Chain` was not a valid List of Byte Sequences.
    InvalidClientCertChain(SfError),
    /// `Client-Cert` carried an empty Byte Sequence.
    EmptyCertificate,
    /// PEM input could not be parsed.
    Pem(PemError),
    /// PEM input contained no `CERTIFICATE` block.
    NoCertificate,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MultipleClientCert => f.write_str("Client-Cert must occur at most once"),
            Self::NotAscii(name) => write!(f, "{name} contains non-ASCII bytes"),
            Self::InvalidClientCert(e) => write!(f, "invalid Client-Cert: {e}"),
            Self::InvalidClientCertChain(e) => write!(f, "invalid Client-Cert-Chain: {e}"),
            Self::EmptyCertificate => f.write_str("Client-Cert is empty"),
            Self::Pem(e) => write!(f, "invalid PEM: {e}"),
            Self::NoCertificate => f.write_str("no CERTIFICATE block found in PEM"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidClientCert(e) | Self::InvalidClientCertChain(e) => Some(e),
            Self::Pem(e) => Some(e),
            _ => None,
        }
    }
}

/// A client certificate as conveyed by RFC 9440: the end-entity certificate
/// plus an optional validation chain, all DER-encoded.
///
/// When produced by [`ClientCertLayer`](crate::ClientCertLayer) it is stored
/// in the request extensions, so axum handlers can take
/// `Option<Extension<ClientCert>>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClientCert {
    leaf: Vec<u8>,
    chain: Vec<Vec<u8>>,
}

impl ClientCert {
    /// Create from the DER-encoded end-entity certificate.
    pub fn new(leaf_der: impl Into<Vec<u8>>) -> Self {
        Self {
            leaf: leaf_der.into(),
            chain: Vec::new(),
        }
    }

    /// Attach the validation chain (DER, in TLS order, without the leaf).
    #[must_use]
    pub fn with_chain<I, B>(mut self, chain: I) -> Self
    where
        I: IntoIterator<Item = B>,
        B: Into<Vec<u8>>,
    {
        self.chain = chain.into_iter().map(Into::into).collect();
        self
    }

    /// Build from PEM text: the first `CERTIFICATE` block is the leaf, any
    /// following blocks become the chain (the usual "leaf first" bundle).
    pub fn from_pem(pem_text: &str) -> Result<Self, Error> {
        let mut certs = pem::parse_certificates(pem_text).map_err(Error::Pem)?;
        if certs.is_empty() {
            return Err(Error::NoCertificate);
        }
        let leaf = certs.remove(0);
        Ok(Self { leaf, chain: certs })
    }

    /// DER bytes of the end-entity certificate.
    pub fn leaf_der(&self) -> &[u8] {
        &self.leaf
    }

    /// DER bytes of the chain certificates (may be empty).
    pub fn chain_der(&self) -> &[Vec<u8>] {
        &self.chain
    }

    /// Consume into `(leaf, chain)`.
    pub fn into_parts(self) -> (Vec<u8>, Vec<Vec<u8>>) {
        (self.leaf, self.chain)
    }

    /// The leaf certificate as a PEM block.
    pub fn leaf_pem(&self) -> String {
        pem::encode_certificate(&self.leaf)
    }

    /// Leaf followed by the chain, as concatenated PEM blocks.
    pub fn to_pem_bundle(&self) -> String {
        std::iter::once(&self.leaf)
            .chain(&self.chain)
            .map(|c| pem::encode_certificate(c))
            .collect()
    }

    /// Read RFC 9440 fields from request headers.
    ///
    /// * `Ok(None)` — no `Client-Cert` field. Per §2.3, a `Client-Cert-Chain`
    ///   without `Client-Cert` is ignored.
    /// * `Err(_)` — the fields are present but malformed (including a
    ///   repeated `Client-Cert`, which is a singleton).
    ///
    /// Multiple `Client-Cert-Chain` field lines are combined in order.
    pub fn from_headers(headers: &HeaderMap) -> Result<Option<Self>, Error> {
        let mut values = headers.get_all(&CLIENT_CERT).iter();
        let Some(first) = values.next() else {
            return Ok(None);
        };
        if values.next().is_some() {
            return Err(Error::MultipleClientCert);
        }
        let text = first.to_str().map_err(|_| Error::NotAscii(CLIENT_CERT))?;
        let leaf = sf::parse_byte_sequence(text).map_err(Error::InvalidClientCert)?;
        if leaf.is_empty() {
            return Err(Error::EmptyCertificate);
        }

        let mut chain = Vec::new();
        for value in headers.get_all(&CLIENT_CERT_CHAIN) {
            let text = value
                .to_str()
                .map_err(|_| Error::NotAscii(CLIENT_CERT_CHAIN))?;
            chain
                .extend(sf::parse_byte_sequence_list(text).map_err(Error::InvalidClientCertChain)?);
        }
        Ok(Some(Self { leaf, chain }))
    }

    /// The `Client-Cert` header value.
    pub fn client_cert_value(&self) -> HeaderValue {
        HeaderValue::from_str(&sf::serialize_byte_sequence(&self.leaf))
            .expect("byte sequence is a valid header value")
    }

    /// The `Client-Cert-Chain` header value, or `None` if the chain is empty.
    pub fn client_cert_chain_value(&self) -> Option<HeaderValue> {
        if self.chain.is_empty() {
            return None;
        }
        Some(
            HeaderValue::from_str(&sf::serialize_byte_sequence_list(&self.chain))
                .expect("byte sequence list is a valid header value"),
        )
    }

    /// Proxy side (RFC 9440 §2.4): remove every incoming `Client-Cert` /
    /// `Client-Cert-Chain` occurrence, then write this certificate.
    pub fn write_to(&self, headers: &mut HeaderMap) {
        remove_client_cert(headers);
        headers.insert(CLIENT_CERT, self.client_cert_value());
        if let Some(chain) = self.client_cert_chain_value() {
            headers.insert(CLIENT_CERT_CHAIN, chain);
        }
    }
}

/// Remove all `Client-Cert` and `Client-Cert-Chain` fields. Returns `true`
/// if anything was removed. Use this for requests that did not negotiate
/// mTLS (RFC 9440 §2.4).
pub fn remove_client_cert(headers: &mut HeaderMap) -> bool {
    let a = headers.remove(&CLIENT_CERT).is_some();
    let b = headers.remove(&CLIENT_CERT_CHAIN).is_some();
    a || b
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&HeaderName, &[u8])]) -> HeaderMap {
        let mut m = HeaderMap::new();
        for (k, v) in pairs {
            m.append((*k).clone(), HeaderValue::from_bytes(v).unwrap());
        }
        m
    }

    #[test]
    fn absent_and_orphan_chain() {
        assert_eq!(ClientCert::from_headers(&HeaderMap::new()), Ok(None));
        let m = h(&[(&CLIENT_CERT_CHAIN, b":YQ==:")]);
        assert_eq!(ClientCert::from_headers(&m), Ok(None));
    }

    #[test]
    fn leaf_and_split_chain() {
        let m = h(&[
            (&CLIENT_CERT, b":bGVhZg==:"),
            (&CLIENT_CERT_CHAIN, b":YQ==:, :Yg==:"),
            (&CLIENT_CERT_CHAIN, b":Yw==:"),
        ]);
        let c = ClientCert::from_headers(&m).unwrap().unwrap();
        assert_eq!(c.leaf_der(), b"leaf");
        assert_eq!(
            c.chain_der(),
            &[b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]
        );
        let (leaf, chain) = c.into_parts();
        assert_eq!((leaf.len(), chain.len()), (4, 3));
    }

    #[test]
    fn errors() {
        let m = h(&[(&CLIENT_CERT, b":YQ==:"), (&CLIENT_CERT, b":Yg==:")]);
        assert_eq!(ClientCert::from_headers(&m), Err(Error::MultipleClientCert));
        let m = h(&[(&CLIENT_CERT, b"::")]);
        assert_eq!(ClientCert::from_headers(&m), Err(Error::EmptyCertificate));
        let m = h(&[(&CLIENT_CERT, b"nope")]);
        assert!(matches!(
            ClientCert::from_headers(&m),
            Err(Error::InvalidClientCert(_))
        ));
        let m = h(&[(&CLIENT_CERT, b":YQ==:"), (&CLIENT_CERT_CHAIN, b":YQ==:,")]);
        assert!(matches!(
            ClientCert::from_headers(&m),
            Err(Error::InvalidClientCertChain(_))
        ));
        let m = h(&[(&CLIENT_CERT, b":YQ==:\xff")]);
        assert_eq!(
            ClientCert::from_headers(&m),
            Err(Error::NotAscii(CLIENT_CERT))
        );
        let m = h(&[(&CLIENT_CERT, b":YQ==:"), (&CLIENT_CERT_CHAIN, b"\xff")]);
        assert_eq!(
            ClientCert::from_headers(&m),
            Err(Error::NotAscii(CLIENT_CERT_CHAIN))
        );
    }

    #[test]
    fn write_sanitizes_and_round_trips() {
        let mut m = h(&[
            (&CLIENT_CERT, b":Zm9yZ2Vk:"),
            (&CLIENT_CERT_CHAIN, b":Zm9yZ2Vk:"),
            (&CLIENT_CERT_CHAIN, b":Zm9yZ2Vk:"),
        ]);
        let c = ClientCert::new(b"leaf".to_vec());
        c.write_to(&mut m);
        assert_eq!(m.get_all(&CLIENT_CERT).iter().count(), 1);
        assert!(m.get(&CLIENT_CERT_CHAIN).is_none(), "forged chain must go");
        assert_eq!(ClientCert::from_headers(&m).unwrap().unwrap(), c);

        let c = c.with_chain([b"x".to_vec(), b"y".to_vec()]);
        c.write_to(&mut m);
        assert_eq!(m[&CLIENT_CERT_CHAIN], ":eA==:, :eQ==:");
        assert_eq!(ClientCert::from_headers(&m).unwrap().unwrap(), c);
    }

    #[test]
    fn remove_reports() {
        let mut m = h(&[(&CLIENT_CERT_CHAIN, b":YQ==:")]);
        assert!(remove_client_cert(&mut m));
        assert!(!remove_client_cert(&mut m));
    }

    #[test]
    fn pem_conversions() {
        let c = ClientCert::new(b"leaf".to_vec()).with_chain([b"ca".to_vec()]);
        let bundle = c.to_pem_bundle();
        assert_eq!(bundle.matches("BEGIN CERTIFICATE").count(), 2);
        assert_eq!(ClientCert::from_pem(&bundle).unwrap(), c);
        assert!(
            c.leaf_pem()
                .starts_with("-----BEGIN CERTIFICATE-----\nbGVhZg==\n")
        );
        assert_eq!(ClientCert::from_pem("hello"), Err(Error::NoCertificate));
        assert!(matches!(
            ClientCert::from_pem("-----BEGIN CERTIFICATE-----"),
            Err(Error::Pem(PemError::Unterminated))
        ));
    }

    #[test]
    fn error_display_and_source() {
        use std::error::Error as _;
        let e = Error::InvalidClientCert(SfError::Empty);
        assert_eq!(
            e.to_string(),
            "invalid Client-Cert: empty structured field value"
        );
        assert!(e.source().is_some());
        assert!(Error::MultipleClientCert.source().is_none());
        assert!(
            Error::NotAscii(CLIENT_CERT)
                .to_string()
                .contains("client-cert")
        );
    }
}
