//! # clientcert
//!
//! A small, dependency-light implementation of
//! [RFC 9440](https://www.rfc-editor.org/rfc/rfc9440) — the `Client-Cert` and
//! `Client-Cert-Chain` HTTP header fields that a TLS-terminating reverse proxy
//! (TTRP) uses to forward the client's mTLS certificate to a backend.
//!
//! * [`ClientCert`] — parse the fields from a [`http::HeaderMap`], or write
//!   them (sanitizing any client-injected copies first).
//! * [`sf`] — the Structured Field Byte Sequence / List subset the RFC needs
//!   (RFC 9651/8941), including parameter skipping.
//! * [`pem`] — convert between PEM (`-----BEGIN CERTIFICATE-----`) and DER.
//! * `ClientCertLayer` (feature `tower`, on by default) — a Tower middleware
//!   that strips untrusted fields or parses trusted ones into request
//!   extensions.
//!
//! ```
//! use clientcert::ClientCert;
//! use http::HeaderMap;
//!
//! // Proxy side: put the verified certificate (DER) on the forwarded request.
//! let mut headers = HeaderMap::new();
//! headers.insert("client-cert", ":Zm9yZ2VkCg==:".parse().unwrap()); // injected by the client!
//! let cert = ClientCert::new(b"leaf-der".to_vec()).with_chain(vec![b"ca-der".to_vec()]);
//! cert.write_to(&mut headers); // removes the forged value first
//!
//! // Backend side: read it back.
//! let parsed = ClientCert::from_headers(&headers).unwrap().unwrap();
//! assert_eq!(parsed, cert);
//! ```
//!
//! This crate transports certificates; it does **not** validate X.509. Only
//! trust these fields when the request really comes from your proxy.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod base64;
mod cert;
#[cfg(feature = "tower")]
mod layer;
pub mod pem;
pub mod sf;

pub use cert::{CLIENT_CERT, CLIENT_CERT_CHAIN, ClientCert, Error, remove_client_cert};
#[cfg(feature = "tower")]
pub use layer::{ClientCertLayer, ClientCertService, InvalidClientCert, ResponseFuture};
