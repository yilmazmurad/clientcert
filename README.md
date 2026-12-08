English | [Türkçe](README.tr.md)

# clientcert

[![CI](https://github.com/yilmazmurad/clientcert/actions/workflows/ci.yml/badge.svg)](https://github.com/yilmazmurad/clientcert/actions/workflows/ci.yml)
![MSRV](https://img.shields.io/badge/MSRV-1.85-blue)
![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-green)

**RFC 9440 `Client-Cert` / `Client-Cert-Chain` for Rust** — parse, emit and sanitize
the HTTP header fields a TLS-terminating reverse proxy uses to forward a client's
mTLS certificate to your backend, plus a [Tower](https://github.com/tower-rs/tower)
layer that drops the result into request extensions (works with axum, hyper,
tonic-style stacks).

```text
client ──mTLS──▶ TLS-terminating proxy ──HTTP + Client-Cert: :MIIB…:──▶ your Rust app
```

## Why?

mTLS is usually terminated at nginx / Envoy / HAProxy / a cloud load balancer, so
the Rust app never sees the TLS handshake. Every proxy invented its own header
(`X-SSL-Client-Cert`, `X-Forwarded-Client-Cert`, URL-escaped PEM…).
[RFC 9440](https://www.rfc-editor.org/rfc/rfc9440) standardizes this as two
Structured Fields. At the time of writing, crates.io had **no crate implementing
RFC 9440** (searches for `rfc9440`, `client-cert`, `client-cert-chain`, `mtls header`
only turn up the Envoy-specific `xfcc-parser` and full gateways).

## Features

- `ClientCert::from_headers` — strict parsing of `Client-Cert` (singleton Byte
  Sequence) and `Client-Cert-Chain` (List of Byte Sequences, possibly split over
  multiple field lines); an orphan chain is ignored as the RFC requires.
- `ClientCert::write_to` — proxy side: removes **every** incoming copy of both
  fields (anti-injection, RFC 9440 §2.4) and writes the verified certificate.
- PEM ⇄ DER helpers (`ClientCert::from_pem`, `to_pem_bundle`, `pem` module) for
  proxies that hand out PEM.
- `sf` module: the RFC 9651 Byte Sequence / List subset, with parameter
  validation, lenient base64 padding and precise error offsets.
- `ClientCertLayer` (feature `tower`, default):
  - `new()` – trust all requests (app reachable only via the proxy);
  - `sanitize()` – strip forged fields (edge service), optionally `reject_untrusted(true)` → 400;
  - `trust_when(|headers, extensions| …)` – per-request trust, e.g. by peer IP;
  - `reject_invalid(true)` → 400 on malformed fields, otherwise an `InvalidClientCert` extension;
  - `remove_headers(true)` – hide raw fields from inner services.
- Only dependency: `http` (+ `tower-layer`, `tower-service`, `pin-project-lite`
  with the `tower` feature). Own base64, no `unsafe`, MSRV 1.85.

> This crate **transports** certificates; it does not validate X.509. Parse the DER
> with `x509-parser`, `rustls-webpki`, etc. if you need subject/SAN/fingerprints.

## Install

```sh
cargo add --git https://github.com/yilmazmurad/clientcert
# without the Tower layer:
cargo add --git https://github.com/yilmazmurad/clientcert --no-default-features
```

## Usage

### Backend (behind the proxy)

```rust
use clientcert::{ClientCert, ClientCertLayer};
use tower::ServiceBuilder;

let layer = ClientCertLayer::new()
    .reject_invalid(true)   // 400 on malformed fields
    .remove_headers(true);  // handlers only see the typed extension

// axum: Router::new().route("/", get(handler)).layer(layer)
async fn handler(cert: Option<axum::Extension<ClientCert>>) -> String {
    match cert {
        Some(c) => format!("leaf is {} bytes of DER", c.leaf_der().len()),
        None => "no client certificate".into(),
    }
}
```

Trust only your proxy's address (with axum's `ConnectInfo` in extensions):

```rust
let layer = ClientCertLayer::new().trust_when(|_headers, ext| {
    ext.get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .is_some_and(|ci| ci.0.ip().is_loopback())
});
```

### Proxy (writing the fields)

```rust
use clientcert::ClientCert;

let verified = ClientCert::from_pem(pem_from_tls_stack)?; // leaf first, then chain
verified.write_to(request.headers_mut());                // forged copies are removed
// request now has:  Client-Cert: :MIIB…:   Client-Cert-Chain: :MIIB…:, :MIIC…:
```

### Low level

```rust
use clientcert::sf;
assert_eq!(sf::parse_byte_sequence(":aGVsbG8=:")?, b"hello");
assert_eq!(sf::serialize_byte_sequence_list([b"a", b"b"]), ":YQ==:, :Yg==:");
```

A runnable demo: `cargo run --example proxy_and_backend`.

## Tests

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test                       # unit + RFC 9440 Appendix A vectors + Tower layer + doctests
cargo test --no-default-features
```

Tests include the exact certificate chain and header values from RFC 9440
Appendix A (Figures 1–3). CI runs fmt, clippy, tests (both feature sets), docs
and an MSRV (1.85) job.

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
