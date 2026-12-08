[English](README.md) | Türkçe

# clientcert

[![CI](https://github.com/yilmazmurad/clientcert/actions/workflows/ci.yml/badge.svg)](https://github.com/yilmazmurad/clientcert/actions/workflows/ci.yml)
![MSRV](https://img.shields.io/badge/MSRV-1.85-blue)
![Lisans](https://img.shields.io/badge/lisans-MIT%20veya%20Apache--2.0-green)

**Rust için RFC 9440 `Client-Cert` / `Client-Cert-Chain`** — TLS sonlandıran bir
ters vekil sunucunun (reverse proxy) istemcinin mTLS sertifikasını backend'e
iletmek için kullandığı HTTP başlık alanlarını ayrıştırır, üretir ve temizler.
Sonucu istek uzantılarına (request extensions) koyan bir
[Tower](https://github.com/tower-rs/tower) katmanı da içerir (axum, hyper vb. ile çalışır).

```text
istemci ──mTLS──▶ TLS sonlandıran proxy ──HTTP + Client-Cert: :MIIB…:──▶ Rust uygulamanız
```

## Neden?

mTLS genellikle nginx / Envoy / HAProxy / bulut yük dengeleyicide sonlanır; Rust
uygulaması TLS el sıkışmasını hiç görmez. Her proxy kendi başlığını icat etmiş
(`X-SSL-Client-Cert`, `X-Forwarded-Client-Cert`, URL-kodlu PEM…).
[RFC 9440](https://www.rfc-editor.org/rfc/rfc9440) bunu iki Structured Field ile
standartlaştırır. Yazıldığı sırada crates.io'da **RFC 9440'ı uygulayan bir crate
yoktu** (`rfc9440`, `client-cert`, `client-cert-chain`, `mtls header` aramaları
yalnızca Envoy'a özel `xfcc-parser` ve tam gateway projelerini döndürüyor).

## Özellikler

- `ClientCert::from_headers` — `Client-Cert` (tekil Byte Sequence) ve
  `Client-Cert-Chain` (Byte Sequence listesi, birden çok satıra bölünmüş olabilir)
  için katı ayrıştırma; RFC gereği `Client-Cert` olmadan gelen zincir yok sayılır.
- `ClientCert::write_to` — proxy tarafı: gelen isteğe eklenmiş **tüm** kopyaları
  siler (enjeksiyon koruması, RFC 9440 §2.4) ve doğrulanmış sertifikayı yazar.
- PEM ⇄ DER yardımcıları (`ClientCert::from_pem`, `to_pem_bundle`, `pem` modülü).
- `sf` modülü: RFC 9651 Byte Sequence / List alt kümesi; parametre doğrulama,
  esnek base64 dolgu (padding) ve hata konumları.
- `ClientCertLayer` (`tower` özelliği, varsayılan olarak açık):
  - `new()` – tüm isteklere güven (uygulamaya yalnızca proxy üzerinden erişiliyorsa);
  - `sanitize()` – sahte alanları sil (uç servis), istenirse `reject_untrusted(true)` → 400;
  - `trust_when(|headers, extensions| …)` – istek bazında güven (ör. eş IP adresine göre);
  - `reject_invalid(true)` → bozuk alanlarda 400, aksi halde `InvalidClientCert` uzantısı;
  - `remove_headers(true)` – ham alanları iç servislerden gizle.
- Tek bağımlılık: `http` (`tower` özelliğiyle `tower-layer`, `tower-service`,
  `pin-project-lite`). Kendi base64 uygulaması, `unsafe` yok, MSRV 1.85.

> Bu crate sertifikayı **taşır**; X.509 doğrulaması yapmaz. Konu/SAN/parmak izi
> gerekiyorsa DER'i `x509-parser`, `rustls-webpki` vb. ile ayrıştırın.

## Kurulum

```sh
cargo add --git https://github.com/yilmazmurad/clientcert
# Tower katmanı olmadan:
cargo add --git https://github.com/yilmazmurad/clientcert --no-default-features
```

## Kullanım

### Backend (proxy arkasında)

```rust
use clientcert::{ClientCert, ClientCertLayer};

let layer = ClientCertLayer::new()
    .reject_invalid(true)   // bozuk alanlarda 400
    .remove_headers(true);  // handler'lar yalnızca tipli uzantıyı görür

// axum: Router::new().route("/", get(handler)).layer(layer)
async fn handler(cert: Option<axum::Extension<ClientCert>>) -> String {
    match cert {
        Some(c) => format!("yaprak sertifika {} bayt DER", c.leaf_der().len()),
        None => "istemci sertifikası yok".into(),
    }
}
```

Yalnızca proxy adresinize güvenin (axum `ConnectInfo` uzantısı ile):

```rust
let layer = ClientCertLayer::new().trust_when(|_headers, ext| {
    ext.get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .is_some_and(|ci| ci.0.ip().is_loopback())
});
```

### Proxy (alanları yazma)

```rust
use clientcert::ClientCert;

let verified = ClientCert::from_pem(tls_yiginindan_pem)?; // önce yaprak, sonra zincir
verified.write_to(request.headers_mut());                  // sahte kopyalar silinir
```

### Düşük seviye

```rust
use clientcert::sf;
assert_eq!(sf::parse_byte_sequence(":aGVsbG8=:")?, b"hello");
assert_eq!(sf::serialize_byte_sequence_list([b"a", b"b"]), ":YQ==:, :Yg==:");
```

Çalıştırılabilir demo: `cargo run --example proxy_and_backend`.

## Testler

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test                       # birim + RFC 9440 Ek A vektörleri + Tower katmanı + doctest
cargo test --no-default-features
```

Testler RFC 9440 Ek A'daki (Şekil 1–3) gerçek sertifika zincirini ve başlık
değerlerini kullanır. CI; fmt, clippy, testler (iki özellik kümesi), dokümantasyon
ve MSRV (1.85) işlerini çalıştırır.

## Lisans

İsteğinize bağlı olarak [MIT](LICENSE-MIT) veya [Apache-2.0](LICENSE-APACHE) ile lisanslanmıştır.
