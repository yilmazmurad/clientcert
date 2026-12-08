//! Simulates a TLS-terminating proxy forwarding a verified client certificate
//! to a backend protected by `ClientCertLayer`.
//!
//! Run: `cargo run --example proxy_and_backend`
use clientcert::{ClientCert, ClientCertLayer};
use http::{Request, Response, StatusCode};
use std::convert::Infallible;
use tower::{Layer, ServiceExt, service_fn};

async fn handler(req: Request<()>) -> Result<Response<String>, Infallible> {
    Ok(match req.extensions().get::<ClientCert>() {
        Some(cert) => Response::new(format!(
            "hello mTLS client: leaf={} bytes, chain={} certs",
            cert.leaf_der().len(),
            cert.chain_der().len()
        )),
        None => Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body("client certificate required".into())
            .unwrap(),
    })
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let backend = ClientCertLayer::new()
        .reject_invalid(true)
        .remove_headers(true)
        .layer(service_fn(handler));

    // What the proxy got from the TLS handshake (normally real DER bytes).
    let verified = ClientCert::new(vec![0x30, 0x82, 0x01, 0x0a]).with_chain([vec![0x30, 0x03]]);

    // A malicious client tries to inject its own Client-Cert...
    let mut req = Request::builder()
        .uri("/secure")
        .header("client-cert", ":Zm9yZ2VkIQ==:")
        .body(())
        .unwrap();
    // ...but the proxy overwrites it (RFC 9440 §2.4).
    verified.write_to(req.headers_mut());
    println!("forwarded Client-Cert: {:?}", req.headers()["client-cert"]);

    let res = backend.clone().oneshot(req).await.unwrap();
    println!("{} {}", res.status(), res.body());

    let res = backend.oneshot(Request::new(())).await.unwrap();
    println!("{} {}", res.status(), res.body());
}
