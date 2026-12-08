#![cfg(feature = "tower")]
use clientcert::{
    CLIENT_CERT, CLIENT_CERT_CHAIN, ClientCert, ClientCertLayer, Error, InvalidClientCert,
};
use http::{Request, Response, StatusCode};
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr};
use tower::{Layer, ServiceExt, service_fn};

/// Echo what the inner service saw: extension + remaining headers.
async fn inspect(req: Request<()>) -> Result<Response<String>, Infallible> {
    let cert = req.extensions().get::<ClientCert>().cloned();
    let invalid = req.extensions().get::<InvalidClientCert>().cloned();
    let body = format!(
        "cert={:?};chain={};invalid={};hdr={}",
        cert.as_ref()
            .map(|c| String::from_utf8_lossy(c.leaf_der()).into_owned()),
        cert.as_ref().map_or(0, |c| c.chain_der().len()),
        invalid.is_some(),
        req.headers().contains_key(CLIENT_CERT) || req.headers().contains_key(CLIENT_CERT_CHAIN),
    );
    Ok(Response::new(body))
}

fn req(cc: Option<&str>, chain: Option<&str>) -> Request<()> {
    let mut b = Request::builder().uri("/");
    if let Some(v) = cc {
        b = b.header(CLIENT_CERT, v);
    }
    if let Some(v) = chain {
        b = b.header(CLIENT_CERT_CHAIN, v);
    }
    b.body(()).unwrap()
}

async fn run(layer: ClientCertLayer, r: Request<()>) -> (StatusCode, String) {
    let res = layer.layer(service_fn(inspect)).oneshot(r).await.unwrap();
    (res.status(), res.into_body())
}

#[tokio::test]
async fn trusted_request_gets_extension() {
    let (s, body) = run(
        ClientCertLayer::new(),
        req(Some(":bGVhZg==:"), Some(":YQ==:, :Yg==:")),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body, "cert=Some(\"leaf\");chain=2;invalid=false;hdr=true");
}

#[tokio::test]
async fn no_fields_no_extension() {
    let (_, body) = run(ClientCertLayer::new(), req(None, Some(":YQ==:"))).await;
    assert_eq!(body, "cert=None;chain=0;invalid=false;hdr=true");
}

#[tokio::test]
async fn remove_headers_after_parse() {
    let layer = ClientCertLayer::new().remove_headers(true);
    let (_, body) = run(layer, req(Some(":bGVhZg==:"), None)).await;
    assert_eq!(body, "cert=Some(\"leaf\");chain=0;invalid=false;hdr=false");
}

#[tokio::test]
async fn invalid_passes_with_marker_by_default() {
    let (s, body) = run(ClientCertLayer::new(), req(Some("garbage"), None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body, "cert=None;chain=0;invalid=true;hdr=true");
}

#[tokio::test]
async fn invalid_marker_carries_error() {
    let svc = ClientCertLayer::new().layer(service_fn(|r: Request<()>| async move {
        let e = r.extensions().get::<InvalidClientCert>().cloned();
        Ok::<_, Infallible>(Response::new(format!("{e:?}")))
    }));
    let r = Request::builder()
        .header(CLIENT_CERT, ":YQ==:")
        .header(CLIENT_CERT, ":Yg==:")
        .body(())
        .unwrap();
    let body = svc.oneshot(r).await.unwrap().into_body();
    assert_eq!(
        body,
        format!("{:?}", Some(InvalidClientCert(Error::MultipleClientCert)))
    );
}

#[tokio::test]
async fn invalid_rejected_when_configured() {
    let layer = ClientCertLayer::new().reject_invalid(true);
    let (s, body) = run(layer.clone(), req(Some(":YQ==:"), Some("(:YQ==:)"))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(body.is_empty());
    let (s, _) = run(layer, req(Some(":YQ==:"), None)).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn sanitize_strips_forged_fields() {
    let (s, body) = run(
        ClientCertLayer::sanitize(),
        req(Some(":bGVhZg==:"), Some(":YQ==:")),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body, "cert=None;chain=0;invalid=false;hdr=false");
}

#[tokio::test]
async fn sanitize_can_reject() {
    let layer = ClientCertLayer::sanitize().reject_untrusted(true);
    let (s, _) = run(layer.clone(), req(None, Some(":YQ==:"))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, body) = run(layer, req(None, None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body, "cert=None;chain=0;invalid=false;hdr=false");
}

#[derive(Clone, Copy)]
struct PeerIp(IpAddr);

#[tokio::test]
async fn trust_when_uses_extensions() {
    let layer = ClientCertLayer::new()
        .trust_when(|_, ext| ext.get::<PeerIp>().is_some_and(|p| p.0.is_loopback()));
    let mut from_proxy = req(Some(":bGVhZg==:"), None);
    from_proxy
        .extensions_mut()
        .insert(PeerIp(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let (_, body) = run(layer.clone(), from_proxy).await;
    assert_eq!(body, "cert=Some(\"leaf\");chain=0;invalid=false;hdr=true");

    let mut from_internet = req(Some(":bGVhZg==:"), None);
    from_internet
        .extensions_mut()
        .insert(PeerIp(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))));
    let (_, body) = run(layer.clone(), from_internet).await;
    assert_eq!(body, "cert=None;chain=0;invalid=false;hdr=false");

    let (_, body) = run(layer, req(Some(":bGVhZg==:"), None)).await;
    assert_eq!(body, "cert=None;chain=0;invalid=false;hdr=false");
}

#[tokio::test]
async fn trust_when_uses_headers() {
    let layer = ClientCertLayer::new()
        .trust_when(|h, _| h.get("x-proxy-secret").is_some_and(|v| v == "s3cret"));
    let mut r = req(Some(":bGVhZg==:"), None);
    r.headers_mut()
        .insert("x-proxy-secret", "s3cret".parse().unwrap());
    let (_, body) = run(layer, r).await;
    assert!(body.starts_with("cert=Some"));
}

#[tokio::test]
async fn proxy_to_backend_round_trip() {
    // A proxy-side service that writes the verified cert, feeding a backend
    // that parses it.
    let backend = ClientCertLayer::new()
        .remove_headers(true)
        .layer(service_fn(inspect));
    let verified = ClientCert::new(b"leaf".to_vec()).with_chain([b"ca".to_vec()]);
    let mut r = req(Some(":Zm9yZ2Vk:"), Some(":Zm9yZ2Vk:, :Zm9yZ2Vk:"));
    verified.write_to(r.headers_mut());
    let res = backend.oneshot(r).await.unwrap();
    assert_eq!(
        res.into_body(),
        "cert=Some(\"leaf\");chain=1;invalid=false;hdr=false"
    );
}

#[test]
fn layer_debug_and_default() {
    let s = format!("{:?}", ClientCertLayer::default());
    assert!(s.contains("trust: \"always\""));
    assert!(format!("{:?}", ClientCertLayer::sanitize()).contains("never"));
    assert!(format!("{:?}", ClientCertLayer::new().trust_when(|_, _| true)).contains("predicate"));
}

#[test]
fn service_accessors() {
    let svc = clientcert::ClientCertService::new(42u8, ClientCertLayer::new());
    assert_eq!(*svc.get_ref(), 42);
    assert_eq!(svc.into_inner(), 42);
}
