//! Tower middleware for RFC 9440 fields.

use crate::{ClientCert, Error, remove_client_cert};
use http::{Extensions, HeaderMap, Request, Response, StatusCode};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tower_layer::Layer;
use tower_service::Service;

type TrustFn = Arc<dyn Fn(&HeaderMap, &Extensions) -> bool + Send + Sync>;

#[derive(Clone)]
enum Trust {
    Always,
    Never,
    When(TrustFn),
}

/// Request extension inserted when the fields came from a trusted source but
/// were malformed and [`ClientCertLayer::reject_invalid`] is off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidClientCert(pub Error);

/// Tower [`Layer`] that turns RFC 9440 header fields into a [`ClientCert`]
/// request extension — or strips them when the request is not from a trusted
/// proxy.
///
/// | constructor | use when |
/// |---|---|
/// | [`ClientCertLayer::new`] | the app is only reachable through your TLS-terminating proxy |
/// | [`ClientCertLayer::sanitize`] | the app faces clients directly; forged fields are removed |
/// | [`ClientCertLayer::new`] + [`trust_when`](ClientCertLayer::trust_when) | mixed: decide per request (e.g. by peer address in extensions) |
///
/// Untrusted requests never get a [`ClientCert`] extension; their fields are
/// removed before the inner service sees them.
#[derive(Clone)]
pub struct ClientCertLayer {
    trust: Trust,
    reject_invalid: bool,
    reject_untrusted: bool,
    remove_headers: bool,
}

impl fmt::Debug for ClientCertLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let trust = match self.trust {
            Trust::Always => "always",
            Trust::Never => "never",
            Trust::When(_) => "predicate",
        };
        f.debug_struct("ClientCertLayer")
            .field("trust", &trust)
            .field("reject_invalid", &self.reject_invalid)
            .field("reject_untrusted", &self.reject_untrusted)
            .field("remove_headers", &self.remove_headers)
            .finish()
    }
}

impl Default for ClientCertLayer {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientCertLayer {
    /// Trust every request (the app sits behind a TTRP that always sanitizes).
    pub fn new() -> Self {
        Self {
            trust: Trust::Always,
            reject_invalid: false,
            reject_untrusted: false,
            remove_headers: false,
        }
    }

    /// Trust no request: always remove `Client-Cert` / `Client-Cert-Chain`.
    /// This is the RFC 9440 §2.4 sanitization step for edge services.
    pub fn sanitize() -> Self {
        Self {
            trust: Trust::Never,
            ..Self::new()
        }
    }

    /// Decide per request whether the fields can be trusted, e.g. by checking
    /// the peer address that your server put into the request extensions.
    #[must_use]
    pub fn trust_when<F>(mut self, f: F) -> Self
    where
        F: Fn(&HeaderMap, &Extensions) -> bool + Send + Sync + 'static,
    {
        self.trust = Trust::When(Arc::new(f));
        self
    }

    /// Respond `400 Bad Request` when trusted fields are malformed, instead of
    /// passing the request on with an [`InvalidClientCert`] extension.
    #[must_use]
    pub fn reject_invalid(mut self, yes: bool) -> Self {
        self.reject_invalid = yes;
        self
    }

    /// Respond `400 Bad Request` when an *untrusted* request carries the
    /// fields (RFC 9440 §2.4 allows this), instead of silently removing them.
    #[must_use]
    pub fn reject_untrusted(mut self, yes: bool) -> Self {
        self.reject_untrusted = yes;
        self
    }

    /// Also remove the fields from trusted requests after parsing, so the
    /// inner service only sees the typed extension.
    #[must_use]
    pub fn remove_headers(mut self, yes: bool) -> Self {
        self.remove_headers = yes;
        self
    }

    fn is_trusted(&self, headers: &HeaderMap, ext: &Extensions) -> bool {
        match &self.trust {
            Trust::Always => true,
            Trust::Never => false,
            Trust::When(f) => f(headers, ext),
        }
    }
}

impl<S> Layer<S> for ClientCertLayer {
    type Service = ClientCertService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ClientCertService {
            inner,
            config: self.clone(),
        }
    }
}

/// The [`Service`] produced by [`ClientCertLayer`].
#[derive(Clone, Debug)]
pub struct ClientCertService<S> {
    inner: S,
    config: ClientCertLayer,
}

impl<S> ClientCertService<S> {
    /// Wrap `inner` with the given configuration.
    pub fn new(inner: S, config: ClientCertLayer) -> Self {
        Self { inner, config }
    }

    /// Borrow the inner service.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Consume and return the inner service.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

fn bad_request<B: Default>() -> Response<B> {
    let mut res = Response::new(B::default());
    *res.status_mut() = StatusCode::BAD_REQUEST;
    res
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for ClientCertService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    ResBody: Default,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = ResponseFuture<S::Future, ResBody>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<ReqBody>) -> Self::Future {
        let cfg = &self.config;
        if !cfg.is_trusted(req.headers(), req.extensions()) {
            let had = remove_client_cert(req.headers_mut());
            if had && cfg.reject_untrusted {
                return ResponseFuture::rejected(bad_request());
            }
            return ResponseFuture::inner(self.inner.call(req));
        }
        match ClientCert::from_headers(req.headers()) {
            Ok(Some(cert)) => {
                req.extensions_mut().insert(cert);
            }
            Ok(None) => {}
            Err(_) if cfg.reject_invalid => return ResponseFuture::rejected(bad_request()),
            Err(e) => {
                req.extensions_mut().insert(InvalidClientCert(e));
            }
        }
        if cfg.remove_headers {
            remove_client_cert(req.headers_mut());
        }
        ResponseFuture::inner(self.inner.call(req))
    }
}

pin_project_lite::pin_project! {
    /// Future returned by [`ClientCertService`].
    pub struct ResponseFuture<F, B> {
        #[pin]
        kind: Kind<F, B>,
    }
}

pin_project_lite::pin_project! {
    #[project = KindProj]
    enum Kind<F, B> {
        Inner { #[pin] fut: F },
        Rejected { res: Option<Response<B>> },
    }
}

impl<F, B> ResponseFuture<F, B> {
    fn inner(fut: F) -> Self {
        Self {
            kind: Kind::Inner { fut },
        }
    }

    fn rejected(res: Response<B>) -> Self {
        Self {
            kind: Kind::Rejected { res: Some(res) },
        }
    }
}

impl<F, B, E> Future for ResponseFuture<F, B>
where
    F: Future<Output = Result<Response<B>, E>>,
{
    type Output = Result<Response<B>, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project().kind.project() {
            KindProj::Inner { fut } => fut.poll(cx),
            KindProj::Rejected { res } => Poll::Ready(Ok(res
                .take()
                .expect("ResponseFuture polled after completion"))),
        }
    }
}
