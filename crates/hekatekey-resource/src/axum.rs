//! axum integration: a layer that authenticates (and optionally checks
//! scopes on) every request of a router, an extractor for the result, and
//! the RFC 9728 metadata route.
//!
//! ```ignore
//! use std::sync::Arc;
//! use hekatekey_resource::axum::{metadata_router, ResourceLayer, Token};
//!
//! let rs = Arc::new(ResourceServer::new(config)?);
//! let app = Router::new()
//!     .route("/mcp", post(handle))
//!     .layer(ResourceLayer::new(rs.clone()).require_scopes(&["tools:call"]))
//!     .merge(metadata_router(rs));
//!
//! async fn handle(Token(auth): Token) -> String { auth.token.sub }
//! ```

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::extract::{FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};

use crate::server::{Authenticated, Rejection, ResourceServer};

impl IntoResponse for Rejection {
    fn into_response(self) -> Response {
        let response = self.to_http_response();
        let (parts, body) = response.into_parts();
        Response::from_parts(parts, axum::body::Body::from(body))
    }
}

/// Authenticates every request with a [`ResourceServer`] and, when given,
/// requires scopes; the result is stored in the request's extensions for
/// [`Token`]. A refusal is answered directly.
#[derive(Clone)]
pub struct ResourceLayer {
    server: Arc<ResourceServer>,
    scopes: Arc<[String]>,
}

impl ResourceLayer {
    pub fn new(server: Arc<ResourceServer>) -> Self {
        ResourceLayer {
            server,
            scopes: Arc::from(Vec::new()),
        }
    }

    /// Every request must hold all of `scopes` (403 `insufficient_scope`
    /// otherwise; a 401 names them too).
    pub fn require_scopes(mut self, scopes: &[&str]) -> Self {
        self.scopes = scopes.iter().map(|s| s.to_string()).collect();
        self
    }
}

impl<S> tower::Layer<S> for ResourceLayer {
    type Service = ResourceService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ResourceService {
            inner,
            layer: self.clone(),
        }
    }
}

/// The service [`ResourceLayer`] wraps around a route.
#[derive(Clone)]
pub struct ResourceService<S> {
    inner: S,
    layer: ResourceLayer,
}

impl<S> tower::Service<Request> for ResourceService<S>
where
    S: tower::Service<Request, Response = Response, Error = Infallible> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request) -> Self::Future {
        // The clone that was polled ready goes into the future.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let layer = self.layer.clone();
        Box::pin(async move {
            let scopes: Vec<&str> = layer.scopes.iter().map(String::as_str).collect();
            // RFC 8705: the TCP peer (for a proxy's certificate header) and
            // the TLS connection's certificates, as the host recorded them.
            let peer = request
                .extensions()
                .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                .map(|info| info.0.ip().to_canonical());
            let certificate = layer.server.client_certificate(
                peer,
                request.headers(),
                request
                    .extensions()
                    .get::<hekatekey_identity::mtls::PeerCertificates>(),
            );
            let result = layer
                .server
                .authorize_with_certificate(
                    request.method(),
                    request.uri(),
                    request.headers(),
                    certificate.as_deref(),
                    &scopes,
                )
                .await;
            match result {
                Ok(authenticated) => {
                    request.extensions_mut().insert(authenticated);
                    inner.call(request).await
                }
                Err(rejection) => Ok(rejection.into_response()),
            }
        })
    }
}

/// The [`Authenticated`] request, as stored by [`ResourceLayer`].
#[derive(Clone, Debug)]
pub struct Token(pub Authenticated);

impl<S: Send + Sync> FromRequestParts<S> for Token {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Authenticated>()
            .cloned()
            .map(Token)
            .ok_or_else(|| {
                tracing::error!("Token extracted on a route without ResourceLayer");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            })
    }
}

/// A router serving this resource's RFC 9728 metadata at its well-known
/// path (GET; HEAD follows).
pub fn metadata_router<S: Clone + Send + Sync + 'static>(server: Arc<ResourceServer>) -> Router<S> {
    let path = server.metadata_path();
    let path = path.split('?').next().unwrap_or(&path).to_string();
    Router::new().route(
        &path,
        get(move || {
            let server = server.clone();
            async move {
                let mut response = Json(server.metadata()).into_response();
                response.headers_mut().insert(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("public, max-age=3600"),
                );
                response
            }
        }),
    )
}
