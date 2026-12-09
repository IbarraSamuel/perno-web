use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use actix_web::body::BoxBody;
use actix_web::dev::{Service as ActixService, ServiceRequest, ServiceResponse, Transform};
use actix_web::http::header::{HeaderName, HeaderValue};
use actix_web::{web, App as ActixApp, HttpRequest, HttpResponse, HttpServer};
use axum::extract::ws::{Message as AxumWsMsg, WebSocket as AxumWs, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, Query as AxumQuery, State as AxumState};
use axum::http::{HeaderValue as AxumHeaderValue, Request as AxumReq};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response as AxumResp};
use axum::routing::{get, post};
use axum::{Json as AxumJson, Router as AxumRouter};
use futures_util::future::LocalBoxFuture;
use futures_util::{SinkExt, StreamExt};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::Service;

static HELLO_STR: &str = "Hello, World!";
static REQ_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct AppBanner {
    service: &'static str,
    version: usize,
}

#[derive(Deserialize)]
struct OrgUserPath {
    org: String,
    id: i64,
}

#[derive(Deserialize)]
struct ActiveQuery {
    #[serde(default)]
    active: bool,
}

#[derive(Deserialize)]
struct EchoReq {
    id: i64,
    name: String,
    active: bool,
    score: f64,
}

#[derive(Serialize)]
struct EchoResp {
    id: i64,
    name: String,
    active: bool,
    score: f64,
    ok: bool,
}

fn next_request_id() -> String {
    let n = REQ_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{:016x}", n)
}

fn load_certs(path: &str) -> Vec<CertificateDer<'static>> {
    let f = File::open(path).expect("open cert");
    let mut rd = BufReader::new(f);
    rustls_pemfile::certs(&mut rd)
        .map(|c| c.expect("parse cert"))
        .collect()
}

fn load_key(path: &str) -> PrivateKeyDer<'static> {
    let f = File::open(path).expect("open key");
    let mut rd = BufReader::new(f);
    rustls_pemfile::private_key(&mut rd)
        .expect("read key")
        .expect("missing private key")
}

fn build_rustls_config(cert: &str, key: &str, alpn: Vec<Vec<u8>>) -> rustls::ServerConfig {
    let certs = load_certs(cert);
    let pkey = load_key(key);
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256];
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(certs, pkey)
        .expect("cert+key");
    cfg.alpn_protocols = alpn;
    cfg
}

fn write_ready(ready_file: &str, port: u16) {
    if !ready_file.is_empty() {
        std::fs::write(ready_file, format!("{}", port)).ok();
    }
    println!("READY {}", port);
}

// ===-----------------------------------------------------------------------===
// Axum Implementation (W1..W5)
// ===-----------------------------------------------------------------------===

async fn axum_w1_hello() -> &'static str {
    HELLO_STR
}

async fn axum_w2_stub() -> &'static str {
    "ok"
}

async fn axum_w2_target(
    AxumPath(p): AxumPath<OrgUserPath>,
    AxumQuery(q): AxumQuery<ActiveQuery>,
) -> String {
    format!("org={},id={},active={}", p.org, p.id, q.active)
}

async fn axum_w3_echo(AxumJson(req): AxumJson<EchoReq>) -> AxumJson<EchoResp> {
    AxumJson(EchoResp {
        id: req.id,
        name: req.name,
        active: req.active,
        score: req.score,
        ok: true,
    })
}

async fn axum_w4_item(AxumState(st): AxumState<AppBanner>) -> String {
    format!("{}:v{}", st.service, st.version)
}

async fn axum_w4_middleware(
    AxumState(is_tls): AxumState<bool>,
    req: AxumReq<axum::body::Body>,
    next: Next,
) -> AxumResp {
    let rid = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .unwrap_or_else(next_request_id);
    let mut resp = next.run(req).await;
    let hdrs = resp.headers_mut();
    if let Ok(v) = AxumHeaderValue::from_str(&rid) {
        hdrs.insert("x-request-id", v);
    }
    hdrs.insert(
        "x-content-type-options",
        AxumHeaderValue::from_static("nosniff"),
    );
    hdrs.insert("x-frame-options", AxumHeaderValue::from_static("DENY"));
    hdrs.insert(
        "referrer-policy",
        AxumHeaderValue::from_static("no-referrer"),
    );
    if is_tls {
        hdrs.insert(
            "strict-transport-security",
            AxumHeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    resp
}

async fn axum_w5_ws(ws: WebSocketUpgrade) -> impl IntoResponse {
    ws.on_upgrade(handle_axum_ws)
}

async fn handle_axum_ws(mut socket: AxumWs) {
    while let Some(Ok(msg)) = socket.recv().await {
        match msg {
            AxumWsMsg::Text(_) | AxumWsMsg::Binary(_) => {
                if socket.send(msg).await.is_err() {
                    break;
                }
            }
            AxumWsMsg::Close(_) => {
                let _ = socket.close().await;
                break;
            }
            AxumWsMsg::Ping(_) | AxumWsMsg::Pong(_) => {}
        }
    }
}

fn build_axum_router(mode: &str, is_tls: bool) -> AxumRouter {
    match mode {
        "server-w1" => AxumRouter::new().route("/", get(axum_w1_hello)),
        "server-w2" => AxumRouter::new()
            .route("/api/v1/health", get(axum_w2_stub))
            .route("/api/v1/version", get(axum_w2_stub))
            .route("/api/v1/status", get(axum_w2_stub))
            .route("/api/v1/users", get(axum_w2_stub))
            .route("/api/v1/users/{id}", get(axum_w2_stub))
            .route("/api/v1/users/{id}/profile", get(axum_w2_stub))
            .route("/api/v1/users/{id}/settings", get(axum_w2_stub))
            .route("/api/v1/users/{id}/tokens", get(axum_w2_stub))
            .route("/api/v1/orgs", get(axum_w2_stub))
            .route("/api/v1/orgs/{org}", get(axum_w2_stub))
            .route("/api/v1/orgs/{org}/members", get(axum_w2_stub))
            .route("/api/v1/orgs/{org}/projects", get(axum_w2_stub))
            .route("/api/v1/orgs/{org}/projects/{pid}", get(axum_w2_stub))
            .route(
                "/api/v1/orgs/{org}/projects/{pid}/issues",
                get(axum_w2_stub),
            )
            .route(
                "/api/v1/orgs/{org}/projects/{pid}/issues/{iid}",
                get(axum_w2_stub),
            )
            .route("/api/v1/orgs/{org}/billing", get(axum_w2_stub))
            .route("/api/v1/orgs/{org}/audit", get(axum_w2_stub))
            .route("/api/v1/orgs/{org}/webhooks", get(axum_w2_stub))
            .route("/api/v1/orgs/{org}/webhooks/{wid}", get(axum_w2_stub))
            .route("/api/v1/teams/{team}/members", get(axum_w2_stub))
            .route("/api/v1/teams/{team}/roles", get(axum_w2_stub))
            .route("/api/v1/repos/{owner}/{repo}", get(axum_w2_stub))
            .route("/api/v1/repos/{owner}/{repo}/branches", get(axum_w2_stub))
            .route("/api/v1/repos/{owner}/{repo}/commits", get(axum_w2_stub))
            .route("/api/v1/repos/{owner}/{repo}/pulls", get(axum_w2_stub))
            .route(
                "/api/v1/repos/{owner}/{repo}/pulls/{pr}",
                get(axum_w2_stub),
            )
            .route("/api/v1/repos/{owner}/{repo}/releases", get(axum_w2_stub))
            .route("/api/v1/repos/{owner}/{repo}/tags", get(axum_w2_stub))
            .route("/api/v1/deployments/{env}", get(axum_w2_stub))
            .route("/api/v1/deployments/{env}/logs", get(axum_w2_stub))
            .route("/api/v1/metrics/cpu", get(axum_w2_stub))
            .route("/api/v1/metrics/mem", get(axum_w2_stub))
            .route("/api/v1/metrics/net", get(axum_w2_stub))
            .route("/api/v1/metrics/disk", get(axum_w2_stub))
            .route("/api/v1/alerts", get(axum_w2_stub))
            .route("/api/v1/alerts/{aid}", get(axum_w2_stub))
            .route("/api/v1/notifications", get(axum_w2_stub))
            .route("/api/v1/notifications/{nid}", get(axum_w2_stub))
            .route("/api/v1/search/users", get(axum_w2_stub))
            .route("/api/v1/search/repos", get(axum_w2_stub))
            .route("/api/v1/search/issues", get(axum_w2_stub))
            .route("/api/v1/admin/stats", get(axum_w2_stub))
            .route("/api/v1/admin/flags", get(axum_w2_stub))
            .route("/api/v1/admin/jobs", get(axum_w2_stub))
            .route("/api/v1/admin/jobs/{jid}", get(axum_w2_stub))
            .route("/api/v2/health", get(axum_w2_stub))
            .route("/api/v2/users/{id}", get(axum_w2_stub))
            .route("/api/v2/orgs/{org}/summary", get(axum_w2_stub))
            .route("/static/{*rest}", get(axum_w2_stub))
            .route("/api/v1/orgs/{org}/users/{id}", get(axum_w2_target)),
        "server-w3" => AxumRouter::new().route("/api/v1/echo", post(axum_w3_echo)),
        "server-w4-h1" | "server-w4-h2-tls" => AxumRouter::new()
            .route("/api/v1/item", get(axum_w4_item))
            .with_state(AppBanner {
                service: "perno-bench",
                version: 1,
            })
            .layer(middleware::from_fn_with_state(is_tls, axum_w4_middleware)),
        "server-w5-ws" => AxumRouter::new().route("/ws", get(axum_w5_ws)),
        _ => panic!("unknown mode: {}", mode),
    }
}

async fn run_axum_server(mode: &str, port: u16, cert: &str, key: &str, ready_file: &str) {
    let is_h2_tls = mode == "server-w4-h2-tls";
    let router = build_axum_router(mode, is_h2_tls);
    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
    let listener = TcpListener::bind(addr).await.unwrap();
    let local_port = listener.local_addr().unwrap().port();
    write_ready(ready_file, local_port);

    let acceptor = if is_h2_tls {
        Some(TlsAcceptor::from(Arc::new(build_rustls_config(
            cert,
            key,
            vec![b"h2".to_vec()],
        ))))
    } else {
        None
    };

    loop {
        let (stream, _) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => continue,
        };
        let _ = stream.set_nodelay(true);
        let acc = acceptor.clone();
        let app = router.clone();

        tokio::spawn(async move {
            if let Some(a) = acc {
                let Ok(tls) = a.accept(stream).await else {
                    return;
                };
                let io = TokioIo::new(tls);
                let svc = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                    let mut app_c = app.clone();
                    async move {
                        let req = req.map(axum::body::Body::new);
                        app_c.call(req).await
                    }
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            } else {
                let io = TokioIo::new(stream);
                let svc = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                    let mut app_c = app.clone();
                    async move {
                        let req = req.map(axum::body::Body::new);
                        app_c.call(req).await
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .with_upgrades()
                    .await;
            }
        });
    }
}

// ===-----------------------------------------------------------------------===
// Actix-Web Implementation (W1..W5)
// ===-----------------------------------------------------------------------===

async fn actix_w1_hello() -> HttpResponse {
    HttpResponse::Ok()
        .content_type("text/plain; charset=utf-8")
        .body(HELLO_STR)
}

async fn actix_w2_stub() -> HttpResponse {
    HttpResponse::Ok().body("ok")
}

async fn actix_w2_target(
    path: web::Path<(String, i64)>,
    query: web::Query<ActiveQuery>,
) -> HttpResponse {
    let (org, id) = path.into_inner();
    HttpResponse::Ok()
        .content_type("text/plain; charset=utf-8")
        .body(format!("org={},id={},active={}", org, id, query.active))
}

async fn actix_w3_echo(payload: web::Json<EchoReq>) -> web::Json<EchoResp> {
    let req = payload.into_inner();
    web::Json(EchoResp {
        id: req.id,
        name: req.name,
        active: req.active,
        score: req.score,
        ok: true,
    })
}

async fn actix_w4_item(data: web::Data<AppBanner>) -> HttpResponse {
    HttpResponse::Ok()
        .content_type("text/plain; charset=utf-8")
        .body(format!("{}:v{}", data.service, data.version))
}

async fn actix_w5_ws(
    req: HttpRequest,
    stream: web::Payload,
) -> Result<HttpResponse, actix_web::Error> {
    let (res, mut session, mut msg_stream) = actix_ws::handle(&req, stream)?;
    actix_web::rt::spawn(async move {
        while let Some(Ok(msg)) = msg_stream.next().await {
            match msg {
                actix_ws::Message::Text(txt) => {
                    if session.text(txt).await.is_err() {
                        break;
                    }
                }
                actix_ws::Message::Binary(bin) => {
                    if session.binary(bin).await.is_err() {
                        break;
                    }
                }
                actix_ws::Message::Ping(bytes) => {
                    if session.pong(&bytes).await.is_err() {
                        break;
                    }
                }
                actix_ws::Message::Close(reason) => {
                    let _ = session.close(reason).await;
                    break;
                }
                _ => {}
            }
        }
    });
    Ok(res)
}

#[derive(Clone)]
struct ActixW4Middleware {
    is_tls: bool,
}

impl<S> Transform<S, ServiceRequest> for ActixW4Middleware
where
    S: ActixService<ServiceRequest, Response = ServiceResponse<BoxBody>, Error = actix_web::Error>
        + 'static,
{
    type Response = ServiceResponse<BoxBody>;
    type Error = actix_web::Error;
    type InitError = ();
    type Transform = ActixW4MiddlewareSvc<S>;
    type Future = std::future::Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        std::future::ready(Ok(ActixW4MiddlewareSvc {
            service,
            is_tls: self.is_tls,
        }))
    }
}

struct ActixW4MiddlewareSvc<S> {
    service: S,
    is_tls: bool,
}

impl<S> ActixService<ServiceRequest> for ActixW4MiddlewareSvc<S>
where
    S: ActixService<ServiceRequest, Response = ServiceResponse<BoxBody>, Error = actix_web::Error>
        + 'static,
{
    type Response = ServiceResponse<BoxBody>;
    type Error = actix_web::Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.service.poll_ready(cx)
    }

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let rid = req
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .unwrap_or_else(next_request_id);
        let is_tls = self.is_tls;
        let fut = self.service.call(req);
        Box::pin(async move {
            let mut res = fut.await?;
            let hdrs = res.headers_mut();
            if let Ok(v) = HeaderValue::from_str(&rid) {
                hdrs.insert(HeaderName::from_static("x-request-id"), v);
            }
            hdrs.insert(
                HeaderName::from_static("x-content-type-options"),
                HeaderValue::from_static("nosniff"),
            );
            hdrs.insert(
                HeaderName::from_static("x-frame-options"),
                HeaderValue::from_static("DENY"),
            );
            hdrs.insert(
                HeaderName::from_static("referrer-policy"),
                HeaderValue::from_static("no-referrer"),
            );
            if is_tls {
                hdrs.insert(
                    HeaderName::from_static("strict-transport-security"),
                    HeaderValue::from_static("max-age=31536000; includeSubDomains"),
                );
            }
            Ok(res)
        })
    }
}

async fn run_actix_server(
    mode: &str,
    port: u16,
    cores: usize,
    cert: &str,
    key: &str,
    ready_file: &str,
) -> std::io::Result<()> {
    let mode_owned = mode.to_string();
    let is_h2_tls = mode == "server-w4-h2-tls";
    let banner = web::Data::new(AppBanner {
        service: "perno-bench",
        version: 1,
    });

    if mode == "server-w4-h1" || mode == "server-w4-h2-tls" {
        let srv_w4 = HttpServer::new(move || {
            ActixApp::new()
                .app_data(banner.clone())
                .wrap(ActixW4Middleware { is_tls: is_h2_tls })
                .route("/api/v1/item", web::get().to(actix_w4_item))
        })
        .workers(cores.max(1));
        if is_h2_tls {
            let cfg = build_rustls_config(cert, key, vec![b"h2".to_vec()]);
            let bound = srv_w4.bind_rustls_0_23(format!("127.0.0.1:{}", port), cfg)?;
            let actual_port = bound.addrs()[0].port();
            write_ready(ready_file, actual_port);
            return bound.run().await;
        } else {
            let bound = srv_w4.bind(format!("127.0.0.1:{}", port))?;
            let actual_port = bound.addrs()[0].port();
            write_ready(ready_file, actual_port);
            return bound.run().await;
        }
    }

    let server = HttpServer::new(move || {
        let app = ActixApp::new();
        match mode_owned.as_str() {
            "server-w1" => app.route("/", web::get().to(actix_w1_hello)),
            "server-w2" => app
                .route("/api/v1/health", web::get().to(actix_w2_stub))
                .route("/api/v1/version", web::get().to(actix_w2_stub))
                .route("/api/v1/status", web::get().to(actix_w2_stub))
                .route("/api/v1/users", web::get().to(actix_w2_stub))
                .route("/api/v1/users/{id}", web::get().to(actix_w2_stub))
                .route("/api/v1/users/{id}/profile", web::get().to(actix_w2_stub))
                .route("/api/v1/users/{id}/settings", web::get().to(actix_w2_stub))
                .route("/api/v1/users/{id}/tokens", web::get().to(actix_w2_stub))
                .route("/api/v1/orgs", web::get().to(actix_w2_stub))
                .route("/api/v1/orgs/{org}", web::get().to(actix_w2_stub))
                .route("/api/v1/orgs/{org}/members", web::get().to(actix_w2_stub))
                .route("/api/v1/orgs/{org}/projects", web::get().to(actix_w2_stub))
                .route(
                    "/api/v1/orgs/{org}/projects/{pid}",
                    web::get().to(actix_w2_stub),
                )
                .route(
                    "/api/v1/orgs/{org}/projects/{pid}/issues",
                    web::get().to(actix_w2_stub),
                )
                .route(
                    "/api/v1/orgs/{org}/projects/{pid}/issues/{iid}",
                    web::get().to(actix_w2_stub),
                )
                .route("/api/v1/orgs/{org}/billing", web::get().to(actix_w2_stub))
                .route("/api/v1/orgs/{org}/audit", web::get().to(actix_w2_stub))
                .route("/api/v1/orgs/{org}/webhooks", web::get().to(actix_w2_stub))
                .route(
                    "/api/v1/orgs/{org}/webhooks/{wid}",
                    web::get().to(actix_w2_stub),
                )
                .route("/api/v1/teams/{team}/members", web::get().to(actix_w2_stub))
                .route("/api/v1/teams/{team}/roles", web::get().to(actix_w2_stub))
                .route("/api/v1/repos/{owner}/{repo}", web::get().to(actix_w2_stub))
                .route(
                    "/api/v1/repos/{owner}/{repo}/branches",
                    web::get().to(actix_w2_stub),
                )
                .route(
                    "/api/v1/repos/{owner}/{repo}/commits",
                    web::get().to(actix_w2_stub),
                )
                .route(
                    "/api/v1/repos/{owner}/{repo}/pulls",
                    web::get().to(actix_w2_stub),
                )
                .route(
                    "/api/v1/repos/{owner}/{repo}/pulls/{pr}",
                    web::get().to(actix_w2_stub),
                )
                .route(
                    "/api/v1/repos/{owner}/{repo}/releases",
                    web::get().to(actix_w2_stub),
                )
                .route(
                    "/api/v1/repos/{owner}/{repo}/tags",
                    web::get().to(actix_w2_stub),
                )
                .route("/api/v1/deployments/{env}", web::get().to(actix_w2_stub))
                .route(
                    "/api/v1/deployments/{env}/logs",
                    web::get().to(actix_w2_stub),
                )
                .route("/api/v1/metrics/cpu", web::get().to(actix_w2_stub))
                .route("/api/v1/metrics/mem", web::get().to(actix_w2_stub))
                .route("/api/v1/metrics/net", web::get().to(actix_w2_stub))
                .route("/api/v1/metrics/disk", web::get().to(actix_w2_stub))
                .route("/api/v1/alerts", web::get().to(actix_w2_stub))
                .route("/api/v1/alerts/{aid}", web::get().to(actix_w2_stub))
                .route("/api/v1/notifications", web::get().to(actix_w2_stub))
                .route("/api/v1/notifications/{nid}", web::get().to(actix_w2_stub))
                .route("/api/v1/search/users", web::get().to(actix_w2_stub))
                .route("/api/v1/search/repos", web::get().to(actix_w2_stub))
                .route("/api/v1/search/issues", web::get().to(actix_w2_stub))
                .route("/api/v1/admin/stats", web::get().to(actix_w2_stub))
                .route("/api/v1/admin/flags", web::get().to(actix_w2_stub))
                .route("/api/v1/admin/jobs", web::get().to(actix_w2_stub))
                .route("/api/v1/admin/jobs/{jid}", web::get().to(actix_w2_stub))
                .route("/api/v2/health", web::get().to(actix_w2_stub))
                .route("/api/v2/users/{id}", web::get().to(actix_w2_stub))
                .route("/api/v2/orgs/{org}/summary", web::get().to(actix_w2_stub))
                .route("/static/{rest:.*}", web::get().to(actix_w2_stub))
                .route(
                    "/api/v1/orgs/{org}/users/{id}",
                    web::get().to(actix_w2_target),
                ),
            "server-w3" => app.route("/api/v1/echo", web::post().to(actix_w3_echo)),
            "server-w5-ws" => app.route("/ws", web::get().to(actix_w5_ws)),
            other => panic!("unknown mode: {}", other),
        }
    })
    .workers(cores.max(1));

    let bound = server.bind(format!("127.0.0.1:{}", port))?;
    let actual_port = bound.addrs()[0].port();
    write_ready(ready_file, actual_port);
    bound.run().await
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut fw = "axum".to_string();
    let mut mode = "server-w1".to_string();
    let mut port: u16 = 0;
    let mut cores: usize = 1;
    let mut cert = String::new();
    let mut key = String::new();
    let mut ready_file = String::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--fw" => {
                fw = args[i + 1].clone();
                i += 2;
            }
            "--mode" => {
                mode = args[i + 1].clone();
                i += 2;
            }
            "--port" => {
                port = args[i + 1].parse().unwrap();
                i += 2;
            }
            "--cores" => {
                cores = args[i + 1].parse().unwrap();
                i += 2;
            }
            "--cert" => {
                cert = args[i + 1].clone();
                i += 2;
            }
            "--key" => {
                key = args[i + 1].clone();
                i += 2;
            }
            "--ready-file" => {
                ready_file = args[i + 1].clone();
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }

    if fw == "actix" {
        let sys = actix_web::rt::System::new();
        sys.block_on(async move {
            run_actix_server(&mode, port, cores, &cert, &key, &ready_file)
                .await
                .unwrap();
        });
    } else {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(cores.max(1))
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            run_axum_server(&mode, port, &cert, &key, &ready_file).await;
        });
    }
}
