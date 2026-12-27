# Getting Started with Perno-Web

**Perno-Web** (`perno_web`, **`0.2.0`**) is a high-performance, zero-allocation core web framework in pure Mojo built on [`perno`](https://github.com/IbarraSamuel/perno) (`v1.3.0`), [`perno-tls`](https://github.com/IbarraSamuel/perno-tls) (`v1.3.0`), and [`perno-http`](https://github.com/IbarraSamuel/perno-http) (`v1.3.0`, including sibling `perno-compress` and `perno-ws`).

> **Related Guides:** [README](../README.md) · [Architecture](architecture.md) · [Security](security.md) · [Benchmarks](benchmarks.md) · [Compatibility](compatibility.md) · [Optional `perno_web_mojn`](../perno_web_mojn/README.md)

---

## 1. Installation (Mojo Forge)

Pin Mojo to the exact tested release **`==1.3.0`** (no version ranges):

```toml
[workspace]
name = "my-web-service"
version = "0.1.0"
channels = ["https://prefix.dev/max", "https://prefix.dev/mojo-forge", "https://prefix.dev/conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]

[dependencies]
mojo = "==1.3.0"
perno-web = ">=1.3.3,<1.4"
```

`pixi install` downloads prebuilt `perno_web.mojoc`, `perno_ws.mojoc`, `perno_compress.mojoc`, `perno_http.mojoc`, `perno_tls.mojoc`, and `perno.mojoc` from [Mojo Forge](https://prefix.dev/mojo-forge), and resolves OpenSSL 3.x, `libzstd`, `libbrotli`, and `ca-certificates` automatically with **zero** `mojn` dependency. If you also want `mojn >=1.3.0,<1.4` schema annotations, tagged unions, wire-accurate OpenAPI JSON Schema emission, `MojnNdjson`, `MojnJwtClaims`, or `MojnDoc` + RFC 6901 `query_pointer`, see the optional [`perno_web_mojn`](../perno_web_mojn/README.md) companion package.

---

## 2. Running a Multi-Shard Server (`serve`), Routing, Typed Extractors & `TestClient`

Start a multi-shard HTTP/1.1 + HTTP/2 server with Tier-1 `serve(...)` (or `serve_tls(...)` for HTTPS). Both enable graceful `SIGINT`/`SIGTERM` shutdown drain by default via `RuntimeConfig(enable_signal_handler=True)` — pass `runtime_config=RuntimeConfig(enable_signal_handler=False)` if an embedding host manages signals externally:

```mojo
from perno import RuntimeConfig, SockAddr
from perno_web import (
    App,
    Json,
    Path,
    RequestIdLayer,
    SecurityHeadersLayer,
    serve,
)


@fieldwise_init
struct ItemOut(Deinitable, Movable):
    var id: Int
    var ok: Bool


def _get_item(var id: Path[Int]) -> Json[ItemOut]:
    return Json(ItemOut(id.value, True))


def main() raises:
    var app = App()
    app.get("/items/{id}", _get_item)

    var layers = RequestIdLayer() | SecurityHeadersLayer()
    # Graceful SIGINT/SIGTERM drain is enabled by default; override via
    # `runtime_config=RuntimeConfig(enable_signal_handler=False)` if needed.
    serve(
        app^,
        layers^,
        SockAddr.loopback(8080),
        runtime_config=RuntimeConfig(enable_signal_handler=True),
    )
```

`Router` and `App` support full method parity (`get`, `post`, `put`, `delete`, `patch`, `options`, `head`, `any`, `route`, `route_ctx`, `route_request`) with 0..4 typed extractor parameters (`E1..E(n-1): FromRequestParts`, final `En: FromRequest`).

Upgraded built-in `Json[T]` uses `MaybeUninit[T]` — JSON DTOs do **not** need `Defaultable` — and natively serializes/deserializes structs, `Optional`, `List`, `Dict[String, V]`, `Array[T, N]`, `Tuple`, and fieldless `enum`, while `Query[T]` and `Form[T]` accept optional scalar fields (`Optional[V]`):

```mojo
from std.testing import assert_equal

from perno_web import App, Json, Path, Query, StatusCode, WebContext
from perno_web.spi import TestClient, WebIo


enum UserRole(Copyable, Deinitable, Equatable, Movable):
    case Admin
    case Member


@fieldwise_init
struct OrgUser(Defaultable, Deinitable, Movable):
    var org: String
    var id: Int


@fieldwise_init
struct Filter(Defaultable, Deinitable, Movable):
    var active: Bool
    var limit: Optional[Int]


# Non-Defaultable JSON DTOs!
@fieldwise_init
struct CreateReq(Deinitable, Movable):
    var role: UserRole


@fieldwise_init
struct UserResp(Deinitable, Movable):
    var org: String
    var id: Int
    var active: Bool
    var limit: Optional[Int]
    var role: UserRole


def _update_user(
    var p: Path[OrgUser],
    var q: Query[Filter],
    var body: Json[CreateReq],
) -> Tuple[StatusCode, Json[UserResp]]:
    return (
        StatusCode.CREATED,
        Json(
            UserResp(
                p.value.org.copy(),
                p.value.id,
                q.value.active,
                q.value.limit,
                body.value.role,
            )
        ),
    )


def _ctx_route(mut ctx: WebContext[WebIo]) -> String:
    return String(
        "path=", String(from_utf8_lossy=ctx.uri().path_span())
    )


def main() raises:
    var app = App()
    app.post("/orgs/{org}/users/{id}", _update_user)
    app.get_ctx("/ctx", _ctx_route)

    var client = TestClient.from_app(app^)
    var resp = client.post_json_raw(
        "/orgs/acme/users/7?active=true&limit=25",
        '{"role":"Admin"}',
    )
    assert_equal(resp.status, StatusCode.CREATED)
    assert_equal(
        resp.text(),
        '{"org":"acme","id":7,"active":true,"limit":25,"role":"Admin"}',
    )

    var ctx_resp = client.get("/ctx")
    assert_equal(ctx_resp.status, StatusCode.OK)
    assert_equal(ctx_resp.text(), "path=/ctx")
```

---

## 3. Multi-State (`State`, `StateRef`), `!Send` `ShardState` & Typed Handler Errors

- Call `app.with_state(...)` multiple times with distinct `Copyable & Send` types; extract with `State[S]` (copied) or **`StateRef[S]`** (zero-copy borrowed view, zero per-request clone).
- Call `app.with_shard_state[S](...)` with a `Send & Sync` factory for per-shard `!Send` state initialized once per P-core thread with zero locks.
- Any handler raising an `IntoResponse` type (such as `Rejection`, `WebError`, or a custom domain error implementing `IntoResponse`) is mapped via typed dispatch rather than generic error-string parsing:

```mojo
from std.testing import assert_equal

from perno import StopToken
from perno.bytes import Bytes
from perno.service import MakeService, Service
from perno.spi import EagerIo, Send
from perno_web import (
    App,
    Rejection,
    Request,
    ShardState,
    StateRef,
    StatusCode,
)


@fieldwise_init
struct SharedConfig(Copyable, Deinitable, Movable, Send):
    var env: StaticString


@fieldwise_init
struct QuotaConfig(Copyable, Deinitable, Movable, Send):
    var max_hits: Int


struct LocalCounter(Deinitable, Movable):
    var shard_id: Int
    var hits: Int

    def __init__(out self, shard_id: Int):
        self.shard_id = shard_id
        self.hits = 0


def _stats(
    var cfg: StateRef[SharedConfig],
    var quota: StateRef[QuotaConfig],
    var local: ShardState[LocalCounter],
) raises Rejection -> String:
    if local.get().hits >= quota.get().max_hits:
        raise Rejection.forbidden("shard quota exceeded")
    local.get_mut().hits += 1
    return String(
        cfg.get().env,
        ":shard=",
        local.get().shard_id,
        ":hits=",
        local.get().hits,
    )


def main() raises:
    var app = App()
    app.with_state(SharedConfig("prod"))
    app.with_state(QuotaConfig(2))

    def _init_shard(shard_idx: Int) -> LocalCounter:
        return LocalCounter(shard_idx)

    app.with_shard_state[LocalCounter](_init_shard)
    app.get("/stats", _stats)

    var make_svc = app^.into_make_service()
    var svc = make_svc.make_service(0)
    var io = EagerIo()

    var r1 = svc.call(io, Request.get("/stats"), StopToken())
    assert_equal(r1.status, StatusCode.OK)
    assert_equal(
        r1.take_body().collect(io), Bytes.from_static("prod:shard=0:hits=1")
    )

    var r2 = svc.call(io, Request.get("/stats"), StopToken())
    assert_equal(
        r2.take_body().collect(io), Bytes.from_static("prod:shard=0:hits=2")
    )

    var r3 = svc.call(io, Request.get("/stats"), StopToken())
    assert_equal(r3.status, StatusCode.FORBIDDEN)
```

---

## 4. Middleware `|` Stacking (`StackLayer`) & Per-Route `Router.layer`

All middleware layers implement `perno.service.Layer & Send & Sync` and compose statically via `|` (`perno.service.StackLayer`). Wrap an entire service stack (`svc | layer_a | layer_b` or `LayeredMakeService(app^.into_make_service(), layer_a | layer_b)`) or apply a layer selectively to a sub-router with `Router.layer(...)` before `nest`/`merge`:

```mojo
from std.testing import assert_equal, assert_false, assert_true

from perno_http import HeaderId
from perno_web import (
    App,
    RequestIdLayer,
    Router,
    SecurityHeadersLayer,
    StatusCode,
)
from perno_web.spi import TestClient


def _pub() -> StaticString:
    return "public"


def _admin() -> StaticString:
    return "admin"


def main() raises:
    var admin = Router()
    admin.get("/panel", _admin)
    admin.layer(SecurityHeadersLayer())

    var app = App()
    app.get("/public", _pub)
    app.nest("/admin", admin^)

    var stack = app^.into_service() | RequestIdLayer()
    var client = TestClient(stack^)

    var r_pub = client.get("/public")
    assert_equal(r_pub.status, StatusCode.OK)
    assert_true(Bool(r_pub.header(HeaderId.X_REQUEST_ID)))
    assert_false(Bool(r_pub.header(HeaderId.X_CONTENT_TYPE_OPTIONS)))

    var r_adm = client.get("/admin/panel")
    assert_equal(r_adm.status, StatusCode.OK)
    assert_true(Bool(r_adm.header(HeaderId.X_REQUEST_ID)))
    assert_equal(
        r_adm.header_str(HeaderId.X_CONTENT_TYPE_OPTIONS).or_else(""),
        "nosniff",
    )
```

---

## 5. Cookies, Real-Time SSE/WebSockets & Live TLS Reload (`TlsReloadHandle` / mTLS `ConnInfo`)

- `Cookie` defaults to `http_only=True`, `secure=True`, `SameSite.Lax`, and `path="/"`.
- `Sse` and `WebSocketUpgrade` stream natively over `perno_http.BodyChannel` and `perno_http.UpgradedIo`.
- For HTTPS / mTLS servers, pass a borrowed `TlsAcceptor` to `serve_tls` / `serve_tls_on_runtime` and keep a `TlsReloadHandle` (`Send + Sync + Copyable`) to hot-reload certs/SNI/ALPN/OCSP (`.reload(...)`) or rotate session ticket keys (`.rotate_ticket_keys_random()`) without dropping active connections. Handlers inspect 14 typed TLS/mTLS attributes directly on `ConnInfo`:

```mojo
from std.testing import assert_equal, assert_true

from perno_web import (
    App,
    ConnInfo,
    Cookie,
    CookieJar,
    SameSite,
    SseEvent,
)
from perno_web.spi import TlsReloadHandle


def _whoami(var ci: ConnInfo) -> String:
    if not ci.is_tls():
        return "plain"
    var sni = ci.sni().or_else("none")
    var subj = ci.peer_subject().or_else("anonymous")
    return String(
        "tls|sni=",
        sni,
        "|verified=",
        ci.peer_verified(),
        "|subject=",
        subj,
    )


def main() raises:
    var jar = CookieJar()
    jar.add(
        Cookie.create(
            "__Host-sid",
            "abc123",
            same_site=Optional(SameSite.Strict),
        )
    )
    assert_equal(jar.outgoing_len(), 1)

    var ev = SseEvent().event("msg").id("1").data("hello\nworld")
    var encoded = ev.encode()
    var s = String(from_utf8_lossy=encoded.as_span())
    assert_true(Bool(s.find("data: hello\ndata: world\n\n")))

    # Register an mTLS-aware handler (see examples/tls_mtls_reload.mojo for full live TLS reload)
    var app = App()
    app.get("/whoami", _whoami)
    _ = app^
```

---

## 6. v0.2 Feature Facades (`openapi`, `security`, `auth`, `session`, `metrics`, `stream`)

All v0.2 production batteries live in six allowlisted facades while keeping the root `perno_web` prelude at **55/55** (`+0` growth):

- **`perno_web.openapi`**: `OpenApiBuilder.from_app(app, OpenApiInfo("My API", "0.2.0"))` generates OpenAPI 3.1.0 JSON at startup and mounts cached `GET /openapi.json` (`alloc_spy == 0`), plus opt-in CSP-hardened `OpenApiDocsRouter`.
- **`perno_web.security`**: `TrustedProxyLayer` (default-deny CIDR allowlist, multi-header `Forwarded`/`X-Forwarded-For` peeling), `RateLimitLayer` (`alloc_spy == 0` GCRA/TokenBucket), and zero-body-buffering `CsrfLayer` + `CsrfToken`.
- **`perno_web.auth` & `perno_web.session`**: Pure-Mojo `HS256`/`EdDSA` JWT (`JwtKeyRing`, `JwtSigner`, `JwtAuth[Claims]`, `VerifiedJwt`), `BearerAuth`, constant-time `ApiKeyAuth`, `CookieKeyRing`, `SignedCookieJar`, `EncryptedCookieJar` (`XChaCha20-Poly1305`), `InMemorySessionStore`, and `SessionLayer`/`Session`.
- **`perno_web.metrics`**: `MetricsRegistry` + `App.with_metrics(reg)` + `MetricsLayer` serving all-shard TSan-clean Prometheus `/metrics`.
- **`perno_web.stream`**: `Ndjson[T]`, `NdjsonStream`, `NdjsonSender[T]`, and `NdjsonResponse` with pre-`\n` `413` caps.

```mojo
from std.testing import assert_equal, assert_true

from perno_web import App, Json, Path, StatusCode
from perno_web.metrics import MetricsLayer, MetricsRegistry
from perno_web.openapi import OpenApiBuilder, OpenApiInfo
from perno_web.spi import TestClient


@fieldwise_init
struct ItemResp(Deinitable, Movable):
    var id: Int
    var ok: Bool


def _get_item(var id: Path[Int]) -> Json[ItemResp]:
    return Json(ItemResp(id.value, True))


def main() raises:
    var metrics = MetricsRegistry()
    var app = App()
    app.with_metrics(metrics)
    app.get("/items/{id}", _get_item)

    var spec = OpenApiBuilder.from_app(
        app, OpenApiInfo(String("Demo API"), String("0.2.0"))
    )
    spec.mount(app)

    var svc = MetricsLayer(
        metrics, scrape_path=Optional(StaticString("/metrics"))
    ).layer(app^.into_service())
    var client = TestClient(svc^)

    assert_equal(client.get("/items/7").status, StatusCode.OK)
    var oa = client.get("/openapi.json")
    assert_equal(oa.status, StatusCode.OK)
    assert_true('"openapi":"3.1.0"' in oa.text())

    var prom = client.get("/metrics")
    assert_equal(prom.status, StatusCode.OK)
    assert_true("perno_web_routes_matched_total" in prom.text())
```

See [`examples/`](../examples) for standalone runnable servers covering Tier-1 `serve()`/`serve_tls()` ([`examples/serve_http_and_tls.mojo`](../examples/serve_http_and_tls.mojo)), `TestClient`, non-`Defaultable` JSON & `StateRef`, v0.2 production batteries ([`examples/production_api_v02.mojo`](../examples/production_api_v02.mojo): OpenAPI 3.1, `HS256` JWT, `TrustedProxyLayer`, `RateLimitLayer`, `CsrfLayer`, `SessionLayer`, Prometheus `/metrics`, & NDJSON), HTTP/1.1 & RFC 8441 HTTP/2 WebSockets (`permessage-deflate`, `WsHeartbeat`, `close_timeout`, `into_split(io)`) & SSE (`BodyChannel`), async TOCTOU-free `ServeDir` + `zstd`/`br`/`gzip` compression, live mTLS `TlsReloadHandle`, and optional [`examples/mojn_companion.mojo`](../examples/mojn_companion.mojo). (`EdDSA` JWT is exercised in `tests/`.)
