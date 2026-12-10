# Getting Started with Perno-Web

**Perno-Web** (`perno_web`) is a high-performance, zero-allocation core web framework in pure Mojo built on [`perno`](https://github.com/IbarraSamuel/perno) (`6a7602876f91839944de0cf213e66b7d03b66d2f`), [`perno-tls`](https://github.com/IbarraSamuel/perno-tls) (`120513f343a4ad521a07f4e10907510b23179f83`), and [`perno-http`](https://github.com/IbarraSamuel/perno-http) (`41347af2ba6754e33bddb348e4842d3b9912bd85`).

> **Related Guides:** [README](../README.md) · [Architecture](architecture.md) · [Security](security.md) · [Compatibility](compatibility.md) · [Optional `perno_web_mojn`](../perno_web_mojn/README.md)

---

## 1. Installation (`pixi-build-mojo`)

Pin Mojo to the exact tested nightly **`==1.3.0.dev2026120805`** (no version ranges):

```toml
[workspace]
name = "my-web-service"
version = "0.1.0"
channels = ["https://conda.modular.com/max-nightly/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0.dev2026120805"
perno-web = { git = "https://github.com/IbarraSamuel/perno-web", rev = "<commit-sha>" }
```

`pixi install` compiles `perno_web.mojoc`, `perno_http.mojoc`, `perno_tls.mojoc`, and `perno.mojoc`, and resolves OpenSSL 3.x and `ca-certificates` automatically with **zero** `mojn` dependency. If you also want `mojn` v0.3 schema annotations, tagged unions, or `MojnDoc` + RFC 6901 `query_pointer`, see the optional [`perno_web_mojn`](../perno_web_mojn/README.md) companion package.

---

## 2. Routing, Typed Extractors, Non-`Defaultable` JSON & `TestClient`

`Router` and `App` support full method parity (`get`, `post`, `put`, `delete`, `patch`, `options`, `head`, `any`, `route`, `route_ctx`, `route_request`) with 0..4 typed extractor parameters (`E1..E(n-1): FromRequestParts`, final `En: FromRequest`).

Upgraded built-in `Json[T]` uses `MaybeUninit[T]` — JSON DTOs do **not** need `Defaultable` — and natively serializes/deserializes structs, `Optional`, `List`, `Dict[String, V]`, `Array[T, N]`, `Tuple`, and fieldless `__enum`, while `Query[T]` and `Form[T]` accept optional scalar fields (`Optional[V]`):

```mojo
from std.testing import assert_equal

from perno_web import App, Json, Path, Query, StatusCode, WebContext
from perno_web.spi import TestClient, WebIo


__enum UserRole(Copyable, Deinitable, Equatable, Movable):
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

See [`examples/`](../examples) for complete async servers covering `TestClient`, non-`Defaultable` JSON & `StateRef`, WebSockets (`close_timeout`, `into_split(io)`), SSE (`BodyChannel`), async TOCTOU-free `ServeDir` + streaming compression, live mTLS `TlsReloadHandle`, and optional [`examples/mojn_companion.mojo`](../examples/mojn_companion.mojo).
