# Getting Started with Perno-Web

**Perno-Web** (`perno_web`) is a high-performance, zero-allocation core web framework in pure Mojo built on [`perno`](https://github.com/IbarraSamuel/perno) (`ac7cc50178a51e2e0470addec370e7dcdba6c921`), [`perno-tls`](https://github.com/IbarraSamuel/perno-tls) (`c1c1f154381430b67554dbcd243e71c448c65790`), and [`perno-http`](https://github.com/IbarraSamuel/perno-http) (`1662d55afd3fe45969815a234c012f9a28a9eb4d`).

> **Related Guides:** [README](../README.md) · [Architecture](architecture.md) · [Security](security.md) · [Compatibility](compatibility.md)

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

`pixi install` compiles `perno_web.mojoc`, `perno_http.mojoc`, `perno_tls.mojoc`, and `perno.mojoc`, and resolves OpenSSL 3.x and `ca-certificates` automatically.

---

## 2. Routing, Typed Extractors & `WebContext`

`Router` and `App` support 0..4 typed extractor parameters (`E1..E(n-1): FromRequestParts`, final `En: FromRequest`), plus `WebContext` (`route_ctx`/`get_ctx`) and raw `Request` (`route_request`/`get_req`) handlers:

```mojo
from std.testing import assert_equal

from perno.bytes import Bytes
from perno.core.stop import StopToken
from perno.io.traits import EagerIo
from perno.service import Service
from perno_http import HeaderId, Method
from perno_web import App, Json, Path, Query, Request, StatusCode, WebContext
from perno_web.spi import WebIo


@fieldwise_init
struct OrgUser(Defaultable, Deinitable, Movable):
    var org: String
    var id: Int


@fieldwise_init
struct Filter(Defaultable, Deinitable, Movable):
    var active: Bool


@fieldwise_init
struct CreateReq(Defaultable, Deinitable, Movable):
    var role: String


@fieldwise_init
struct UserResp(Defaultable, Deinitable, Movable):
    var org: String
    var id: Int
    var active: Bool
    var role: String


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
                body.value.role.copy(),
            )
        ),
    )


def _ctx_route(mut ctx: WebContext[WebIo]) -> String:
    return String("path=", String(from_utf8_lossy=ctx.uri().path().as_span()))


def main() raises:
    var app = App()
    app.post("/orgs/{org}/users/{id}", _update_user)
    app.get_ctx("/ctx", _ctx_route)

    var svc = app^.into_service()
    var io = EagerIo()
    var req = (
        Request.builder()
        .method(Method.POST)
        .uri("/orgs/acme/users/7?active=true")
        .header(HeaderId.CONTENT_TYPE, "application/json")
        .body('{"role":"admin"}')
        .build()
    )
    var resp = svc.call(io, req^, StopToken())
    assert_equal(resp.status, StatusCode.CREATED)
    assert_equal(
        resp.take_body().collect(io),
        Bytes.from_static(
            '{"org":"acme","id":7,"active":true,"role":"admin"}'
        ),
    )
```

---

## 3. Shared `AppState` & Per-Shard `!Send` `ShardState`

Use `app.with_state(...)` for immutable `Copyable & Send` configuration shared across all shards, and `app.with_shard_state[S](...)` for `!Send` per-shard state (e.g., shard-local `HttpClient` pools or counters) initialized once per P-core thread with zero locks:

```mojo
from std.testing import assert_equal

from perno.bytes import Bytes
from perno.core.stop import StopToken
from perno.core.traits import Send
from perno.io.traits import EagerIo
from perno.service import Service
from perno_http import MakeService
from perno_web import App, Request, ShardState, State, StatusCode


@fieldwise_init
struct SharedConfig(Copyable, Deinitable, Movable, Send):
    var env: StaticString


struct LocalCounter(Deinitable, Movable):
    var shard_id: Int
    var hits: Int

    def __init__(out self, shard_id: Int):
        self.shard_id = shard_id
        self.hits = 0


def _stats(
    var cfg: State[SharedConfig], var local: ShardState[LocalCounter]
) -> String:
    local.get_mut().hits += 1
    return String(
        cfg.value.env, ":shard=", local.get().shard_id, ":hits=", local.get().hits
    )


def main() raises:
    var app = App()
    app.with_state(SharedConfig("prod"))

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
```

---

## 4. Cookies, Real-Time WebSockets & Server-Sent Events

`Cookie` defaults to `http_only=True`, `secure=True`, `SameSite.Lax`, and `path="/"`, while `WebSocketUpgrade` and `Sse` provide first-class RFC 6455 WebSockets and streaming SSE responses:

```mojo
from std.testing import assert_equal, assert_true

from perno_web import Cookie, CookieJar, SameSite, SseEvent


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
```

See [`examples/`](../examples) for complete async multi-fiber servers covering WebSockets, SSE, static file serving, and gzip/deflate middleware.
