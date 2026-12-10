# Architecture & Zero-Allocation Memory Lifecycle

`perno-web` achieves **`alloc_spy == 0`** in steady-state routed HTTP/1.1 and HTTP/2 request/response processing by combining `RadixTree` inline path capture, shard-local `ResponseScratchPool` slab recycling, static zero-vtable `Layer` composition, and lock-free `!Send` `ShardState`.

> **Related Guides:** [Getting Started](getting-started.md) · [Security](security.md) · [Compatibility](compatibility.md) · [Design](../DESIGN.md)

---

## 1. Zero-Alloc Routing & `PathParams`

- **`RadixTree` (`perno_web.spi`):** Dispatches routes deterministically with strict precedence at every node: `1. static segment` > `2. named parameter ({id})` > `3. terminal wildcard ({*rest})`. Unmatched methods on a matched path automatically produce `405 Method Not Allowed` with an accurate `Allow` header (including `HEAD` fallback when `GET` is registered).
- **`PathParams` (8 Inline Slots):** Stores up to 8 `(name: StaticString, start: Int32, len: Int32)` slots inline pointing directly into `req.uri.path()`'s `ConnReadSlab`-owned `Bytes` buffer — zero `Dict`/`List` heap allocations for `<= 8` parameters.
- **v0.2 OpenAPI Metadata Hooks (`RouteMeta`, `RouteRecord`, `OpenApiRouteCatalog`):** Every route stores `RouteMeta` (`summary`, `description`, `tag`, `deprecated`, `request_type`, `response_type`) in `Router.route_records()` and is inspectable via `perno_web.experimental.OpenApiRouteCatalog` without schema-generation overhead in v0.1.

---

## 2. Shard-Local `ResponseScratchPool` & `LocalRc`

- **`LocalRc[T]` (`perno_web.spi`):** Non-atomic, explicitly `!Send` reference-counted pointer allowing `RouterService` to satisfy `perno_http`'s `Service: Copyable & Deinitable` contract for HTTP/2 stream cloning (`size_of[RouterService]() <= 256` bytes) without atomic contention.
- **`ResponseScratchPool` (`perno_web.spi`):** Maintains a ring of pre-allocated `BytesMut(65536)` slabs per shard:
  - `Json[T]` and `WithStatus[Json[T]]` implement `PooledIntoResponse`. `RouterService` intercepts `PooledIntoResponse` responses and serializes UTF-8 JSON directly into the next slab via `JsonWriter` (`split_to(n).freeze()`).
  - `RequestIdLayer` formats 32-char hex request IDs directly into the shard-local `ResponseScratchPool`.
  - Once `HttpServer` flushes the response and drops `Bytes`, the block's refcount returns to `1`, so `BytesMut.reserve()` reclaims the slab in-place with zero `malloc`/`free` calls.

```mojo
from std.testing import assert_equal

from perno.bytes import Bytes
from perno.io.traits import EagerIo
from perno_web import Json, StatusCode
from perno_web.spi import ResponseScratchPool, to_http_response_pooled


@fieldwise_init
struct PingOut(Defaultable, Deinitable, Movable):
    var ok: Bool
    var code: Int


def main() raises:
    var io = EagerIo()
    var pool = ResponseScratchPool(shard_id=0)
    var resp = to_http_response_pooled(
        (StatusCode.OK, Json(PingOut(True, 200))), pool
    )
    assert_equal(resp.status, StatusCode.OK)
    assert_equal(
        resp.take_body().collect(io),
        Bytes.from_static('{"ok":true,"code":200}'),
    )
```

---

## 3. Zero-Vtable `Layer` Middleware & `MakeService` Sharding

All middleware layers implement `perno.service.Layer & Copyable & Deinitable & Send` and compose statically via `|`:
- `BodyLimitLayer` propagates limits via the compile-time `BodyLimitAware` trait without allocating in `req.extensions`.
- `RequestIdLayer(insert_extension=False)` emits `x-request-id` using `ResponseScratchPool` (`alloc_spy == 0`), keeping `req.extensions` empty unless `insert_extension=True` is requested.
- `LayeredMakeService[AppMakeService, L]` wraps per-shard `AppMakeService` instances cleanly across all P-core threads in `serve` / `serve_tls`.

---

## 4. `UpgradedIo` Handoff & `BodyChannel` Streaming Contract

- **WebSockets (`WebSocketUpgrade` + `WebUpgradeHandler`):** `perno_http`'s HTTP/1.1 server preserves `req.headers` and `req.extensions` across `101 Switching Protocols` handoffs. `WebSocketUpgrade` validates RFC 6455 headers during `FromRequest`, stores `WebUpgradeSlot` in `req.extensions`, and `perno_web.spi.WebUpgradeHandler` invokes the registered callback over `UpgradedIo` (draining `prebuf`, supporting bounded `close()` timeouts, and slab-backed `into_split(io)`).
- **Streaming Producers (`Sse`, `ServeDir`, & `CompressionLayer`):** All use Tier-1 `perno_http.BodyChannel` (`(BodySender, Body)`) with bounded backpressure, immediate `peer_stop_token()` cancellation on client disconnect, and graceful `on_shard_shutdown` draining.

---

## 5. Tier-3 Diagnostics (`perno_web.experimental`)

```mojo
from std.testing import assert_equal

from perno_web import App, RouteMeta
from perno_web.experimental import OpenApiRouteCatalog, WebRuntimeStats


def _ok() -> StaticString:
    return "ok"


def main() raises:
    var app = App()
    app.get(
        "/health",
        _ok,
        RouteMeta("Health probe", "Liveness probe", "ops", False, "", ""),
    )
    var catalog = OpenApiRouteCatalog.from_app(app)
    assert_equal(len(catalog), 1)
    assert_equal(catalog.entries[0].pattern, "/health")

    var stats = WebRuntimeStats()
    stats.record_match()
    assert_equal(stats.routes_matched, UInt64(1))
```
