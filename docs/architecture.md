# Architecture & Zero-Allocation Memory Lifecycle

`perno-web` achieves **`alloc_spy == 0`** in steady-state routed HTTP/1.1 and HTTP/2 request/response processing by combining zero-copy `RadixTree` matching over `Uri.path_span()`, compact `RouterService <= 256 B`, `BytesSlabPool`-backed shard-local `ResponseScratchPool` slab recycling, static zero-vtable `perno.service.Layer` composition, and lock-free `!Send` `ShardState`.

Every core module in `perno_web/` imports strictly public Tier-1/Tier-2 upstream facades (`perno`, `perno.{spi,bytes,io,resilience,introspect,service}`, `perno_tls`, `perno_http`, `perno_http.spi`, `perno_compress`, `perno_ws`) — zero private upstream imports (statically enforced by `pixi run test-prelude`).

> **Related Guides:** [README](../README.md) · [Getting Started](getting-started.md) · [Security](security.md) · [Benchmarks](benchmarks.md) · [Compatibility](compatibility.md) · [Optional `perno_web_mojn`](../perno_web_mojn/README.md) · [Design](../DESIGN.md)

---

## 1. Zero-Alloc Routing, `PathParams` & Compact `RouterService`

- **`RadixTree` (`perno_web.spi`):** Dispatches directly over borrowed `req.uri.path_span()` (zero `Bytes` copy) with strict precedence at every node: `1. static segment` > `2. named parameter ({id})` > `3. terminal wildcard ({*rest})`. Unmatched methods on a matched path produce `405 Method Not Allowed` with an accurate `Allow` header, and automatic `HEAD -> GET` fallback preserves the full `Content-Length` header while discarding the response body.
- **`PathParams` (8 Inline Slots):** Stores up to 8 `(name: StaticString, start: Int32, len: Int32)` slots inline pointing directly into `req.uri.path_span()` — zero `Dict`/`List` heap allocations for `<= 8` parameters.
- **Compact `RouterService` (`<= 256 B`):** Immutable routes, `RadixTree`, `WebLimitsConfig`, and type-keyed `AppState` slots live in a shared `ArcPointer[_RouterInner]` held inside a per-shard `perno.LocalRc[_ShardRuntime]` (which also houses `ResponseScratchPool`, `ShardStreamTracker`, per-shard `Router.layer` service instances, and `!Send` `ShardState` slots). A compile-time `comptime assert size_of[RouterService]() <= 256` guards stack compactness, and HTTP/2 stream cloning increments only a non-atomic local refcount.
- **Atomic `Router.nest` / `Router.merge` & Per-Route `Router.layer`:** `nest` and `merge` atomically preserve `fallback_handler`, explicit `WebLimitsConfig`, `AppState`, and per-route `layer()` specs without mutating partial state on route conflicts.
- **OpenAPI 3.1 Introspection (`perno_web.openapi` & `RouteRecord.schema_fn`):** Every route stores `RouteMeta` plus an optional 8-byte thin `schema_fn` capturing `E1..E4` and `R` at registration time (zero hot-path cost). `OpenApiBuilder.from_app` / `from_router` reflects schemas at startup with `visiting` cycle & `max_depth = 32` guards, deduplicates typed `Path[T]` parameters, supports `SchemaRegistry.register_raw_schema` for `perno_web_mojn`, and serves cached `Bytes` on `GET /openapi.json` at `alloc_spy == 0`.
- **All-Shard Metrics (`perno_web.metrics`):** `MetricsRegistry` allocates `@align(128)` cache-line-padded per-shard slots indexed by `io.io_shard_id()` with relaxed `Atomic[UInt64]` scalar counters and per-shard synchronized `perno.introspect.HdrLatencyHistogram` (`sum_ns`, `count_le_ns`). `App.with_metrics(reg)` + `MetricsLayer(reg, scrape_path=Optional(StaticString("/metrics")))` run at `alloc_spy == 0` with TSan-clean multi-shard Prometheus scrapes while preserving `size_of[RouterService]() <= 256 B`.

---

## 2. Upgraded Built-In JSON, `ResponseScratchPool` & `perno.LocalRc`

- **`perno.LocalRc[T]` (re-exported in `perno_web.spi`):** Non-atomic, explicitly `!Send` reference-counted pointer used by `RouterService`, `RequestIdService`, and `ResponseScratchPool` with zero cross-core atomic contention.
- **`ResponseScratchPool` (`perno_web.spi`):** Pre-allocates a ring of 32 `BytesMut(65536)` slabs from `perno.bytes.BytesSlabPool` per shard:
  - `Json[T]`, `WithStatus[Json[T]]`, and `Tuple[StatusCode, Json[T]]` (plus `Mojn[T]` / `MojnPretty[T]` / `MojnDoc` in `perno_web_mojn`) implement `PooledIntoResponse`. `RouterService` intercepts them and writes UTF-8 JSON directly into the next slab (`split_to(n).freeze()`).
  - Once `HttpServer` flushes the response and drops `Bytes`, the block's refcount returns to `1`, so `BytesMut.reclaim_if_unique()` reclaims the exact 64 KiB slab in place with zero `malloc`/`free`.
- **Upgraded `perno_web/json.mojo` (Option A Zero-Dep Default):**
  - `MaybeUninit[T]` deserialization drops `Defaultable` on JSON DTOs while cleaning up partially initialized fields on error.
  - Borrowed `Span[UInt8]` struct-key and enum-variant matching avoids per-key `String` allocations.
  - Portable 16-byte SIMD string scanning & escaping (`pack_bits` + `count_trailing_zeros`).
  - Zero-alloc fast 2-digit LUT `itoa`, pure-integer Dragonbox `Float64` formatting, and exact Clinger + Eisel-Lemire + stack-`Decimal` `Float64` parsing (`perno_web/_json_num.mojo`).
  - Reflection serde for structs, `Optional`, `List`, `Dict[String, V]`, `Array[T, N]`, `Tuple`, fieldless `enum`, and custom `JsonCodec`, with `line:col` and field-path diagnostics on cold error paths.

```mojo
from std.testing import assert_equal

from perno.bytes import Bytes
from perno.spi import EagerIo
from perno_web import Json, StatusCode
from perno_web.spi import ResponseScratchPool, to_http_response_pooled


@fieldwise_init
struct PingOut(Deinitable, Movable):
    var ok: Bool
    var code: Int
    var latency_ms: Float64


def main() raises:
    var io = EagerIo()
    var pool = ResponseScratchPool(shard_id=0)
    var resp = to_http_response_pooled(
        (StatusCode.OK, Json(PingOut(True, 200, 0.25))), pool
    )
    assert_equal(resp.status, StatusCode.OK)
    assert_equal(
        resp.take_body().collect(io),
        Bytes.from_static('{"ok":true,"code":200,"latency_ms":0.25}'),
    )
```

---

## 3. Canonical `perno.service` Middleware, `WebIo = AnyIo` & Multi-Shard Lifecycle

- **`WebIo = perno.spi.AnyIo` (16 B):** Type-erased `Io` capability used at dynamic-dispatch boundaries (`WebContext[WebIo]`, `WebUpgradeHandler`, `Sse`, `ServeDir`) without fat-vtable bloat.
- **Canonical `perno.service` Composition:** All middleware layers (`RequestIdLayer`, `CorsLayer`, `BodyLimitLayer`, `TimeoutLayer`, `SecurityHeadersLayer`, `TraceLayer`, `CompressionLayer`, `DecompressionLayer`, `TrustedProxyLayer`, `RateLimitLayer`, `CsrfLayer`, `SessionLayer`, `MetricsLayer`) implement `perno.service.Layer & Copyable & Deinitable & Send & Sync` and compose statically via `|` (`perno.service.StackLayer`, `perno.service.LayeredMakeService`). `RateLimitLayer` pre-allocates a per-shard open-addressed LRU table (`max_entries = 65_536`, `alloc_spy == 0`) over `perno.resilience.{GcraRateLimiter, TokenBucket}.check(io.io_now_ns())` (with an optional striped cross-shard mode).
- **Per-Shard Initialization & Deterministic DST (`layer_for_shard`):** `RequestIdLayer` implements `layer_for_shard(shard_id)` so every P-core shard receives a unique shard tag and seeds its epoch salt via `io.io_fill_random(...)` (OS CSPRNG in production, deterministic under `SimProactor` DST) while emitting 32-char hex IDs from its shard-local `ResponseScratchPool` (`alloc_spy == 0`).
- **Zero-Alloc Cancellation (`TimeoutStopGuard`):** `TimeoutLayer` uses `perno.TimeoutStopGuard` on the request stack rather than heap-allocating per-request timers.
- **Body Limit Propagation (`BodyLimitAware`):** `BodyLimitLayer` propagates its limit at compile time without allocating in `req.extensions`.
- **Graceful Shutdown Drain (`on_shard_shutdown`):** Every middleware `Service`, `LayeredMakeService`, and `RouterService` forwards `on_shard_shutdown(io)`, calling `ShardStreamTracker.wait_all(io)` to cancel and join all active `Sse`, `ServeDir`, and streaming `CompressionLayer` producers cleanly before shard exit.

---

## 4. `UpgradedIo` Handoff, `BodyChannel` Streaming, Async `ServeDir` & Live TLS Reload

- **WebSockets (`WebSocketUpgrade` over `perno_ws`):** Supports both HTTP/1.1 `101` (`WebUpgradeSlot` in preserved `req.extensions` -> `UpgradedIo`) and RFC 8441 HTTP/2 Extended CONNECT (`200 OK`, `Sec-WebSocket-Version: 13`, no `Sec-WebSocket-Key` -> `H2StreamIo` over `BodyChannel` tracked by `ShardStreamTracker`), RFC 7692 `permessage-deflate`, virtual-clock `WsHeartbeat`, SIMD XOR unmasking, bounded `close()` timeouts, and slab-backed full-duplex `into_split(io)`.
- **Tier-1 `BodyChannel` Streaming (`Sse`, `NdjsonResponse`, `ServeDir`, & `CompressionLayer`):**
  - `Sse.spawn_ctx`, `NdjsonResponse.spawn_ctx` (`perno_web.stream`), `ServeDir` (using a 4-slab `BytesMut` ring buffer), and streaming `CompressionLayer` (`zstd` level 3, Brotli `br` quality 4, `gzip`, `deflate` over `perno_compress`, `Cache-Control: no-transform` + `NoCompression` BREACH opt-out, `text/event-stream` bypass, `weaken_etag`, `Vary: Accept-Encoding`) all run over Tier-1 `perno_http.BodyChannel` (`(BodySender, Body)`).
  - Producers monitor `sender.peer_stop_token()` for immediate client-disconnect wakeup and shard-scoped `ShardStreamTracker.stop_token()` for graceful shutdown — never aliasing request-scoped `StopToken`s (like `TimeoutLayer`'s stack-pinned `TimeoutStopGuard`) into long-lived channels.
- **Async Multipart Disk Spooling (`SpoolFile`):** `Multipart` delegates framing to `perno_http.spi.MultipartParser` and optionally spills parts past `disk_spool_threshold` off-reactor via `File.create_unique_at(dirfd, mode=0o600)` (`O_EXCL`/`O_NOFOLLOW`), enforcing `max_disk_bytes` / `max_open_spool_files` and running explicit `SpoolFile.async_cleanup(io)` on every error and disconnect path (`strict_fds=True`).
- **Async TOCTOU-Free `ServeDir` & `ServeFile.sendfile_to`:** Uses off-reactor `perno.spi.canonicalize(io, ...)`, dirfd `File.open_dir` / `open_dir_at` / `open_at` with `O_DIRECTORY`/`O_NOFOLLOW`, `File.metadata(io)` (`io_fstat`), RFC 9110 codecs from `perno_http.spi` (`If-None-Match`, `If-Range`, `Range`, `Content-Range`, IMF-fixdate), and `ServeFile.sendfile_to`.
- **Live TLS Reload & Typed mTLS `ConnInfo`:** `TlsReloadHandle` shares the wait-free atomic snapshot controller of `TlsAcceptor` (borrowed by `serve_tls` / `serve_tls_on_runtime`) for zero-downtime `.reload()`, `.rotate_ticket_keys()`, and `.rotate_ticket_keys_random()`, while `ConnInfo` exposes 14 typed peer/TLS/mTLS accessors.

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
