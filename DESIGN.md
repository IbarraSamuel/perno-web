# `perno-web` — Design & Architecture Specification (`DESIGN.md`)

> **Repository**: `/Users/samuel/coding/mojo/perno-web` (`https://github.com/IbarraSamuel/perno-web`)  
> **Mojo Baseline**: `==1.3.0.dev2026120805`  
> **Pinned Stack**: [`perno`](https://github.com/IbarraSamuel/perno) (`ac7cc50178a51e2e0470addec370e7dcdba6c921`) · [`perno-tls`](https://github.com/IbarraSamuel/perno-tls) (`c1c1f154381430b67554dbcd243e71c448c65790`) · [`perno-http`](https://github.com/IbarraSamuel/perno-http) (`ad352f3ef4ac40c31d4e17fd26368065dc6c12ea`)  
> **License**: Apache-2.0

---

## 1. Architectural Goals & Invariants

`perno-web` is the fourth and final application framework layer of the Perno stack:
1. **Zero Steady-State Heap Allocations (`alloc_spy == 0`)**: Core routed requests (radix matching + middleware + `Bytes`/text/`Json[T]` responses) execute with zero heap allocations after warmup.
2. **Modular Pure-Mojo Subsystems**: Radix routing, JSON codec, RFC 6455 WebSockets (SHA-1 + Base64 + framing + UTF-8), SSE, safe cookies, forms/streaming multipart, static file serving, and RFC 1951/1952 DEFLATE/gzip/zlib compression are implemented natively in pure Mojo with zero C library additions to `conda.recipe`. Unused features add zero runtime cost.
3. **Zero-Vtable `Service` & `Layer` Composition**: `RouterService` (`size_of[RouterService]() <= 256` bytes) and all middleware layers implement `perno.service.Service` / `Layer` directly, composing via static `|` (`WebStackLayer`, `LayeredMakeService`) without dynamic dispatch overhead.
4. **Shared `AppState` & Lock-Free `!Send` `ShardState`**: `App.with_state` shares immutable `Copyable & Send` state across shards; `App.with_shard_state` initializes per-shard `!Send` state via `perno_http.MakeService` once per P-core thread with zero locks or atomics.
5. **Deterministic Simulation (`SimProactor`) & Zero Ambient TLS (`LD-5`)**: All I/O, timers, clocks (`io.io_now_ns()`), and cancellation (`StopToken`) thread explicitly; all `Body.Stream` producers (`Sse`, `ServeDir`) uphold the `H2BodySlot` abort/cleanup contract.

---

## 2. Acyclic Module Architecture

| Module | Layer | Responsibility |
| :--- | :---: | :--- |
| `perno_web/_compat/` | Internal | Isolated Mojo `1.3.0.dev2026120805` shims (`downcast`, `rebind_var`, `forget_deinit`, version constants). |
| `perno_web/error.mojo` | Core | `WebErrorCode`, `WebError`, `Rejection` (zero-alloc static hot-path JSON bodies), `IntoResponse`. |
| `perno_web/scratch.mojo` | Core | `!Send` `LocalRc[T]`, `ResponseScratchPool` (ring of 64 KiB `BytesMut` slabs reclaimed in-place when refcount returns to `1`), inline 32-byte hex `RequestId` formatting. |
| `perno_web/response.mojo` | Core | `WebLimitsConfig`, `PooledIntoResponse`, `BodyLimitAware`, `Html`, `Redirect`, `WithStatus`, `to_http_response_pooled`. |
| `perno_web/extract.mojo` | Core | `WebIo`, `ShardStreamTracker`, `WebUpgradePayload`, `PathParams` (8 inline slots), `RequestParts`, `FromRequestParts`, `FromRequest`, `Path`, `Query`, `Headers`, `State`, `ShardState`, `Extension`, `ConnInfo`, `RawBytes`, `Text`. |
| `perno_web/json.mojo` | Core | Pure-Mojo RFC 8259 `JsonWriter` / `JsonReader`, `JsonCodec` with `reflect[T]` default serialization/deserialization, `Json[T]` implementing `FromRequest`, `IntoResponse`, and `PooledIntoResponse`. |
| `perno_web/router.mojo` | Core | `MethodFilter`, `RouteMeta`, `RouteRecord`, `WebContext`, `RadixTree` (`static > {param} > {*rest}`), `Router` (0..4 typed extractor handlers + `_ctx` + `_req`), `RouterService`, `App`, `AppMakeService`. |
| `perno_web/middleware.mojo` | Core | `LayeredMakeService`, `WebStackLayer`, `RequestIdLayer`/`RequestId`, `BodyLimitLayer`, `SecurityHeadersLayer`, `CorsLayer`, `TimeoutLayer`, `TraceLayer`. |
| `perno_web/server.mojo` | Core | `WebUpgradeHandler` (dispatches `WebUpgradePayload` from `resp.extensions`), `serve`, `serve_tls`, `serve_on_runtime`, `serve_listener`, `serve_tls_listener`. |
| `perno_web/ws.mojo` | Feature | Pure-Mojo SHA-1/Base64, `WsConfig`, `WsCloseCode`, `WsMessage`, `WsFrameCodec`, `WebSocket`, `WsReadHalf`, `WsWriteHalf`, `WebSocketUpgrade`. |
| `perno_web/sse.mojo` | Feature | `SseEvent`, `SseSender`, `Sse` (`text/event-stream` over `Body.Stream` / `H2BodySlot` with immediate abort wakeup). |
| `perno_web/cookies.mojo` | Feature | `SameSite`, RFC 6265 validators, `Cookie` (safe defaults + `__Host-`/`__Secure-` rules), `CookieJar`, `Cookies`. |
| `perno_web/form_multipart.mojo` | Feature | `Form[T]` (`application/x-www-form-urlencoded`) + streaming `MultipartParser`, `Multipart`, `MultipartField`, `UploadedFile`. |
| `perno_web/static_files.mojo` | Feature | `MimeType`, `PathSecurity`, `ServeFile`, `ServeDir` (`Body.Stream`, explicit `Content-Length`, `ETag`, `Range`, traversal/symlink/case checks). |
| `perno_web/compression.mojo` | Feature | Pure-Mojo `Crc32`, `Adler32`, `DeflateEncoder`/`Decoder`, `GzipEncoder`/`Decoder`, `ZlibEncoder`/`Decoder`, `DecompressionLimits`, `CompressionLayer`, `DecompressionLayer`. |
| `perno_web/__init__.mojo` | Facade | Tier-1 curated application prelude (**54** symbols, strictly `<= 55`). |
| `perno_web/spi/__init__.mojo` | Facade | Tier-2 Sans-I/O & systems interface. |
| `perno_web/experimental/__init__.mojo` | Facade | Tier-3 `WebRuntimeStats` and `OpenApiRouteCatalog` metadata introspection. |

---

## 3. Key Mechanisms

### 3.1 `alloc_spy == 0` Steady-State Path
- **Routing (`PathParams`)**: Stores up to 8 `(name: StaticString, start: Int32, len: Int32)` slots inline pointing into `req.uri.path()`'s `ConnReadSlab`-owned `Bytes` buffer.
- **Pooled JSON (`ResponseScratchPool`)**: Each shard owns a `LocalRc[ResponseScratchPool]` with a ring of 32 pre-allocated 64 KiB `BytesMut` slabs. `RouterService` intercepts `PooledIntoResponse` (`Json[T]`, `WithStatus[Json[T]]`, `Tuple[StatusCode, Json[T]]`) and serializes directly via `JsonWriter` into the next slab (`split_to(n).freeze()`). Once `HttpServer` flushes the response, the slab block's refcount returns to `1`, so `BytesMut.reserve()` reclaims it in-place with zero `malloc`/`free`.
- **Body Limit & Request ID Propagation**: `BodyLimitLayer` propagates its limit via the compile-time `BodyLimitAware` trait rather than inserting into `req.extensions`; `RequestIdLayer` formats 32-char hex IDs into `ResponseScratchPool` unless `insert_extension=True` is opted into.

### 3.2 `UpgradedIo` Handshake Handoff (`WebSocketUpgrade` + `WebUpgradeHandler`)
On `101 Switching Protocols`, `perno_http`'s HTTP/1.1 driver builds a metadata-only `Request` without `req.headers` when invoking `UpgradeHandler.on_upgrade(...)`, while preserving `resp.extensions`. `WebSocketUpgrade` therefore validates all RFC 6455 headers during `FromRequest` (rejecting HTTP/2 with `426 Upgrade Required`), stores the `Send & Deinitable` `WebUpgradePayload` inside `resp.extensions`, and `WebUpgradeHandler` extracts and runs it over `UpgradedIo` (preserving `prebuf` draining and split-half `LocalMutex` serialization).

### 3.3 `H2BodySlot` Streaming Producer Cancellation (`Sse` & `ServeDir`)
When a client disconnects or aborts mid-stream, `perno_http.BodyStream.abort()` sets `slot[].aborted = True` and calls `slot[].on_abort_fn(slot[].ctx)`. Both `Sse` and `ServeDir` install an `on_abort_fn` that simultaneously trips a per-stream `StopSource` **and** closes `slot[].channel`, waking any producer fiber blocked on `channel.send(...)` immediately so file handles (`ServeDir`) and `H2BodySlot` retains release deterministically in `finally` / `__deinit__`.
