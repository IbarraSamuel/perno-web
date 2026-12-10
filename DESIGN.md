# `perno-web` — Design & Architecture Specification (`DESIGN.md`)

> **Repository**: `/Users/samuel/coding/mojo/perno-web` (`https://github.com/IbarraSamuel/perno-web`)  
> **Mojo Baseline**: `==1.3.0.dev2026120805`  
> **Pinned Core Stack**: [`perno`](https://github.com/IbarraSamuel/perno) (`6a7602876f91839944de0cf213e66b7d03b66d2f`) · [`perno-tls`](https://github.com/IbarraSamuel/perno-tls) (`120513f343a4ad521a07f4e10907510b23179f83`) · [`perno-http`](https://github.com/IbarraSamuel/perno-http) (`41347af2ba6754e33bddb348e4842d3b9912bd85`)  
> **Optional Companion (`[feature.mojn]`)**: [`mojn`](https://github.com/IbarraSamuel/mojn) (`b9a3fe647d0677ddf455a9ab76d43bced5428f0a`) via [`perno_web_mojn/`](perno_web_mojn/README.md)  
> **License**: Apache-2.0

---

## 1. Architectural Goals & Invariants

`perno-web` is the fourth and final application framework layer of the Perno stack:
1. **Zero Steady-State Heap Allocations (`alloc_spy == 0`)**: Core routed requests (radix matching over `Uri.path_span()`, `PathParams` with 8 inline slots, `RequestIdLayer`, middleware, and pooled `Json[T]` responses via `ResponseScratchPool`) execute with zero steady-state heap allocations (`count() == 0`, `thread_count() == 0`).
2. **Modular Pure-Mojo Subsystems & Zero Extra C Libraries**: Radix routing, upgraded RFC 8259 JSON (`MaybeUninit`, Eisel-Lemire/Dragonbox, SIMD escaping), RFC 6455 WebSockets (SHA-1 + Base64 + SIMD XOR unmasking + framing + UTF-8), SSE, safe cookies, forms/streaming multipart, async TOCTOU-free static files, and RFC 1951/1952/1950 DEFLATE/gzip/zlib compression run natively in pure Mojo. Core `perno-web` depends on **zero** optional JSON libraries (`mojn` lives strictly in the opt-in sibling `perno_web_mojn/` package).
3. **Zero-Vtable `perno.service` Composition & Compact `RouterService`**: `RouterService` (`comptime assert size_of[RouterService]() <= 256`) wraps `ArcPointer[_RouterInner]` inside `perno.LocalRc[_ShardRuntime]`. All 6 core middleware layers plus `CompressionLayer` and `DecompressionLayer` implement `perno.service.Layer & Send & Sync`, compose via canonical `perno.service.StackLayer` (`|`) and `LayeredMakeService`, specialize per shard via `layer_for_shard(shard_id)`, and drain cleanly via `on_shard_shutdown(io)`.
4. **Type-Keyed Multi-State & Lock-Free `!Send` `ShardState`**: `App.with_state` stores arbitrary distinct `Copyable & Send` state types accessed via `State[S]` or zero-copy `StateRef[S]`; `App.with_shard_state[S]` initializes per-shard `!Send` state via `Send & Sync` factory closures once per P-core thread with zero locks or atomics.
5. **Deterministic Simulation (`SimProactor`), Zero Ambient TLS (`LD-5`), & Zero Private Upstream Imports**: All I/O (`WebIo = perno.spi.AnyIo`), clocks (`io.io_now_ns()`), randomness (`io.io_fill_random(...)`), timers (`TimeoutStopGuard`), and cancellation (`StopToken`) thread explicitly. All 16 core modules import exclusively public Tier-1/Tier-2 upstream facades (`perno`, `perno.{spi,bytes,service}`, `perno_tls`, `perno_http`, `perno_http.spi`).

---

## 2. Acyclic Module Architecture

### 2.1 Core Package (`perno_web/`)

| Module | Layer | Responsibility |
| :--- | :---: | :--- |
| `perno_web/_compat/` | Internal | Isolated Mojo `1.3.0.dev2026120805` shims (`downcast`, `rebind_var`, `forget_deinit`, version constants). |
| `perno_web/_json_num.mojo` | Internal | Zero-alloc fast 2-digit LUT `itoa`, pure-integer Dragonbox `Float64` formatting, and exact Clinger + Eisel-Lemire + stack-`Decimal` `Float64` parsing. |
| `perno_web/error.mojo` | Core | `WebErrorCode`, `WebError`, `Rejection` (zero-alloc static hot-path JSON bodies), `IntoResponse`. |
| `perno_web/scratch.mojo` | Core | `perno.LocalRc` re-export, `BytesSlabPool`-backed `ResponseScratchPool` (ring of 64 KiB `BytesMut` slabs reclaimed in place via `BytesMut.reclaim_if_unique()`), inline 32-byte hex `RequestId` formatting seeded via `io.io_fill_random` / `perno.spi.random_u64`. |
| `perno_web/response.mojo` | Core | `WebLimitsConfig`, `PooledIntoResponse`, `BodyLimitAware`, `Html`, `Redirect`, `WithStatus`, `to_http_response_pooled`. |
| `perno_web/extract.mojo` | Core | `WebIo = perno.spi.AnyIo` (16 B), `ShardStreamTracker` (`wait_all`), `WebUpgradePayload`, `WebUpgradeSlot`, `PathParams` (8 inline slots over `Uri.path_span()`), `RequestParts` (full `WebLimitsConfig` propagation), `FromRequestParts`, `FromRequest`, `Path`, `Query` (with `Optional[V]`), `Headers`, type-keyed multi-state `State` / zero-copy `StateRef` / `!Send` `ShardState`, `Extension`, 14-accessor mTLS `ConnInfo`, `check_content_length_and_collect`, `RawBytes`, `Text`. |
| `perno_web/json.mojo` | Core | Upgraded pure-Mojo RFC 8259 `JsonWriter` / `JsonReader`, `is_json_content_type`, `JsonCodec`, `MaybeUninit[T]` non-`Defaultable` reflection serde (structs, `Optional`, `List`, `Dict[String, V]`, `Array[T, N]`, `Tuple`, fieldless `__enum`), borrowed `Span` key matching, 16-byte SIMD string scanning/escaping, `line:col`/field-path diagnostics, `Json[T]` (`FromRequest`, `IntoResponse`, `PooledIntoResponse`). |
| `perno_web/router.mojo` | Core | `MethodFilter`, `RouteMeta`, `RouteRecord`, `WebContext`, `RadixTree` (`static > {param} > {*rest}` over `Uri.path_span()`), `Router` (0..4 typed extractors + `_ctx` + `_req`, per-route `layer()`, atomic `nest`/`merge` preserving `fallback`/`limits`/`app_state`, `HEAD -> GET` preserving `Content-Length`, typed `IntoResponse` handler error mapping), `RouterService` (`<= 256 B`, `on_shard_shutdown` draining `ShardStreamTracker`), full-parity `App`, `AppMakeService`. |
| `perno_web/middleware.mojo` | Core | Re-exports canonical `perno.service.{StackLayer, LayeredMakeService}`; `Send + Sync` `RequestIdLayer` (`layer_for_shard` + `io_fill_random`), `BodyLimitLayer`, `SecurityHeadersLayer`, `CorsLayer`, `TimeoutLayer` (`perno.TimeoutStopGuard`), `TraceLayer`. |
| `perno_web/server.mojo` | Core | `TlsReloadHandle` (`.reload()`, `.rotate_ticket_keys()`, `.rotate_ticket_keys_random()`), `WebUpgradeHandler` (extracts `WebUpgradeSlot`/`WebUpgradePayload` from preserved `req.extensions`), `serve`, `serve_tls` (borrowed `TlsAcceptor`), `serve_on_runtime`, `serve_tls_on_runtime`, `serve_listener`, `serve_tls_listener`. |
| `perno_web/testing.mojo` | Core | Ergonomic zero-socket in-process `TestClient` and `TestResponse` harness. |
| `perno_web/ws.mojo` | Feature | Pure-Mojo SHA-1/Base64, SIMD XOR unmasking + buffer reuse, `WsConfig` (`close_timeout`), `WsCloseCode`, `WsMessage`, `WsFrameCodec`, `WebSocket` (bounded `close()`, `recv_with`, slab-backed `into_split(io)`), `WsReadHalf`, `WsWriteHalf`, `WebSocketUpgrade` (`WebUpgradeSlot`). |
| `perno_web/sse.mojo` | Feature | `SseEvent`, `SseSender`, `Sse` (`text/event-stream` over Tier-1 `perno_http.BodyChannel` with `peer_stop_token()` + `ShardStreamTracker` drain). |
| `perno_web/cookies.mojo` | Feature | `SameSite`, RFC 6265 validators, `Cookie` (safe defaults + `__Host-`/`__Secure-`), `CookieJar`, `Cookies`. |
| `perno_web/form_multipart.mojo` | Feature | `Form[T]` (`Optional[V]` support) + streaming `MultipartParser` (SIMD `perno.bytes.find_subslice`), `Multipart`, origin-bound `MultipartField[origin: MutOrigin]`, `UploadedFile`. |
| `perno_web/static_files.mojo` | Feature | `MimeType`, `PathSecurity`, `ServeFile` (`sendfile_to`), `ServeDir` (off-reactor `canonicalize(io, ...)`, dirfd `File.open_dir`/`open_dir_at`/`open_at` with `O_DIRECTORY`/`O_NOFOLLOW`, `io_fstat`, RFC 9110 `perno_http.spi` `ETag`/`If-None-Match`/`If-Range`/`Range`, 4-slab ring over `BodyChannel`). |
| `perno_web/compression.mojo` | Feature | Pure-Mojo slicing-by-8 `Crc32`, `Adler32`, pooled `DeflateEncoder`, `comptime` `DeflateDecoder` tables, `GzipEncoder`/`Decoder`, `ZlibEncoder`/`Decoder`, `DecompressionLimits`, `Send + Sync` `CompressionLayer` (streaming `Body.Stream` gzip/deflate via `BodyChannel`, `text/event-stream` bypass, `weaken_etag`, `Vary: Accept-Encoding`) and `DecompressionLayer` (pre-limit bomb checks + `Vary`). |
| `perno_web/__init__.mojo` | Facade | Tier-1 curated application prelude (**55** symbols, strictly `<= 55`). |
| `perno_web/spi/__init__.mojo` | Facade | Tier-2 Sans-I/O, server, testing & systems interface. |
| `perno_web/experimental/__init__.mojo` | Facade | Tier-3 `WebRuntimeStats` and `OpenApiRouteCatalog` metadata introspection. |

### 2.2 Optional Companion Package (`perno_web_mojn/`)

Lives in an isolated sibling package (`perno_web_mojn/pixi.toml`, `perno_web_mojn/conda.recipe/recipe.yaml`) activated strictly via `pixi run -e mojn` (see [`perno_web_mojn/README.md`](perno_web_mojn/README.md)):

| Module | Responsibility |
| :--- | :--- |
| `perno_web_mojn/sink.mojo` | `_BytesMutSink` implementing `mojn.ByteBufferSink` over `BytesMut.{writable_spare_span, commit_written}`, plus `write_mojn_to_bytes_mut` and `write_mojn_pretty_to_bytes_mut`. |
| `perno_web_mojn/extractor.mojo` | `Mojn[T]` and `MojnPretty[T, indent]` (`FromRequest`, `IntoResponse`, `PooledIntoResponse`, `alloc_spy == 0`). |
| `perno_web_mojn/doc.mojo` | Safe, non-trapping `Mode.strict` `MojnDoc`, `MojnView`, `MojnArray`, `MojnObject`, iterators, and RFC 6901 `query_pointer` / `try_query_pointer` / `query_pointer_as[T]`. |
| `perno_web_mojn/codecs.mojo` | Custom `JsonSerializable`/`JsonDeserializable` codecs: `JsonBytes` (Base64), `JsonInlineStr[MAX_LEN]` (`read_string_into`), and `JsonRaw` (`write_raw_json`). |
| `perno_web_mojn/error.mojo` | Deterministic `fill_hash_seed(io)` (`io.io_fill_random`) and `map_json_error_to_rejection` (`422` / `413` / `400`). |

---

## 3. Key Mechanisms

### 3.1 `alloc_spy == 0` Steady-State Path
- **Routing (`PathParams` + `Uri.path_span()`):** Matches directly on borrowed `req.uri.path_span()` with zero `Bytes` copy, storing up to 8 `(name, start, length)` slots inline.
- **Compact `RouterService` (`<= 256 B`):** Immutable routes, `RadixTree`, `WebLimitsConfig`, and multi-state slots sit inside a shared `ArcPointer[_RouterInner]`; per-shard `!Send` state (`ResponseScratchPool`, `ShardStreamTracker`, per-shard `Router.layer` service instances, and `ShardState` slots) sits inside `perno.LocalRc[_ShardRuntime]`. Cloning `RouterService` for HTTP/2 streams is a single non-atomic refcount increment.
- **Pooled JSON (`ResponseScratchPool`):** Backed by `perno.bytes.BytesSlabPool` (ring of 32 pre-allocated 64 KiB `BytesMut` slabs). `RouterService` intercepts `PooledIntoResponse` (`Json[T]`, `WithStatus[Json[T]]`, `Tuple[StatusCode, Json[T]]`, and in `perno_web_mojn`, `Mojn[T]`/`MojnPretty[T]`/`MojnDoc`), serializes directly into the next slab (`split_to(n).freeze()`), and reclaims unique blocks in place via `BytesMut.reclaim_if_unique()` once `HttpServer` flushes the response.
- **Body Limit & Request ID Propagation:** `BodyLimitLayer` propagates its limit via the compile-time `BodyLimitAware` trait without touching `req.extensions`; `RequestIdLayer(insert_extension=False)` formats 32-char hex IDs into its shard-local `ResponseScratchPool` (seeded deterministically on first request via `io.io_fill_random`).

### 3.2 Preserved `req.extensions` Upgrade Handoff (`WebSocketUpgrade` + `WebUpgradeHandler`)
`perno_http`'s HTTP/1.1 upgrade driver preserves `req.headers` and `req.extensions` across `101 Switching Protocols` handoffs. During `WebSocketUpgrade.from_request`, `perno_web` validates all RFC 6455 headers (rejecting HTTP/2 with `426 Upgrade Required`), inserts a shared `WebUpgradeSlot` into `parts.extensions`, and `on_upgrade(...)` stores the `Send & Deinitable` `WebUpgradePayload` directly into that slot — zero `resp.extensions` smuggling and deterministic cleanup if a downstream handler or middleware rejects the response. `WebUpgradeHandler` extracts and invokes the payload over `UpgradedIo`, with bounded `close()` timeouts (`UpgradedIo.read_with` + `WsConfig.close_timeout`) and slab-backed `into_split(io)`.

### 3.3 Tier-1 `BodyChannel` Streaming & `on_shard_shutdown` Graceful Drain
`Sse`, `ServeDir`, and streaming `CompressionLayer` all stream over Tier-1 `perno_http.BodyChannel` (`(BodySender, Body)`):
- **Client Disconnect Wakeup:** Each producer checks `sender.peer_stop_token()` so a client abort immediately wakes blocked sends and releases open file descriptors (`ServeDir`) and pooled encoders (`CompressionLayer`).
- **No Request-Scoped `StopToken` Aliasing:** Streaming producers intentionally never pass a request-scoped `StopToken` (such as `TimeoutLayer`'s stack-pinned `TimeoutStopGuard.token()`) into `BodyChannel.open(...)` — they check `tok.stop_requested()` synchronously before spawning and rely on `BodyChannel`'s own heap-owned `peer_stop_token()` plus shard-level `ShardStreamTracker.stop_token()` so long-lived streams outliving `Service.call()` can never dereference a popped stack frame.
- **Graceful Shard Shutdown:** `RouterService.on_shard_shutdown(io)` (forwarded through every middleware `Service` and `LayeredMakeService`) calls `ShardStreamTracker.wait_all(io)`, cancelling and joining every active `Sse`, `ServeDir`, and streaming compression fiber before shard teardown.

### 3.4 Async TOCTOU-Free Static File Serving (`ServeDir` & `ServeFile`)
- **Strict Mode (`follow_symlinks=False`, default):** Resolves root off-reactor via `perno.spi.canonicalize(io, ...)`, then walks validated path components strictly via dirfd handles (`File.open_dir`, `File.open_dir_at`, `File.open_at` with `O_DIRECTORY`/`O_NOFOLLOW`), reading metadata from the already-opened descriptor (`File.metadata(io)` -> `io_fstat`) to eliminate path-swap TOCTOU races and work identically under `SimProactor` virtual symlinks.
- **Follow Mode (`follow_symlinks=True`):** Uses async `canonicalize(io, ...)` to resolve symlink targets off-reactor and enforces strict root containment before opening.
- **Zero-Alloc Streaming & `sendfile`:** Streams large files with a 4-slab `BytesMut` ring buffer over `BodyChannel`, honors RFC 9110 `ETag`/`If-None-Match`/`If-Range`/`Range` via `perno_http.spi`, and exposes `ServeFile.sendfile_to(io, out_fd, offset, count)` backed by `perno.spi.sendfile_to`.

---

## 4. Optional `perno_web_mojn/` Companion Architecture

Core `perno-web` intentionally keeps zero dependency on `mojn`, so users needing only standard typed JSON pay zero extra compile time or dependency weight. Projects opting into `perno_web_mojn` get `mojn` v0.3's zero-tape SIMD serializer/deserializer, `@__annotation(json_attr.*)` schemas, tagged `__union`/`OneOf`, safe non-trapping `MojnDoc` + RFC 6901 `query_pointer`, and custom codecs (`JsonBytes`, `JsonInlineStr`, `JsonRaw`) integrated directly with `ResponseScratchPool` (`ByteBufferSink` -> `alloc_spy == 0`), `WebLimitsConfig`, and deterministic `io.io_fill_random` seeding. See **[`perno_web_mojn/README.md`](perno_web_mojn/README.md)** for the full companion specification.
