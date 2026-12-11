# Perno-Web

**Perno-Web** (`perno_web`) is a production-ready, zero-allocation core web framework in pure Mojo built on [**Perno**](https://github.com/IbarraSamuel/perno) (`6a7602876f91839944de0cf213e66b7d03b66d2f`), [**Perno-TLS**](https://github.com/IbarraSamuel/perno-tls) (`120513f343a4ad521a07f4e10907510b23179f83`), and [**Perno-HTTP**](https://github.com/IbarraSamuel/perno-http) (`41347af2ba6754e33bddb348e4842d3b9912bd85`), targeting exact Mojo nightly **`==1.3.0.dev2026120805`**.

- **Zero Steady-State Heap Allocations (`alloc_spy == 0`):** Core routed hot paths (radix matching over `Uri.path_span()`, `PathParams` with 8 inline slots, compact `RouterService <= 256 B` via `perno.LocalRc` + `ArcPointer`, zero-vtable `perno.service.Layer` middleware, shard-local `RequestIdLayer`, and pooled `Json[T]` responses via `BytesSlabPool`-backed `ResponseScratchPool`) execute with zero steady-state allocations (`count() == 0`, `thread_count() == 0`).
- **Upgraded Built-In Pure-Mojo JSON (Zero Extra Dependencies):** `perno_web/json.mojo` uses `MaybeUninit[T]` (dropping `Defaultable` on DTOs), borrowed `Span[UInt8]` key and enum-variant matching, Clinger + Eisel-Lemire float parsing, fast 2-digit LUT `itoa` + Dragonbox float formatting, portable 16-byte SIMD string scanning & escaping, reflection serde for structs, `Optional`, `List`, `Dict[String, V]`, `Array[T, N]`, `Tuple`, fieldless `__enum`, and custom `JsonCodec`, plus `line:col`/field-path diagnostics and full `WebLimitsConfig` propagation.
- **Ergonomic Typed Extractors, Multi-State & Testing:** Separates non-body extractors (`FromRequestParts`: `Path`, `Query` with `Optional[V]`, `Headers`, `Cookies`, `State`, zero-copy `StateRef`, `!Send` `ShardState`, `Extension`, 14-accessor mTLS `ConnInfo`) from body-consuming extractors (`FromRequest`: `Json`, `Form` with `Optional[V]`, `Multipart`, `RawBytes`, `Text`, `WebSocketUpgrade`), with 0..4 arity handlers across full `App` method parity (`get`, `post`, `put`, `delete`, `patch`, `options`, `head`, `any`, `route`, `route_ctx`, `route_request`), typed `IntoResponse` error mapping, per-route `Router.layer`/`App.layer`, atomic `nest`/`merge`, and an ergonomic in-process `TestClient` harness.
- **Zero-Vtable `perno.service` Middleware & Multi-Shard Lifecycle:** All middleware layers (`RequestIdLayer`, `CorsLayer`, `BodyLimitLayer`, `TimeoutLayer` via `TimeoutStopGuard`, `SecurityHeadersLayer`, `CompressionLayer`, `DecompressionLayer`, `TraceLayer`) are `Send + Sync`, compose statically via `|` (`perno.service.StackLayer` / `LayeredMakeService`), initialize per-shard via `layer_for_shard` (with deterministic `io.io_fill_random` seeding under `SimProactor` DST), and drain active streams gracefully on `on_shard_shutdown` (`ShardStreamTracker.wait_all`).
- **Pure-Mojo Real-Time, Streaming Compression, Async `ServeDir` & Live TLS Reload:**
  - **WebSockets (RFC 6455):** Preserved `req.extensions` handoff (`WebUpgradeSlot`), SIMD XOR unmasking + buffer reuse, UTF-8 validation, auto-pong, bounded `close()` timeout on silent peers (`WsConfig.close_timeout`), `recv_with`, and slab-backed full-duplex `into_split(io)`.
  - **Server-Sent Events (`Sse`):** Tier-1 `perno_http.BodyChannel` streaming with immediate `peer_stop_token()` abort and graceful `on_shard_shutdown` drain.
  - **Async TOCTOU-Free `ServeDir` / `ServeFile`:** Off-reactor `canonicalize(io, ...)`, dirfd `openat` + `O_DIRECTORY`/`O_NOFOLLOW`, `io_fstat`, RFC 9110 `ETag`/`If-None-Match`/`If-Range`/`Range`, 4-slab ring streaming over `BodyChannel`, and `ServeFile.sendfile_to`.
  - **Streaming Compression (RFC 1951/1952/1950):** Pooled `DeflateEncoder`, `comptime` `DeflateDecoder` tables, streaming gzip/deflate over `Body.Stream` (`text/event-stream` bypass, `ETag` weakening, `Vary: Accept-Encoding`), and `DecompressionLayer` with pre-limit bomb protection.
  - **Live TLS Reload & mTLS:** `TlsReloadHandle` (`.reload()`, `.rotate_ticket_keys()`, `.rotate_ticket_keys_random()`), `serve_tls_on_runtime`, borrowed `TlsAcceptor`, and typed mTLS `ConnInfo` accessors.
- **Zero Private Upstream Imports:** Every core module imports strictly public Tier-1/Tier-2 facades (`perno`, `perno.{spi,bytes,service}`, `perno_tls`, `perno_http`, `perno_http.spi`).

---

## Three-Tier API Surface

| Tier | Import Path | Primary Symbols | Scope |
| :---: | :--- | :--- | :--- |
| **Tier 1** *(Application Prelude)* | `perno_web` | `App`, `Router`, `RouteMeta`, `MethodFilter`, `WebContext`, `RequestParts`, `serve`, `serve_tls`, `WebError`, `WebErrorCode`, `Rejection`, `IntoResponse`, `Html`, `Redirect`, `FromRequestParts`, `FromRequest`, `Path`, `Query`, `Headers`, `Cookies`, `State`, `StateRef`, `ShardState`, `Extension`, `ConnInfo`, `Json`, `Form`, `Multipart`, `UploadedFile`, `RawBytes`, `Text`, `WebSocketUpgrade`, `WebSocket`, `WsMessage`, `WsCloseCode`, `WsConfig`, `Sse`, `SseEvent`, `SseSender`, `Cookie`, `CookieJar`, `SameSite`, `RequestId`, `ServeDir`, `ServeFile`, `CorsLayer`, `RequestIdLayer`, `CompressionLayer`, `DecompressionLayer`, `BodyLimitLayer`, `SecurityHeadersLayer`, `TimeoutLayer`, `Request`, `Response`, `StatusCode` (**55** symbols, `<= 55` gated) | Curated app API; zero Tier-2 SPI leaks |
| **Tier 2** *(Systems Interface)* | `perno_web.spi` | `RadixTree`, `PathParams`, `WebLimitsConfig`, `PathSecurity`, `MimeType`, `ResponseScratchPool`, `LocalRc`, `WebUpgradeHandler`, `WebUpgradePayload`, `WebUpgradeSlot`, `ShardStreamTracker`, `WebIo` (`perno.spi.AnyIo`), `TlsReloadHandle`, `serve_on_runtime`, `serve_tls_on_runtime`, `serve_listener`, `serve_tls_listener`, `TestClient`, `TestResponse`, `StackLayer`, `LayeredMakeService`, `WsFrameCodec`, `WsCodecError`, `sha1`, `base64_encode`, `base64_decode`, `compute_ws_accept`, `WsReadHalf`, `WsWriteHalf`, `MultipartParser`, `MultipartConfig`, `MultipartEvent`, `MultipartPartMeta`, `MultipartField`, `PartHeader`, `FormParams`, `FormField`, `DeflateEncoder`, `DeflateDecoder`, `GzipEncoder`, `GzipDecoder`, `ZlibEncoder`, `ZlibDecoder`, `DecompressionLimits`, `Crc32`, `Adler32`, `CompressionService`, `DecompressionService`, `JsonWriter`, `JsonReader`, `JsonCodec`, `check_content_length_and_collect`, `is_json_content_type`, `PooledIntoResponse`, `BodyLimitAware`, `TraceLayer` | Sans-I/O codecs, test harness, router internals & scratch pools |
| **Tier 3** *(Experimental)* | `perno_web.experimental` | `WebRuntimeStats`, `OpenApiRouteCatalog`, `OpenApiRouteEntry` | Opt-in shard stats & route metadata inspection |
| **Optional Companion** *(Opt-In)* | `perno_web_mojn` | `Mojn[T]`, `MojnPretty[T]`, `MojnDoc`, `MojnView`, `MojnArray`, `MojnObject`, `JsonBytes`, `JsonInlineStr`, `JsonRaw`, `json_attr`, `OneOf`, `CaseStyle`, `ParseLimits` | Opt-in `mojn` v0.3 integration; core `perno_web` remains 100% `mojn`-free |
| **Internal** | `perno_web._compat` | `PERNO_WEB_VERSION`, `TESTED_MOJO_MIN_VERSION`, `TESTED_MOJO_SNAPSHOT` | Isolated Mojo nightly compiler shims |

---

## Installation (`pixi-build-mojo`)

Add `perno-web` to your `pixi.toml` with the exact pinned Mojo nightly **`==1.3.0.dev2026120805`**:

```toml
[workspace]
name = "my-web-app"
version = "0.1.0"
channels = ["https://conda.modular.com/max-nightly/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0.dev2026120805"
perno-web = { git = "https://github.com/IbarraSamuel/perno-web", rev = "<commit-sha>" }
```

```bash
pixi install
pixi run mojo run --Werror main.mojo
pixi run mojo build --Werror -O3 main.mojo -o my-web-app
```

---

## Quickstart

Notice that JSON DTOs do **not** require `Defaultable`, middleware composes statically with `|` (`perno.service.StackLayer`), and `TestClient` drives full services in-process with zero sockets:

```mojo
from std.testing import assert_equal, assert_true

from perno.spi import Send
from perno_http import HeaderId
from perno_web import (
    App,
    BodyLimitLayer,
    Json,
    Path,
    RequestIdLayer,
    SecurityHeadersLayer,
    StateRef,
    StatusCode,
)
from perno_web.spi import TestClient


@fieldwise_init
struct AppMeta(Copyable, Deinitable, Movable, Send):
    var env: StaticString


@fieldwise_init
struct ItemOut(Deinitable, Movable):
    var env: StaticString
    var id: Int
    var ok: Bool


def _health() -> StaticString:
    return "ok"


def _get_item(
    var meta: StateRef[AppMeta], var id: Path[Int]
) -> Tuple[StatusCode, Json[ItemOut]]:
    return (StatusCode.OK, Json(ItemOut(meta.get().env, id.value, True)))


def main() raises:
    var app = App()
    app.with_state(AppMeta("prod"))
    app.get("/health", _health)
    app.get("/items/{id}", _get_item)

    var svc = (
        app^.into_service()
        | RequestIdLayer()
        | SecurityHeadersLayer()
        | BodyLimitLayer(1024 * 1024)
    )
    var client = TestClient(svc^)
    var resp = client.get("/items/42")
    assert_equal(resp.status, StatusCode.OK)
    assert_true(Bool(resp.header(HeaderId.X_REQUEST_ID)))
    assert_equal(resp.text(), '{"env":"prod","id":42,"ok":true}')
```

---

## Optional `perno_web_mojn` Companion

Core `perno-web` stays **100% `mojn`-free** (CI-enforced against both default `pixi-build-mojo` installs and `.conda` `info/index.json` metadata): the built-in `perno_web/json.mojo` covers standard typed DTOs with zero extra dependencies and `alloc_spy == 0`.

When you also want schema annotations (`@__annotation(json_attr.camel_case, json_attr.deny_unknown_fields, ...)`), tagged `__union` / `OneOf[...]` serialization, safe non-trapping dynamic JSON documents with RFC 6901 `query_pointer`, or custom `JsonSerializable`/`JsonDeserializable` codecs (`JsonBytes`, `JsonInlineStr`, `JsonRaw`), opt into the sibling **`perno_web_mojn`** package (pinned to [`mojn`](https://github.com/IbarraSamuel/mojn) `b9a3fe647d0677ddf455a9ab76d43bced5428f0a` exclusively in `[feature.mojn]`):

<!-- doc-test: fragment -->
```mojo
from perno_web import App
from perno_web_mojn import Mojn, MojnDoc, json_attr


@__annotation(json_attr.camel_case, json_attr.deny_unknown_fields)
@fieldwise_init
struct UserDto(Copyable, Deinitable, Movable):
    @__annotation(json_attr.alias("uid"))
    var user_id: Int
    var display_name: String


def _echo_user(var body: Mojn[UserDto]) -> Mojn[UserDto]:
    return Mojn(body^.into_value())


def _extract_label(var doc: MojnDoc) -> String:
    var res = doc.try_query_pointer("/items/0/label")
    if res.is_err():
        res^.forget()
        return "missing"
    var view = res^.unsafe_take_value()
    return view.as_string().or_else("non-string")
```

See **[`perno_web_mojn/README.md`](perno_web_mojn/README.md)** for full API details, safety guarantees (`Mode.strict`, `ParseLimits.web`, deterministic `io_fill_random` seeding, `alloc_spy == 0`), installation instructions, and the runnable example **[`examples/mojn_companion.mojo`](examples/mojn_companion.mojo)** (`pixi run -e mojn test-mojn-examples`).

---

## Documentation

| Guide | Contents |
| :--- | :--- |
| **[Getting Started](docs/getting-started.md)** | Installation (`pixi-build-mojo`), three-tier APIs, non-`Defaultable` JSON, `TestClient`, multi-state & `StateRef`, `!Send` `ShardState`, typed `IntoResponse` errors, `|` middleware stacking, per-route `Router.layer`, `TlsReloadHandle`/mTLS `ConnInfo`, cookies, WebSockets & SSE. |
| **[Architecture & Zero-Alloc Memory](docs/architecture.md)** | `RadixTree`, `PathParams`, `RouterService <= 256 B`, `AnyIo`, `perno.LocalRc`, `BytesSlabPool`-backed `ResponseScratchPool`, upgraded `json.mojo`, `perno.service` `StackLayer`/`LayeredMakeService`, `on_shard_shutdown` drain, `BodyChannel` streaming & `WebUpgradeSlot` handoff. |
| **[Security & Resource Caps](docs/security.md)** | `WebLimitsConfig` propagation, `DecompressionLayer` pre-limit & `Vary`, async TOCTOU-free `openat`/`canonicalize` `ServeDir` + `If-Range`, bounded `WebSocket.close()` timeout & SIMD masking, `MultipartField` origin lifetimes, `perno_web_mojn` safety guarantees & Tier-1 compile-fail guards. |
| **[Compatibility & Packaging](docs/compatibility.md)** | Platform matrix, exact `==1.3.0.dev2026120805` & lockstep SHA policy, stability tiers, zero private upstream imports, optional `perno_web_mojn` isolation & `rattler-build`. |
| **[Optional `perno_web_mojn` Companion](perno_web_mojn/README.md)** | Opt-in `mojn` v0.3 integration: `Mojn[T]`, `MojnPretty[T]`, safe non-trapping `MojnDoc` + RFC 6901 `query_pointer`, custom codecs (`JsonBytes`, `JsonInlineStr`, `JsonRaw`), `Mode.strict` + `ParseLimits.web` + `alloc_spy == 0`. |
| **[Design Specification](DESIGN.md)** | Full acyclic module DAG, Phase 0–4 architecture & optional `perno_web_mojn` design. |
| **[Comparative Benchmarks](bench/BENCHMARK_REPORT.md)** | W1–W5 throughput & open-loop latency vs. `perno-http`, Rust `axum`/`actix`, Go `fiber`/`net/http`, Python `fastapi`/`granian`, plus W3 `Json[T]` vs. `Mojn[T]`. |

---

## Runnable Examples

- [`examples/hello_web.mojo`](examples/hello_web.mojo) — Radix routing, `Path`, `layer_a | layer_b` middleware stacking, per-route `Router.layer`, zero-socket `TestClient`, & live `serve_listener`.
- [`examples/rest_json_api.mojo`](examples/rest_json_api.mojo) — Non-`Defaultable` JSON DTOs & fieldless `__enum`, multi-state + zero-copy `StateRef`, per-shard `!Send` `ShardState`, `App` method parity (`post`/`patch`/`delete`), `Query[T]` `Optional[V]`, typed `IntoResponse` errors, `Form[T]`, & safe `CookieJar`.
- [`examples/ws_sse_realtime.mojo`](examples/ws_sse_realtime.mojo) — RFC 6455 WebSockets over preserved `req.extensions` (`WsConfig.close_timeout`, `recv_with`, full-duplex `into_split(io)`) & `BodyChannel`-backed Server-Sent Events (`Sse.spawn_ctx`) with `on_shard_shutdown` drain.
- [`examples/static_and_compression.mojo`](examples/static_and_compression.mojo) — Async TOCTOU-free `ServeDir` (`Body.Stream`, `ETag`, `If-Range`, `Range`, traversal defense) + streaming `CompressionLayer` (`Vary: Accept-Encoding`, weak `ETag`) & `DecompressionLayer`.
- [`examples/tls_mtls_reload.mojo`](examples/tls_mtls_reload.mojo) — Live HTTPS mTLS (`serve_tls_listener`), `TlsReloadHandle` cert `.reload()` + `.rotate_ticket_keys_random()`, & typed mTLS `ConnInfo` accessors.
- [`examples/mojn_companion.mojo`](examples/mojn_companion.mojo) *(optional `mojn` env)* — `Mojn[T]` (`json_attr`, tagged `__union`, `OneOf`), `MojnPretty[T]`, safe `MojnDoc` + RFC 6901 `query_pointer`, custom codecs (`JsonBytes`, `JsonInlineStr`, `JsonRaw`), & `WebLimitsConfig` error mapping.

---

## Build & Verification Commands

```bash
pixi run test-all          # Full unit, DST, interop, compile-fail, cross-compile, docs, prelude, examples & .mojoc suites
pixi run test              # Unit, Phase 4, SimProactor DST, alloc_spy == 0, sanitizer-lifecycle & curl/WS interop
pixi run test-alloc-spy    # Hard alloc_spy == 0 gate (count() == 0, thread_count() == 0)
pixi run test-dst          # SimProactor deterministic simulation (strict_fds=True)
pixi run test-prelude      # Tier-1 <= 55 symbols & zero SPI leak check
pixi run test-compile-fail # Linear / Send / Tier-1 compile-fail safety guards
pixi run test-docs         # Compile README.md, docs/*.md fenced snippets & core examples/*.mojo (mojn-free)
pixi run test-examples     # Run and compile all core examples/*.mojo (mojn-free)
pixi run test-bench-build  # Compile-check core bench/*.mojo (--Werror, mojn-free)
pixi run test-asan         # ASan + UBSan (+ LSan on Linux)
pixi run test-tsan         # TSan multi-shard & split concurrency
pixi run test-mojoc        # Isolated precompiled .mojoc consumer + alloc_spy == 0
pixi run test-pixi-build   # Fresh temp pixi-build-mojo consumer workspace (verifies zero mojn leakage)
pixi run format            # Format perno_web, perno_web_mojn, tests, examples & bench

# Optional perno_web_mojn companion environment (strictly isolated in [feature.mojn])
pixi run -e mojn test-mojn            # Unit, DST, static lint guard & alloc_spy == 0
pixi run -e mojn test-mojn-examples   # Run & compile examples/mojn_companion.mojo (--Werror)
pixi run -e mojn test-mojn-bench-build # Compile-check bench/bench_perno_web_mojn.mojo (--Werror)
pixi run -e mojn test-mojoc-mojn      # Isolated precompiled perno_web_mojn.mojoc consumer + alloc_spy == 0
pixi run -e mojn test-mojn-pixi-build # Fresh temp perno-web-mojn pixi-build-mojo consumer
pixi run -e mojn test-mojn-asan       # ASan + LSan on perno_web_mojn
pixi run -e mojn test-mojn-tsan       # TSan multi-shard on perno_web_mojn
```
