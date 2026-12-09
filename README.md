# Perno-Web

**Perno-Web** (`perno_web`) is a production-ready, zero-allocation core web framework in pure Mojo built on [**Perno**](https://github.com/IbarraSamuel/perno) (`ac7cc50178a51e2e0470addec370e7dcdba6c921`), [**Perno-TLS**](https://github.com/IbarraSamuel/perno-tls) (`c1c1f154381430b67554dbcd243e71c448c65790`), and [**Perno-HTTP**](https://github.com/IbarraSamuel/perno-http) (`ad352f3ef4ac40c31d4e17fd26368065dc6c12ea`), targeting exact Mojo nightly **`==1.3.0.dev2026120805`**.

- **Zero Steady-State Heap Allocations (`alloc_spy == 0`):** Core routed hot paths (radix matching, zero-vtable `Layer` middleware, `PathParams` with 8 inline slots, `RequestIdLayer`, and pooled `Json[T]` responses via `ResponseScratchPool`) execute with zero steady-state allocations (`count() == 0`, `thread_count() == 0`).
- **Ergonomic Typed Extractors & Escape Hatches:** Separates non-body extractors (`FromRequestParts`: `Path`, `Query`, `Headers`, `Cookies`, `State`, `ShardState`, `Extension`, `ConnInfo`) from body-consuming extractors (`FromRequest`: `Json`, `Form`, `Multipart`, `RawBytes`, `Text`, `WebSocketUpgrade`) with clean 0..4 arity handlers, `WebContext`, and raw `Request` handlers.
- **Shared `AppState` & Lock-Free `!Send` `ShardState`:** Supports immutable `Send + Copyable` `AppState` (`State[S]`) alongside shard-local `!Send` `ShardState[S]` initialized once per P-core thread via `MakeService` with zero locks or atomics.
- **Zero-Vtable `Layer` Middleware:** Composable `perno.service.Layer` stacks (`RequestIdLayer`, `CorsLayer`, `BodyLimitLayer`, `TimeoutLayer`, `SecurityHeadersLayer`, `CompressionLayer`, `DecompressionLayer`, `TraceLayer`) using static `|` chaining.
- **Pure-Mojo Real-Time & Web Essentials:** RFC 6455 WebSockets over `UpgradedIo` (client masking, UTF-8 validation, fragmentation, auto-pong, close handshake, full-duplex `into_split()`), Server-Sent Events (`Sse`, `SseEvent`, `SseSender`), safe RFC 6265 cookies, streaming `Multipart` & `Form`, hardened `ServeDir`/`ServeFile` (`Body.Stream`, `ETag`, `Range`, traversal/symlink/case checks), and pure-Mojo RFC 1951/1952 DEFLATE/gzip/zlib with decompression-bomb protection.

---

## Three-Tier API Surface

| Tier | Import Path | Primary Symbols | Scope |
| :---: | :--- | :--- | :--- |
| **Tier 1** *(Application Prelude)* | `perno_web` | `App`, `Router`, `RouteMeta`, `MethodFilter`, `WebContext`, `RequestParts`, `serve`, `serve_tls`, `WebError`, `WebErrorCode`, `Rejection`, `IntoResponse`, `Html`, `Redirect`, `FromRequestParts`, `FromRequest`, `Path`, `Query`, `Headers`, `Cookies`, `State`, `ShardState`, `Extension`, `ConnInfo`, `Json`, `Form`, `Multipart`, `UploadedFile`, `RawBytes`, `Text`, `WebSocketUpgrade`, `WebSocket`, `WsMessage`, `WsCloseCode`, `WsConfig`, `Sse`, `SseEvent`, `SseSender`, `Cookie`, `CookieJar`, `SameSite`, `RequestId`, `ServeDir`, `ServeFile`, `CorsLayer`, `RequestIdLayer`, `CompressionLayer`, `DecompressionLayer`, `BodyLimitLayer`, `SecurityHeadersLayer`, `TimeoutLayer`, `Request`, `Response`, `StatusCode` (**54** symbols, `<= 55` gated) | Curated app API; zero Tier-2 SPI leaks |
| **Tier 2** *(Systems Interface)* | `perno_web.spi` | `RadixTree`, `PathParams`, `WebLimitsConfig`, `PathSecurity`, `MimeType`, `ResponseScratchPool`, `LocalRc`, `WebUpgradeHandler`, `WebUpgradePayload`, `ShardStreamTracker`, `WebIo`, `WsFrameCodec`, `WsCodecError`, `sha1`, `base64_encode`, `base64_decode`, `compute_ws_accept`, `WsReadHalf`, `WsWriteHalf`, `MultipartParser`, `MultipartConfig`, `MultipartEvent`, `MultipartPartMeta`, `MultipartField`, `PartHeader`, `FormParams`, `FormField`, `DeflateEncoder`, `DeflateDecoder`, `GzipEncoder`, `GzipDecoder`, `ZlibEncoder`, `ZlibDecoder`, `DecompressionLimits`, `Crc32`, `Adler32`, `CompressionService`, `DecompressionService`, `JsonWriter`, `JsonReader`, `JsonCodec`, `PooledIntoResponse`, `BodyLimitAware`, `TraceLayer` | Sans-I/O codecs, router internals & scratch pools |
| **Tier 3** *(Experimental)* | `perno_web.experimental` | `WebRuntimeStats`, `OpenApiRouteCatalog`, `OpenApiRouteEntry` | Opt-in shard stats & route metadata inspection |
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

```mojo
from std.testing import assert_equal

from perno.bytes import Bytes
from perno.core.stop import StopToken
from perno.io.traits import EagerIo
from perno.service import Service
from perno_web import (
    App,
    BodyLimitLayer,
    Json,
    Path,
    Request,
    RequestIdLayer,
    SecurityHeadersLayer,
    StatusCode,
)


@fieldwise_init
struct ItemOut(Defaultable, Deinitable, Movable):
    var id: Int
    var ok: Bool


def _health() -> StaticString:
    return "ok"


def _get_item(var id: Path[Int]) -> Tuple[StatusCode, Json[ItemOut]]:
    return (StatusCode.OK, Json(ItemOut(id.value, True)))


def main() raises:
    var app = App()
    app.get("/health", _health)
    app.get("/items/{id}", _get_item)

    var svc = (
        app^.into_service()
        | RequestIdLayer()
        | SecurityHeadersLayer()
        | BodyLimitLayer(1024 * 1024)
    )
    var io = EagerIo()
    var resp = svc.call(io, Request.get("/items/42"), StopToken())
    assert_equal(resp.status, StatusCode.OK)
    assert_equal(
        resp.take_body().collect(io), Bytes.from_static('{"id":42,"ok":true}')
    )
```

---

## Documentation

| Guide | Contents |
| :--- | :--- |
| **[Getting Started](docs/getting-started.md)** | Installation (`pixi-build-mojo`), three-tier APIs, routing, typed extractors, `AppState` / `ShardState`, middleware, WebSockets, SSE & cookies. |
| **[Architecture & Zero-Alloc Memory](docs/architecture.md)** | `RadixTree`, `PathParams`, `ResponseScratchPool`, `LocalRc`, `Json[T]` `PooledIntoResponse`, `MakeService` sharding, `H2BodySlot` cancellation & `UpgradedIo` handoff. |
| **[Security & Resource Caps](docs/security.md)** | Body limits, decompression-bomb caps, static path-traversal/symlink/case checks, RFC 6455 masking/UTF-8, safe cookie defaults & Tier-1 compile-fail guards. |
| **[Compatibility & Packaging](docs/compatibility.md)** | Platform matrix, exact `==1.3.0.dev2026120805` pin policy, stability tiers, v0.1 scope vs. v0.2 deferred items & 4-step `rattler-build`. |
| **[Design Specification](DESIGN.md)** | Full module DAG and internal architecture specification. |

---

## Runnable Examples

- [`examples/hello_web.mojo`](examples/hello_web.mojo) — Radix routing, `Path` extraction, zero-vtable middleware & `serve_listener`.
- [`examples/rest_json_api.mojo`](examples/rest_json_api.mojo) — `AppState`, per-shard `!Send` `ShardState`, `Path`, `Query`, `Json[T]`, `Form[T]`, and safe `CookieJar`.
- [`examples/ws_sse_realtime.mojo`](examples/ws_sse_realtime.mojo) — RFC 6455 WebSocket upgrade + masked echo + close handshake and Server-Sent Events (`Sse`).
- [`examples/static_and_compression.mojo`](examples/static_and_compression.mojo) — `ServeDir` (`ETag`, `Range`, traversal defense) + `CompressionLayer` / `DecompressionLayer`.

---

## Build & Verification Commands

```bash
pixi run test-all          # Full unit, DST, interop, compile-fail, cross-compile, docs, prelude, examples & .mojoc suites
pixi run test              # Unit, SimProactor DST, alloc_spy == 0, sanitizer-lifecycle & curl/WS interop
pixi run test-alloc-spy    # Hard alloc_spy == 0 gate (count() == 0, thread_count() == 0)
pixi run test-dst          # SimProactor deterministic simulation (strict_fds=True)
pixi run test-prelude      # Tier-1 <= 55 symbols & zero SPI leak check
pixi run test-compile-fail # Linear / Send / Tier-1 compile-fail safety guards
pixi run test-docs         # Compile README.md, docs/*.md fenced snippets & examples/*.mojo
pixi run test-examples     # Run and compile all examples/*.mojo
pixi run test-asan         # ASan + UBSan (+ LSan on Linux)
pixi run test-tsan         # TSan multi-shard & split concurrency
pixi run test-mojoc        # Isolated precompiled .mojoc consumer + alloc_spy == 0
pixi run test-pixi-build   # Fresh temp pixi-build-mojo consumer workspace
pixi run format            # Format perno_web, tests, examples & bench
```
