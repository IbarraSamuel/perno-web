# Perno-Web

**Perno-Web** (`perno_web`, **`0.2.0`**) is a production-ready, zero-allocation core web framework in pure Mojo built on [**Perno**](https://github.com/IbarraSamuel/perno) (`f5f8a81c06da0c534202d2e49bf2502c3ac63f48`), [**Perno-TLS**](https://github.com/IbarraSamuel/perno-tls) (`f2f3fe24c94242913fb7079f05be439078c155a5`), and [**Perno-HTTP**](https://github.com/IbarraSamuel/perno-http) (`e06f7f60a8f7686701b723b983879ed337c7c00b`, including sibling packages `perno-compress` and `perno-ws`), targeting exact Mojo nightly **`==1.3.0.dev2026120805`**.

- **Zero Steady-State Heap Allocations (`alloc_spy == 0`):** Core routed hot paths (radix matching over `Uri.path_span()`, `PathParams` with 8 inline slots, compact `RouterService <= 256 B` via `perno.LocalRc` + `ArcPointer`, zero-vtable `perno.service.Layer` middleware, shard-local `RequestIdLayer`, and pooled `Json[T]` responses via `BytesSlabPool`-backed `ResponseScratchPool`) execute with zero steady-state allocations (`count() == 0`, `thread_count() == 0`).
- **Upgraded Built-In Pure-Mojo JSON (Zero Extra Dependencies):** `perno_web/json.mojo` uses `MaybeUninit[T]` (dropping `Defaultable` on DTOs), borrowed `Span[UInt8]` key and enum-variant matching, Clinger + Eisel-Lemire float parsing, fast 2-digit LUT `itoa` + Dragonbox float formatting, portable 16-byte SIMD string scanning & escaping, reflection serde for structs, `Optional`, `List`, `Dict[String, V]`, `Array[T, N]`, `Tuple`, fieldless `__enum`, and custom `JsonCodec`, plus `line:col`/field-path diagnostics and full `WebLimitsConfig` propagation.
- **Ergonomic Typed Extractors, Multi-State & Testing:** Separates non-body extractors (`FromRequestParts`: `Path`, `Query` with `Optional[V]`, `Headers`, `Cookies`, `State`, zero-copy `StateRef`, `!Send` `ShardState`, `Extension`, 14-accessor mTLS `ConnInfo`) from body-consuming extractors (`FromRequest`: `Json`, `Form` with `Optional[V]`, `Multipart`, `RawBytes`, `Text`, `WebSocketUpgrade`), with 0..4 arity handlers across full `App` method parity (`get`, `post`, `put`, `delete`, `patch`, `options`, `head`, `any`, `route`, `route_ctx`, `route_request`), typed `IntoResponse` error mapping, per-route `Router.layer`/`App.layer`, atomic `nest`/`merge`, and an ergonomic in-process `TestClient` harness.
- **Zero-Vtable `perno.service` Middleware & Multi-Shard Lifecycle:** All middleware layers (`RequestIdLayer`, `CorsLayer`, `BodyLimitLayer`, `TimeoutLayer` via `TimeoutStopGuard`, `SecurityHeadersLayer`, `CompressionLayer`, `DecompressionLayer`, `TrustedProxyLayer`, `RateLimitLayer`, `CsrfLayer`, `SessionLayer`, `MetricsLayer`, `TraceLayer`) are `Send + Sync`, compose statically via `|` (`perno.service.StackLayer` / `LayeredMakeService`), initialize per-shard via `layer_for_shard` (with deterministic `io.io_fill_random` seeding under `SimProactor` DST), and drain active streams gracefully on `on_shard_shutdown` (`ShardStreamTracker.wait_all`).
- **Six Opt-In `0.2.0` Feature Facades (`+0` Tier-1 Growth, Pure-Mojo Crypto, Zero `libcrypto` FFI):**
  - **OpenAPI 3.1 (`perno_web.openapi`):** Pure `std.reflection.reflect[T]` + `OpenApiSchema`/`OpenApiInput`/`OpenApiOutput` + `SchemaRegistry.register_raw_schema` (enabling wire-accurate `perno_web_mojn` schemas), cycle/depth guards, pre-rendered cached `GET /openapi.json` (`alloc_spy == 0`), and opt-in CSP-hardened `OpenApiDocsRouter`.
  - **Production Security (`perno_web.security`):** Default-deny `TrustedProxyLayer` + `ClientIp`/`OriginalProto` (CIDR allowlist, right-to-left multi-header RFC 7239 `Forwarded`/`X-Forwarded-For` peeling, `::ffff:` unmapping), `RateLimitLayer` (per-shard `alloc_spy == 0` GCRA/TokenBucket LRU + striped cross-shard mode, `429` + `Retry-After` + `X-RateLimit-*`), and `CsrfLayer` + `CsrfToken` (zero body buffering on streaming/multipart requests, `Sec-Fetch-Site`, BREACH XOR-masked double-submit cookie, configurable dev/prod defaults `__Host-csrf` + `Secure=True`).
  - **Auth & Sessions (`perno_web.auth`, `perno_web.session`):** Pure-Mojo constant-time `SHA-256`/`SHA-512`/`HMAC-SHA256`/`HKDF-SHA256`/`XChaCha20-Poly1305` (192-bit nonces)/`Ed25519` (RFC 8032 + Wycheproof malleability rejection); `BearerAuth`, constant-time `ApiKeyAuth`, `JwtAuth`/`VerifiedJwt`/`JwtKeyRing`/`JwtSigner` (`HS256`/`EdDSA`, rejecting `alg=none`, `kid` rotation, `io_wall_now_ns()` `exp`/`nbf`/`iat`, `iss`/`aud`); `CookieKeyRing`, `SignedCookieJar`, `EncryptedCookieJar`, `SessionStore`, TSan-clean `InMemorySessionStore`, and `SessionLayer`/`Session`.
  - **All-Shard Metrics (`perno_web.metrics`):** `@align(128)` cache-line-padded per-shard slots + `HdrLatencyHistogram` + Prometheus `/metrics` scrape, 100% TSan-clean, `alloc_spy == 0`, preserving `RouterService <= 256 B`.
  - **Streaming NDJSON (`perno_web.stream`):** `Ndjson[T]`, `NdjsonStream`, `NdjsonSender[T]`, `NdjsonResponse` (`BodyChannel` + `TimeoutLayer`-safe) with pre-`\n` `413` line-cap enforcement.
- **Real-Time Protocols, Compression, Multipart Spooling, Async `ServeDir` & Live TLS Reload:**
  - **WebSockets (RFC 6455, RFC 8441, RFC 7692):** Thin wrapper over `perno_ws` supporting HTTP/1.1 `101` upgrades AND RFC 8441 HTTP/2 Extended CONNECT (`200 OK`, `Sec-WebSocket-Version: 13`, no `Sec-WebSocket-Key`), RFC 7692 `permessage-deflate`, virtual-clock `WsHeartbeat`, SIMD XOR unmasking, bounded `close()` timeout, and full-duplex `into_split(io)`.
  - **Server-Sent Events (`Sse`):** Tier-1 `perno_http.BodyChannel` streaming with immediate `peer_stop_token()` abort and graceful `on_shard_shutdown` drain.
  - **Async Multipart Disk Spooling (`Multipart`, `SpoolFile`, `UploadedFile`):** Delegates framing to `perno_http.spi.MultipartParser`, spills large uploads off-reactor via `File.create_unique_at(dirfd, mode=0o600)` (`O_EXCL`/`O_NOFOLLOW`), enforces `max_disk_bytes = 64 MiB` / `max_open_spool_files = 16`, and calls `SpoolFile.async_cleanup(io)` explicitly on every error/disconnect path.
  - **Async TOCTOU-Free `ServeDir` / `ServeFile`:** Off-reactor `canonicalize(io, ...)`, dirfd `openat` + `O_DIRECTORY`/`O_NOFOLLOW`, `io_fstat`, RFC 9110 `ETag`/`If-None-Match`/`If-Range`/`Range`, 4-slab ring streaming over `BodyChannel`, and `ServeFile.sendfile_to`.
  - **Streaming Compression (`zstd`, `br`, `gzip`, `deflate`):** Thin wrapper over `perno_compress` (`zstd` level 3, Brotli `br` quality 4, pure-Mojo `gzip`/`deflate`), streaming `Body.Stream`, `Cache-Control: no-transform` + `NoCompression` BREACH opt-out, `ETag` weakening, `Vary: Accept-Encoding`, and pre-limit decompression-bomb protection (`413`).
  - **Live TLS Reload & mTLS:** `TlsReloadHandle` (`.reload()`, `.rotate_ticket_keys()`, `.rotate_ticket_keys_random()`), `serve_tls_on_runtime`, borrowed `TlsAcceptor`, and typed mTLS `ConnInfo` accessors.
- **Zero Private Upstream Imports:** Every core module imports strictly public Tier-1/Tier-2 facades (`perno`, `perno.{spi,bytes,io,resilience,introspect,service}`, `perno_tls`, `perno_http`, `perno_http.spi`, `perno_compress`, `perno_ws`) — statically enforced by `pixi run test-prelude`.

---

## Three-Tier API Surface

| Tier | Import Path | Primary Symbols | Scope |
| :---: | :--- | :--- | :--- |
| **Tier 1** *(Application Prelude)* | `perno_web` | **55** symbols (`+0` growth in `0.2.0`, `<= 55` gated by `test-prelude`): `App`, `Router`, `RouteMeta`, `MethodFilter`, `WebContext`, `RequestParts`, `serve`, `serve_tls`, `WebError`, `WebErrorCode`, `Rejection`, `IntoResponse`, `Html`, `Redirect`, `FromRequestParts`, `FromRequest`, `Path`, `Query`, `Headers`, `Cookies`, `State`, `StateRef`, `ShardState`, `Extension`, `ConnInfo`, `Json`, `Form`, `Multipart`, `UploadedFile`, `RawBytes`, `Text`, `WebSocketUpgrade`, `WebSocket`, `WsMessage`, `WsCloseCode`, `WsConfig`, `Sse`, `SseEvent`, `SseSender`, `Cookie`, `CookieJar`, `SameSite`, `RequestId`, `ServeDir`, `ServeFile`, `CorsLayer`, `RequestIdLayer`, `CompressionLayer`, `DecompressionLayer`, `BodyLimitLayer`, `SecurityHeadersLayer`, `TimeoutLayer`, `Request`, `Response`, `StatusCode` | Curated app API; 100% v0.1 source-compatible; zero Tier-2 SPI leaks |
| **Tier 1 Feature Facades** *(Opt-In `0.2.0`)* | `perno_web.{openapi, security, auth, session, metrics, stream}` | Allowlist-gated v0.2 facades: OpenAPI 3.1 (`OpenApiBuilder`, `OpenApiSpec`, `OpenApiDocsRouter`), security (`TrustedProxyLayer`, `ClientIp`, `RateLimitLayer`, `CsrfLayer`, `CsrfToken`), auth (`BearerAuth`, `ApiKeyAuth`, `JwtAuth`, `VerifiedJwt`, `JwtKeyRing`, `JwtSigner`), sessions (`CookieKeyRing`, `SignedCookieJar`, `EncryptedCookieJar`, `SessionStore`, `InMemorySessionStore`, `SessionLayer`, `Session`), metrics (`MetricsRegistry`, `MetricsLayer`, `WebRuntimeStats`), streaming NDJSON (`Ndjson[T]`, `NdjsonStream`, `NdjsonSender[T]`, `NdjsonResponse`) | Allowlist-gated in `test-prelude`; zero `mojn` or `libcrypto` deps |
| **Tier 2** *(Systems Interface)* | `perno_web.spi` | `RadixTree`, `PathParams`, `WebLimitsConfig`, `PathSecurity`, `MimeType`, `ResponseScratchPool`, `LocalRc`, `WebUpgradeHandler`, `WebUpgradePayload`, `WebUpgradeSlot`, `ShardStreamTracker`, `WebIo` (`perno.spi.AnyIo`), `TlsReloadHandle`, `serve_on_runtime`, `serve_tls_on_runtime`, `serve_listener`, `serve_tls_listener`, `TestClient`, `TestResponse`, `StackLayer`, `LayeredMakeService`, `WsFrameCodec`, `WsCodecError`, `WsHeartbeat`, `PerMessageDeflateConfig`, `WsReadHalf`, `WsWriteHalf`, `MultipartParser`, `MultipartConfig`, `SpoolFile`, `DeflateEncoder`, `GzipDecoder`, `NoCompression`, `DecompressionLimits`, `JsonWriter`, `JsonReader`, `JsonCodec`, `OpenApiSchema`, `OpenApiInput`, `OpenApiOutput`, `SchemaRegistry`, `RouteSchema`, `NdjsonLineReader`, `is_ndjson_content_type`, `PooledIntoResponse`, `BodyLimitAware`, `TraceLayer` | Sans-I/O codecs, OpenAPI/NDJSON/spool seams, test harness & scratch pools |
| **Tier 3** *(Experimental)* | `perno_web.experimental` | `WebRuntimeStats`, `OpenApiRouteCatalog`, `OpenApiRouteEntry` | Opt-in shard stats & route metadata inspection |
| **Optional Companion** *(Opt-In)* | `perno_web_mojn` | `Mojn[T]`, `MojnPretty[T]`, `MojnDoc`, `MojnView`, `MojnArray`, `MojnObject`, `MojnNdjson[T]`, `MojnNdjsonStream`, `MojnNdjsonResponse`, `MojnJwtClaims[T]`, `JsonBytes`, `JsonInlineStr`, `JsonRaw`, `json_attr`, `OneOf`, `CaseStyle`, `ParseLimits` | Opt-in `mojn >=0.3.1,<0.4` integration; core `perno_web` remains 100% `mojn`-free |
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

When you also want schema annotations (`@__annotation(json_attr.camel_case, json_attr.deny_unknown_fields, ...)`), tagged `__union` / `OneOf[...]` serialization, wire-accurate OpenAPI 3.1 JSON Schema generation (`mojn.write_json_schema[T]` + `JsonSchemaOverride`), `MojnNdjson[T]`, `MojnJwtClaims[T]`, safe non-trapping dynamic JSON documents with RFC 6901 `query_pointer`, or custom `JsonSerializable`/`JsonDeserializable` codecs (`JsonBytes`, `JsonInlineStr`, `JsonRaw`), opt into the sibling **`perno_web_mojn`** package (pinned to [`mojn`](https://github.com/IbarraSamuel/mojn) `afed27b06f63aa4f8197700cea24ffd653f18a70` exclusively in `[feature.mojn]`):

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

- [`examples/production_api_v02.mojo`](examples/production_api_v02.mojo) — Core `0.2.0` batteries under `SimProactor` (`strict_fds=True`): OpenAPI 3.1 (`OpenApiBuilder.from_app`), `EdDSA` JWT (`JwtKeyRing`/`JwtSigner`/`JwtAuth`), default-deny `TrustedProxyLayer`, `RateLimitLayer`, zero-body-buffering `CsrfLayer`, `SessionLayer`, all-shard Prometheus `/metrics`, & streaming `Ndjson`.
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
