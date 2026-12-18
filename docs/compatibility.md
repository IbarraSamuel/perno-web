# Compatibility, Stability Tiers & Packaging Policy

This document specifies `perno-web`'s supported platforms, exact Mojo `==1.3.0` `.mojoc` pinning policy, three-tier API stability contract and full symbol inventory, zero private upstream import rule, optional `perno_web_mojn` isolation policy, shipped vs. deferred capabilities, and local Conda packaging workflows.

`perno-web` (`perno_web`, **`0.2.0`**, Apache-2.0) targets Unix platforms natively on exact Mojo **`==1.3.0`**, built on pinned [`perno`](https://github.com/IbarraSamuel/perno) (`d839428eb5e2684244b9b1ed4fa287af25576ca0`), [`perno-tls`](https://github.com/IbarraSamuel/perno-tls) (`cac2fa978261487ae4610eb13d381228838d7d36`), and [`perno-http`](https://github.com/IbarraSamuel/perno-http) (`2f5477e453e0d2d3ec4e2711dd626d17cb706429`, including sibling `perno-compress` and `perno-ws`).

The optional sibling companion package [`perno_web_mojn`](../perno_web_mojn/README.md) (`perno-web-mojn 0.2.0`) pins [`mojn`](https://github.com/IbarraSamuel/mojn) (`d14d7cd36edd3cdab972a5ca002e53f2d5be2c87`, `>=0.3.1,<0.4`) **exclusively** inside `[feature.mojn]` and `perno_web_mojn/pixi.toml`.

> **Related Guides:** [README](../README.md) · [Getting Started](getting-started.md) · [Architecture](architecture.md) · [Security](security.md) · [Benchmarks](benchmarks.md) · [Optional `perno_web_mojn`](../perno_web_mojn/README.md) · [Design](../DESIGN.md)

---

## 1. Platform & Toolchain Matrix

| Platform | Architecture | Default Proactor | TLS Dependency | CI Coverage |
| :--- | :--- | :--- | :--- | :--- |
| **macOS** | Apple Silicon (`osx-arm64`) | `KqueueProactor` | `openssl >=3.0,<4` (`libssl.3.dylib`, transitive) | `macos-15` native + Sanitizers + Optional Mojn + Package + Consumer |
| **Linux** | `x86_64` (`linux-64`) | `IoUringProactor` *(fallback `EpollProactor`)* | `openssl >=3.0,<4` (`libssl.so.3`, transitive) | `ubuntu-24.04` native + Docker seccomp `epoll` + Sanitizers + Optional Mojn + Package + Consumer |
| **Linux** | `aarch64` (`linux-aarch64`) | `IoUringProactor` *(fallback `EpollProactor`)* | `openssl >=3.0,<4` (`libssl.so.3`, transitive) | `ubuntu-24.04-arm` native + Optional Mojn + Package + Consumer |

### Exact Mojo Pin Policy (`==1.3.0`)

- Precompiled `.mojoc` archives preserve non-elaborated IR and require an **exact `mojo-compiler` version match** across the entire stack (`perno`, `perno-tls`, `perno-http`, `perno-compress`, `perno-ws`, `perno-web`, and optionally `mojn`/`perno-web-mojn`).
- All manifests (`pixi.toml`, `conda.recipe/recipe.yaml`, `perno_web_mojn/pixi.toml`, `perno_web_mojn/conda.recipe/recipe.yaml`, `.github/workflows/ci.yml`, `perno_web/_compat/__init__.mojo`) pin **`==1.3.0`** with zero version ranges (`pin_compatible('mojo-compiler', exact=true)` in both Conda recipes).
- Compiler/stdlib compatibility shims (`EnumLike`, `downcast`, `rebind_var`, `forget_deinit`, `optimization_level`, `sanitize_address`, `PERNO_WEB_VERSION`, `TESTED_MOJO_MIN_VERSION`, `TESTED_MOJO_SNAPSHOT`) live exclusively in `perno_web._compat`.

### Zero Private Upstream Imports & Pure-Mojo Crypto

- Every module in `perno_web/` and `perno_web_mojn/` imports strictly public Tier-1/Tier-2 upstream facades: `perno`, `perno.bytes`, `perno.io`, `perno.resilience`, `perno.introspect`, `perno.service`, `perno.spi`, `perno_tls`, `perno_http`, `perno_http.spi`, `perno_compress`, and `perno_ws` (plus `mojn` inside `perno_web_mojn/` only).
- Private upstream submodules (`perno.core.*`, `perno.sys.*`, `perno.proactor.*`, `perno.sched.*`, `perno_http.http1.*`, `perno_http.http2.*`) are never imported by library code (statically enforced by `pixi run test-prelude`).
- All v0.2 cryptography (`SHA-256`/`SHA-512`/`HMAC-SHA256`/`HKDF-SHA256`/`XChaCha20-Poly1305`/`Ed25519`), OpenAPI 3.1, sessions, CSRF, rate limiting, upgraded JSON, cookies, and multipart spooling run in pure Mojo (zero `libcrypto` FFI); `openssl >=3.0,<4`, `ca-certificates`, `libzstd`, and `libbrotli` propagate cleanly from `perno-tls` and `perno-compress`.

### Optional Dependency & Benchmark Toolchain Isolation

- **Optional `mojn` Isolation:** Core `perno_web/`, default `[dependencies]`, default `[package.*]`, `conda.recipe/recipe.yaml`, `pixi run test-docs`, and `pixi run test-examples` remain **100% `mojn`-free**. CI enforces this in `test-pixi-build` (`test ! -f .../mojn.mojoc`), `package` (verifying `mojn` and `perno-web-mojn` are absent from `.conda` `info/index.json`), and `test-mojn`'s static lint guard.
- **Benchmark Toolchain Isolation:** External comparative benchmark toolchains (`go`, `rust`, `fastapi`, `granian`, `libnghttp2`, `wrk`) live strictly in `[feature.bench]` (`pixi run -e bench ...`) and never leak into core dependencies or `.conda` artifacts.

---

## 2. Three-Tier API Surface & Stability Contract

| Tier | Import Path | Exported Symbols | Stability Commitment |
| :---: | :--- | :--- | :--- |
| **Tier 1** *(Application Prelude)* | `perno_web` | **55** symbols (`+0` growth in `0.2.0`, `<= 55` gated by `test-prelude`; zero Tier-2 SPI leaks): `App`, `Router`, `RouteMeta`, `MethodFilter`, `WebContext`, `RequestParts`, `serve`, `serve_tls`, `WebError`, `WebErrorCode`, `Rejection`, `IntoResponse`, `Html`, `Redirect`, `FromRequestParts`, `FromRequest`, `Path`, `Query`, `Headers`, `Cookies`, `State`, `StateRef`, `ShardState`, `Extension`, `ConnInfo`, `Json`, `Form`, `Multipart`, `UploadedFile`, `RawBytes`, `Text`, `WebSocketUpgrade`, `WebSocket`, `WsMessage`, `WsCloseCode`, `WsConfig`, `Sse`, `SseEvent`, `SseSender`, `Cookie`, `CookieJar`, `SameSite`, `RequestId`, `ServeDir`, `ServeFile`, `CorsLayer`, `RequestIdLayer`, `CompressionLayer`, `DecompressionLayer`, `BodyLimitLayer`, `SecurityHeadersLayer`, `TimeoutLayer`, `Request`, `Response`, `StatusCode` | Curated app API; 100% v0.1 source-compatible; breaking changes require deprecation & migration notes |
| **Tier 1 Feature Facades** *(Opt-In `0.2.0`)* | `perno_web.{openapi, security, auth, session, metrics, stream}` | Allowlist-gated v0.2 facades: **OpenAPI 3.1** (`OpenApiInfo`, `OpenApiSpec`, `OpenApiBuilder`, `OpenApiDocsConfig`, `OpenApiDocsRouter`); **security** (`TrustedProxyConfig`, `TrustedProxyService`, `TrustedProxyLayer`, `ClientIp`, `OriginalProto`, `resolve_client_ip`, `RateLimitAlgorithm`, `RateLimitKeyKind`, `RateLimitConfig`, `RateLimitService`, `RateLimitLayer`, `CsrfToken`, `CsrfConfig`, `CsrfService`, `CsrfLayer`, `verify_csrf_form_token`); **auth** (`BearerAuth`, `ApiKeyConfig`, `ApiKeyAuth`, `JwtAlgorithm`, `JwtHeader`, `StandardJwtClaims`, `JwtValidationConfig`, `VerifiedJwt`, `JwtVerifier`, `JwtKeyRing`, `JwtSigner`, `JwtAuth`); **sessions** (`CookieKeyRing`, `SignedCookieJar`, `EncryptedCookieJar`, `SessionData`, `SessionStore`, `InMemorySessionStore`, `Session`, `SessionConfig`, `SessionService`, `SessionLayer`); **metrics** (`WebRuntimeStats`, `MetricsRegistry`, `MetricsService`, `MetricsLayer`); **streaming NDJSON** (`Ndjson[T]`, `NdjsonStream`, `NdjsonLineReader`, `NdjsonSender[T]`, `NdjsonResponse`, `is_ndjson_content_type`) | Allowlist-gated by `pixi run test-prelude`; zero `mojn` or `libcrypto` deps |
| **Tier 2** *(Systems Interface)* | `perno_web.spi` | Sans-I/O & systems interface: `RadixTree`, `RouteMatch`, `RouteRecord`, `RouterService`, `AppMakeService`, `PathParams`, `PathParamSlot`, `QueryParams`, `WebLimitsConfig`, `PathSecurity`, `MimeType`, `ResponseScratchPool`, `LocalRc`, `WebUpgradeHandler`, `WebUpgradePayload`, `WebUpgradeSlot`, `ShardStreamTracker`, `WebIo` (`perno.spi.AnyIo`), `TlsReloadHandle`, `serve_on_runtime`, `serve_tls_on_runtime`, `serve_listener`, `serve_tls_listener`, `TestClient`, `TestResponse`, `StackLayer`, `LayeredMakeService`, `WsFrameCodec`, `WsCodecError`, `WsHeartbeat`, `WsHeartbeatConfig`, `PerMessageDeflateConfig`, `NegotiatedPerMessageDeflate`, `WsReadHalf`, `WsWriteHalf`, `WsServerHandshake`, `sha1`, `base64_encode`, `base64_decode`, `compute_ws_accept`, `MultipartParser`, `MultipartConfig`, `MultipartEvent`, `MultipartPartMeta`, `MultipartField`, `PartHeader`, `SpoolFile`, `FormParams`, `FormField`, `DeflateEncoder`, `DeflateDecoder`, `GzipEncoder`, `GzipDecoder`, `ZlibEncoder`, `ZlibDecoder`, `ZstdEncoder`, `ZstdDecoder`, `BrotliEncoder`, `BrotliDecoder`, `StreamEncoder`, `StreamDecoder`, `CompressionConfig`, `ContentEncoding`, `NoCompression`, `DecompressionLimits`, `Crc32`, `Adler32`, `JsonWriter`, `JsonReader`, `JsonCodec`, `OpenApiSchema`, `OpenApiInput`, `OpenApiOutput`, `OpenApiParam`, `SchemaRegistry`, `RouteSchema`, `NdjsonLineReader`, `is_ndjson_content_type`, `check_content_length_and_collect`, `is_json_content_type`, `PooledIntoResponse`, `BodyLimitAware`, `WithStatus`, `TraceLayer`, `PERNO_WEB_VERSION`, `TESTED_MOJO_MIN_VERSION`, `TESTED_MOJO_SNAPSHOT` | ABI-locked within `0.x` minor releases |
| **Tier 3** *(Experimental)* | `perno_web.experimental` | `WebRuntimeStats` *(promoted to `perno_web.metrics`, re-exported for v0.1 compat)*, `OpenApiRouteCatalog`, `OpenApiRouteEntry` | Evolving diagnostics & previews |
| **Optional Companion** *(Opt-In)* | `perno_web_mojn` | `Mojn[T]`, `MojnPretty[T]`, `MojnDoc`, `MojnView`, `MojnArray`, `MojnObject`, `MojnNdjson[T]`, `MojnNdjsonReader[T]`, `MojnNdjsonStream`, `MojnNdjsonSender[T]`, `MojnNdjsonResponse`, `MojnJwtClaims[T]`, `decode_jwt_claims`, `register_mojn_schema`, `JsonBytes`, `JsonInlineStr`, `JsonRaw`, `fill_hash_seed`, `map_json_error_to_rejection`, plus safe `mojn` schema/codec re-exports (`json_attr`, `OneOf`, `CaseStyle`, `ParseLimits`, etc.) | Opt-in sibling package tracking `mojn >=0.3.1,<0.4` |
| **Internal** | `perno_web._compat` | `PERNO_WEB_VERSION`, `TESTED_MOJO_MIN_VERSION`, `TESTED_MOJO_SNAPSHOT`, Mojo `1.3.0` compiler shims | Private to `perno-web` |

---

## 3. Feature Availability Matrix

| Feature | Introduced | Notes |
| :--- | :---: | :--- |
| Radix routing (`static > {param} > {*rest}` over `Uri.path_span()`), `405 Allow`, `HEAD -> GET` preserving `Content-Length`, atomic `nest`/`merge`/`fallback`, per-route `Router.layer`/`App.layer` | **0.1.0** | Zero-alloc `PathParams` (8 inline slots), `RouterService <= 256 B`, full `App` method parity & `RouteMeta`/`RouteRecord` hooks |
| Typed `FromRequestParts` / `FromRequest` extractors (0..4 arity) + `WebContext` + raw `Request` + typed `IntoResponse` handler errors + `TestClient` | **0.1.0** | Compile-time separation of parts vs. single final body extractor; full `WebLimitsConfig` propagation |
| Built-in pure-Mojo RFC 8259 JSON (`Json[T]` + `JsonCodec`) with `ResponseScratchPool` | **0.1.0** | `MaybeUninit[T]` (no `Defaultable`), borrowed `Span` key matching, Eisel-Lemire/Dragonbox, 16-byte SIMD escaping, `Dict`/`Array`/`Tuple`/fieldless `enum`, `line:col` diagnostics, `alloc_spy == 0` |
| Zero-vtable `perno.service.Layer` middleware (`RequestId`, `Cors`, `BodyLimit`, `Timeout` via `TimeoutStopGuard`, `SecurityHeaders`, `Trace`) | **0.1.0** | `Send + Sync`, canonical `|` composition (`StackLayer`, `LayeredMakeService`), `layer_for_shard` + `io_fill_random`, `on_shard_shutdown` drain |
| Type-keyed multi-state (`State[S]` / zero-copy `StateRef[S]`) & per-shard `!Send` `ShardState[S]` | **0.1.0** | Zero locks or cross-shard atomics on shard-local state; `Send & Sync` shard factory contract |
| Live TLS reload (`TlsReloadHandle`) & typed mTLS `ConnInfo` (14 accessors) | **0.1.0** | Wait-free atomic `.reload()`, `.rotate_ticket_keys()`, `.rotate_ticket_keys_random()`, `serve_tls_on_runtime`, borrowed `TlsAcceptor` |
| Server-Sent Events (`Sse`, `SseEvent`, `SseSender`) over Tier-1 `perno_http.BodyChannel` | **0.1.0** | Immediate `peer_stop_token()` abort wakeup & `on_shard_shutdown` drain |
| Safe RFC 6265 cookies (`Cookie`, `CookieJar`, `Cookies`) | **0.1.0** | Defaults `http_only=True`, `secure=True`, `SameSite.Lax`, `path="/"` |
| Forms (`Form[T]` with `Optional[V]`) & streaming `Multipart` (`MultipartParser`, origin-bound `MultipartField[origin]`, `UploadedFile`) | **0.1.0** | Strict caps, SIMD boundary scanning; async off-reactor `SpoolFile` disk spooling added in **0.2.0** |
| Async TOCTOU-free static files (`ServeDir`, `ServeFile`, `sendfile_to`, `BodyChannel`, `ETag`, `If-None-Match`, `If-Range`, `Range`) | **0.1.0** | Off-reactor `canonicalize(io, ...)`, dirfd `openat` + `O_NOFOLLOW`, `io_fstat`, 4-slab ring streaming |
| WebSockets (`WebSocketUpgrade`, `WebSocket` over `perno_ws`) | **0.1.0 / 0.2.0** | HTTP/1.1 `101` upgrade + `into_split(io)` + bounded `close()` timeout (`0.1.0`); RFC 8441 HTTP/2 Extended CONNECT (`200 OK`), RFC 7692 `permessage-deflate`, & `WsHeartbeat` (`0.2.0`; non-extended H2 requests receive `426 Upgrade Required`) |
| Streaming compression (`CompressionLayer`, `DecompressionLayer` over `perno_compress`) | **0.1.0 / 0.2.0** | Pure-Mojo DEFLATE/gzip/zlib (`0.1.0`); `zstd` level 3, Brotli `br` quality 4, `Cache-Control: no-transform`, & `NoCompression` BREACH opt-out (`0.2.0`) |
| OpenAPI 3.1 JSON schema generation & opt-in CSP docs UI (`perno_web.openapi`) | **0.2.0** | Pure `std.reflection` + `OpenApiSchema`/`OpenApiInput`/`OpenApiOutput` + `SchemaRegistry.register_raw_schema` + cycle/depth guards + cached `GET /openapi.json` (`alloc_spy == 0`) |
| Production security middleware (`perno_web.security`) | **0.2.0** | Default-deny `TrustedProxyLayer`, per-shard `alloc_spy == 0` `RateLimitLayer` (GCRA/TokenBucket + striped mode), zero-body-buffering `CsrfLayer` (BREACH XOR-mask, `Sec-Fetch-Site`) |
| Pure-Mojo constant-time crypto, auth, JWT, signed/encrypted cookies & sessions (`perno_web.{auth, session}`) | **0.2.0** | Zero `libcrypto` FFI: `SHA-256`/`SHA-512`/`HMAC-SHA256`/`HKDF-SHA256`/`XChaCha20-Poly1305`/`Ed25519`, `BearerAuth`, `ApiKeyAuth`, `JwtAuth` (`HS256`/`EdDSA`), `SignedCookieJar`, `EncryptedCookieJar`, `SessionStore` + `InMemorySessionStore` |
| All-shard metrics & Prometheus exposition (`perno_web.metrics`) | **0.2.0** | `@align(128)` per-shard counters + `HdrLatencyHistogram` + `/metrics` scrape, TSan-clean, `alloc_spy == 0` |
| Streaming NDJSON (`perno_web.stream`) & async multipart disk spooling (`SpoolFile`) | **0.2.0** | `Ndjson[T]`/`NdjsonStream`/`NdjsonResponse` (pre-`\n` `413` cap, `TimeoutLayer`-safe) + `SpoolFile` (`File.create_unique_at(dirfd, mode=0o600)`, explicit `async_cleanup(io)`) |
| Optional `perno_web_mojn` companion (`mojn >=0.3.1,<0.4`) | **0.1.0 / 0.2.0** | `Mojn[T]`, `MojnPretty[T]`, safe `MojnDoc` + RFC 6901 `query_pointer`, custom codecs (`0.1.0`); OpenAPI 3.1 schemas, `MojnNdjson*`, & `MojnJwtClaims[T]` (`0.2.0`) |
| Reverse-proxy / load-balancer layer & asymmetric `RS256`/`ES256` JWKS | **0.3.0+** | Deferred beyond `0.2.0` |

---

## 4. Verifying Toolchain Version in Code

```mojo
from std.testing import assert_equal

from perno_web.spi import (
    PERNO_WEB_VERSION,
    TESTED_MOJO_MIN_VERSION,
    TESTED_MOJO_SNAPSHOT,
)


def main() raises:
    assert_equal(PERNO_WEB_VERSION, "0.2.0")
    assert_equal(TESTED_MOJO_MIN_VERSION, "1.3.0")
    assert_equal(TESTED_MOJO_SNAPSHOT, "1.3.0")
```

---

## 5. Local Conda Build (`rattler-build`)

### Core Stack (Zero `mojn` Dependency)

```bash
git clone https://github.com/IbarraSamuel/perno /tmp/_perno
git -C /tmp/_perno checkout d839428eb5e2684244b9b1ed4fa287af25576ca0
pixi exec rattler-build build --recipe /tmp/_perno/conda.recipe/recipe.yaml \
  -c https://conda.modular.com/max -c conda-forge --output-dir dist-conda

git clone https://github.com/IbarraSamuel/perno-tls /tmp/_perno_tls
git -C /tmp/_perno_tls checkout cac2fa978261487ae4610eb13d381228838d7d36
pixi exec rattler-build build --recipe /tmp/_perno_tls/conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max -c conda-forge --output-dir dist-conda

git clone https://github.com/IbarraSamuel/perno-http /tmp/_perno_http
git -C /tmp/_perno_http checkout 2f5477e453e0d2d3ec4e2711dd626d17cb706429
pixi exec rattler-build build --recipe /tmp/_perno_http/conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max -c conda-forge --output-dir dist-conda
pixi exec rattler-build build --recipe /tmp/_perno_http/perno_compress/conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max -c conda-forge --output-dir dist-conda
pixi exec rattler-build build --recipe /tmp/_perno_http/perno_ws/conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max -c conda-forge --output-dir dist-conda

pixi exec rattler-build build --recipe conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max -c conda-forge --output-dir dist-conda
```

### Optional `perno-web-mojn` Companion Package

```bash
git clone https://github.com/IbarraSamuel/mojn.git /tmp/_mojn
git -C /tmp/_mojn checkout d14d7cd36edd3cdab972a5ca002e53f2d5be2c87
pixi exec rattler-build build --recipe /tmp/_mojn/conda.recipe/recipe.yaml \
  -c https://conda.modular.com/max -c conda-forge --output-dir dist-conda

pixi exec rattler-build build --recipe perno_web_mojn/conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max -c conda-forge --output-dir dist-conda
```
