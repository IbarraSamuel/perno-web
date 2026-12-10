# Compatibility, Security Policy, Stability Tiers & Packaging Policy

This document specifies `perno-web`'s supported platforms, exact Mojo nightly `.mojoc` pinning rules, three-tier API stability contract, zero private upstream import rule, optional `perno_web_mojn` isolation policy, v0.1 vs. v0.2 scope boundaries, and downstream packaging workflows.

`perno-web` (`perno_web`, Apache-2.0) is the high-performance, pure-Mojo web framework layer built on [`perno`](https://github.com/IbarraSamuel/perno) (`6a7602876f91839944de0cf213e66b7d03b66d2f`), [`perno-tls`](https://github.com/IbarraSamuel/perno-tls) (`120513f343a4ad521a07f4e10907510b23179f83`), and [`perno-http`](https://github.com/IbarraSamuel/perno-http) (`41347af2ba6754e33bddb348e4842d3b9912bd85`), targeting exact Mojo nightly **`==1.3.0.dev2026120805`**.

The optional sibling companion package [`perno_web_mojn`](perno_web_mojn/README.md) (`perno-web-mojn`) pins [`mojn`](https://github.com/IbarraSamuel/mojn) (`b9a3fe647d0677ddf455a9ab76d43bced5428f0a`) **exclusively** in `[feature.mojn]` and `perno_web_mojn/pixi.toml`.

> **Related Guides:** [README](README.md) · [Getting Started](docs/getting-started.md) · [Architecture](docs/architecture.md) · [Security](docs/security.md) · [Optional `perno_web_mojn`](perno_web_mojn/README.md) · [Design](DESIGN.md)

---

## 1. Platform & Toolchain Matrix

| Platform | Architecture | Default Proactor | TLS Dependency | CI Coverage |
| :--- | :--- | :--- | :--- | :--- |
| **macOS** | Apple Silicon (`osx-arm64`) | `KqueueProactor` | `openssl >=3.0,<4` (`libssl.3.dylib`, transitive) | `macos-15` native + Sanitizers + Optional Mojn + Package + Consumer |
| **Linux** | `x86_64` (`linux-64`) | `IoUringProactor` *(fallback `EpollProactor`)* | `openssl >=3.0,<4` (`libssl.so.3`, transitive) | `ubuntu-24.04` native + Docker seccomp `epoll` + Sanitizers + Optional Mojn + Package + Consumer |
| **Linux** | `aarch64` (`linux-aarch64`) | `IoUringProactor` *(fallback `EpollProactor`)* | `openssl >=3.0,<4` (`libssl.so.3`, transitive) | `ubuntu-24.04-arm` native + Optional Mojn + Package + Consumer |

### Exact Mojo Pin Policy (`==1.3.0.dev2026120805`)

- Precompiled `.mojoc` archives preserve non-elaborated IR and require an **exact `mojo-compiler` version match** across the entire stack (`perno`, `perno-tls`, `perno-http`, `perno-web`, and optionally `mojn`/`perno-web-mojn`).
- All manifests (`pixi.toml`, `conda.recipe/recipe.yaml`, `perno_web_mojn/pixi.toml`, `perno_web_mojn/conda.recipe/recipe.yaml`, `.github/workflows/ci.yml`, `perno_web/_compat/__init__.mojo`) pin **`==1.3.0.dev2026120805`** with zero version ranges (`pin_compatible('mojo-compiler', exact=true)` in both recipes).
- Volatile Mojo nightly internals (`downcast`, `rebind_var`, `forget_deinit`, `optimization_level`, `sanitize_address`, `TESTED_MOJO_MIN_VERSION`, `TESTED_MOJO_SNAPSHOT`) live exclusively in `perno_web._compat`.

### Zero Private Upstream Imports

- Every module in `perno_web/` and `perno_web_mojn/` imports strictly public Tier-1/Tier-2 upstream facades: `perno`, `perno.bytes`, `perno.service`, `perno.spi`, `perno_tls`, `perno_http`, and `perno_http.spi` (plus `mojn` inside `perno_web_mojn/` only).
- Private upstream submodules (`perno.core.*`, `perno.io.*`, `perno.proactor.*`, `perno.sched.*`, `perno_http.http1.*`, `perno_http.http2.*`, etc.) are never imported by library code.

### Optional Dependency & Benchmark Toolchain Isolation

- **Optional `mojn` Isolation:** Core `perno_web/`, default `[dependencies]`, default `[package.*]`, `conda.recipe/recipe.yaml`, `pixi run test-docs`, and `pixi run test-examples` remain **100% `mojn`-free**. CI enforces this explicitly in `test-pixi-build` (`test ! -f .../mojn.mojoc`), `package` (verifying `mojn` and `perno-web-mojn` are absent from `info/index.json`), and `test-mojn`'s static lint guard.
- **Benchmark Toolchain Isolation:** External comparative benchmark toolchains (`go`, `rust`, `fastapi`, `granian`, `libnghttp2`, `wrk`) live **strictly** in the opt-in `[feature.bench]` environment (`pixi run -e bench ...`) and never leak into core dependencies or `.conda` artifacts.

---

## 2. Three-Tier Stability Contract

| Tier | Import Path | Primary Exports | Stability Commitment |
| :---: | :--- | :--- | :--- |
| **Tier 1** | `perno_web` | Curated application prelude (**55** symbols, strictly `<= 55` enforced by `pixi run test-prelude`; zero Tier-2 SPI leaks) | Core ergonomic API; breaking changes require deprecation & migration notes |
| **Tier 2** | `perno_web.spi` | Sans-I/O & systems interface: `RadixTree`, `PathParams`, `WebLimitsConfig`, `PathSecurity`, `MimeType`, `ResponseScratchPool`, `LocalRc`, `WebUpgradeHandler`, `WebUpgradePayload`, `WebUpgradeSlot`, `ShardStreamTracker`, `WebIo`, `TlsReloadHandle`, `serve_on_runtime`, `serve_tls_on_runtime`, `serve_listener`, `serve_tls_listener`, `TestClient`, `TestResponse`, `StackLayer`, `LayeredMakeService`, `WsFrameCodec`, `WsCodecError`, `sha1`, `base64_encode`, `base64_decode`, `compute_ws_accept`, `WsReadHalf`, `WsWriteHalf`, `MultipartParser`, `MultipartConfig`, `MultipartEvent`, `MultipartPartMeta`, `MultipartField`, `PartHeader`, `FormParams`, `FormField`, `DeflateEncoder`, `DeflateDecoder`, `GzipEncoder`, `GzipDecoder`, `ZlibEncoder`, `ZlibDecoder`, `DecompressionLimits`, `Crc32`, `Adler32`, `CompressionService`, `DecompressionService`, `JsonWriter`, `JsonReader`, `JsonCodec`, `check_content_length_and_collect`, `is_json_content_type`, `PooledIntoResponse`, `BodyLimitAware`, `TraceLayer`, etc. | ABI-locked within `0.x` minor releases |
| **Tier 3** | `perno_web.experimental` | `WebRuntimeStats`, `OpenApiRouteCatalog`, `OpenApiRouteEntry` (route metadata inspection over `Router.route_records()` / `RouteRecord` without schema codegen) | Evolving diagnostics & previews |
| **Optional Companion** | `perno_web_mojn` | `Mojn[T]`, `MojnPretty[T]`, `MojnDoc`, `MojnView`, `MojnArray`, `MojnObject`, `JsonBytes`, `JsonInlineStr`, `JsonRaw`, `fill_hash_seed`, `map_json_error_to_rejection`, safe `mojn` schema/codec re-exports | Opt-in sibling package tracking pinned `mojn` `0.3.x` |
| **Internal** | `perno_web._compat` | `PERNO_WEB_VERSION`, `TESTED_MOJO_MIN_VERSION`, `TESTED_MOJO_SNAPSHOT`, compiler shims | Private to `perno-web` |

---

## 3. v0.1 Scope vs. v0.2 Deferred Items

| Feature | Status | Notes |
| :--- | :---: | :--- |
| Radix routing (`static > {param} > {*rest}` over `Uri.path_span()`), `405 Allow`, `HEAD -> GET` preserving `Content-Length`, atomic `nest`/`merge`/`fallback`, per-route `Router.layer`/`App.layer` | **v0.1** | Zero-alloc `PathParams` (8 inline slots), `RouterService <= 256 B`, full `App` method parity & `RouteMeta`/`RouteRecord` hooks |
| Typed `FromRequestParts` / `FromRequest` extractors (0..4 arity) + `WebContext` + raw `Request` + typed `IntoResponse` handler errors + `TestClient` | **v0.1** | Compile-time separation of parts vs. single final body extractor; full `WebLimitsConfig` propagation |
| Upgraded built-in pure-Mojo RFC 8259 JSON (`Json[T]` + `JsonCodec`) with `ResponseScratchPool` | **v0.1** | `MaybeUninit[T]` (no `Defaultable`), borrowed `Span` key matching, Eisel-Lemire/Dragonbox, 16-byte SIMD escaping, `Dict`/`Array`/`Tuple`/fieldless `__enum`, `line:col` diagnostics, `alloc_spy == 0` |
| Optional `perno_web_mojn` companion (`mojn` v0.3) | **v0.1** | Opt-in `Mojn[T]`, `MojnPretty[T]`, safe non-trapping `MojnDoc` + RFC 6901 `query_pointer`, custom codecs (`JsonBytes`, `JsonInlineStr`, `JsonRaw`), `Mode.strict` + `ParseLimits.web` + `io_fill_random`, `alloc_spy == 0` |
| Zero-vtable `perno.service.Layer` middleware (`RequestId`, `Cors`, `BodyLimit`, `Timeout` via `TimeoutStopGuard`, `SecurityHeaders`, `Trace`) | **v0.1** | `Send + Sync`, canonical `|` composition (`StackLayer`, `LayeredMakeService`), `layer_for_shard` + `io_fill_random`, `on_shard_shutdown` drain |
| Type-keyed multi-state (`State[S]` / zero-copy `StateRef[S]`) & per-shard `!Send` `ShardState[S]` | **v0.1** | Zero locks, zero cross-shard atomics on shard-local state; `Send & Sync` shard factory contract |
| Live TLS reload (`TlsReloadHandle`) & typed mTLS `ConnInfo` (14 accessors) | **v0.1** | Wait-free atomic `.reload()`, `.rotate_ticket_keys()`, `.rotate_ticket_keys_random()`, `serve_tls_on_runtime`, borrowed `TlsAcceptor` |
| RFC 6455 WebSockets over `perno_http.UpgradedIo` (`WsFrameCodec`, SIMD unmasking, slab-backed `into_split(io)`, UTF-8, bounded `close()` timeout, `recv_with`) | **v0.1** | Preserved `req.extensions` (`WebUpgradeSlot`) handoff; HTTP/1.1 `101` upgrade; rejects H2 (`426`) |
| Server-Sent Events (`Sse`, `SseEvent`, `SseSender`) over Tier-1 `perno_http.BodyChannel` | **v0.1** | Immediate `peer_stop_token()` abort wakeup & `on_shard_shutdown` drain |
| Safe RFC 6265 cookies (`Cookie`, `CookieJar`, `Cookies`) | **v0.1** | Defaults `http_only=True`, `secure=True`, `SameSite.Lax`, `path="/"` |
| Forms (`Form[T]` with `Optional[V]`) & streaming `Multipart` (`MultipartParser`, origin-bound `MultipartField[origin]`, `UploadedFile`) | **v0.1** | Strict part/header/field/body caps & SIMD `find_subslice` boundary scanning |
| Async TOCTOU-free static files (`ServeDir`, `ServeFile`, `sendfile_to`, `BodyChannel`, `ETag`, `If-None-Match`, `If-Range`, `Range`) | **v0.1** | Off-reactor `canonicalize(io, ...)`, dirfd `openat` + `O_NOFOLLOW`, `io_fstat`, 4-slab ring streaming |
| Pure-Mojo DEFLATE/gzip/zlib (`CompressionLayer`, `DecompressionLayer`) | **v0.1** | Pooled `DeflateEncoder`, `comptime` `DeflateDecoder`, streaming `Body.Stream` compression (`text/event-stream` bypass, `weaken_etag`, `Vary`), pre-limit decompression-bomb protection (`413`/`415`/`400`) |
| OpenAPI JSON/YAML schema generation | **v0.2** | Deferred; `RouteMeta`, `RouteRecord`, and `OpenApiRouteCatalog` provide hooks |
| Distributed server-side session stores | **v0.2** | Deferred; v0.1 ships stateless safe cookies (`Cookie`, `CookieJar`) |
| Reverse-proxy suites | **v0.2** | Deferred |

---

## 4. Local Conda Build (`rattler-build`)

### Core Stack (4 Steps — Zero `mojn` Dependency)

```bash
git clone https://github.com/IbarraSamuel/perno.git /tmp/_perno
git -C /tmp/_perno checkout 6a7602876f91839944de0cf213e66b7d03b66d2f
pixi exec rattler-build build --recipe /tmp/_perno/conda.recipe/recipe.yaml \
  -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda

git clone https://github.com/IbarraSamuel/perno-tls.git /tmp/_perno_tls
git -C /tmp/_perno_tls checkout 120513f343a4ad521a07f4e10907510b23179f83
pixi exec rattler-build build --recipe /tmp/_perno_tls/conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda

git clone https://github.com/IbarraSamuel/perno-http.git /tmp/_perno_http
git -C /tmp/_perno_http checkout 41347af2ba6754e33bddb348e4842d3b9912bd85
pixi exec rattler-build build --recipe /tmp/_perno_http/conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda

pixi exec rattler-build build --recipe conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda
```

### Optional Step 5 — `perno-web-mojn` Companion Package

```bash
git clone https://github.com/IbarraSamuel/mojn.git /tmp/_mojn
git -C /tmp/_mojn checkout b9a3fe647d0677ddf455a9ab76d43bced5428f0a
pixi exec rattler-build build --recipe /tmp/_mojn/conda.recipe/recipe.yaml \
  -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda

pixi exec rattler-build build --recipe perno_web_mojn/conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda
```
