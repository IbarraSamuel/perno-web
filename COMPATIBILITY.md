# Compatibility, Security Policy, Stability Tiers & Packaging Policy

This document specifies `perno-web`'s supported platforms, exact Mojo nightly `.mojoc` pinning rules, three-tier API stability contract, v0.1 vs. v0.2 scope boundaries, security defaults, and downstream packaging workflows.

`perno-web` (`perno_web`, Apache-2.0) is the high-performance, pure-Mojo web framework layer built on [`perno`](https://github.com/IbarraSamuel/perno) (`ac7cc50178a51e2e0470addec370e7dcdba6c921`), [`perno-tls`](https://github.com/IbarraSamuel/perno-tls) (`c1c1f154381430b67554dbcd243e71c448c65790`), and [`perno-http`](https://github.com/IbarraSamuel/perno-http) (`1662d55afd3fe45969815a234c012f9a28a9eb4d`), targeting exact Mojo nightly **`==1.3.0.dev2026120805`**.

> **Related Guides:** [README](README.md) · [Getting Started](docs/getting-started.md) · [Architecture](docs/architecture.md) · [Security](docs/security.md) · [Design](DESIGN.md)

---

## 1. Platform & Toolchain Matrix

| Platform | Architecture | Default Proactor | TLS Dependency | CI Coverage |
| :--- | :--- | :--- | :--- | :--- |
| **macOS** | Apple Silicon (`osx-arm64`) | `KqueueProactor` | `openssl >=3.0,<4` (`libssl.3.dylib`, transitive) | `macos-15` native + Sanitizers + Package + Consumer |
| **Linux** | `x86_64` (`linux-64`) | `IoUringProactor` *(fallback `EpollProactor`)* | `openssl >=3.0,<4` (`libssl.so.3`, transitive) | `ubuntu-24.04` native + Docker seccomp `epoll` + Sanitizers + Package + Consumer |
| **Linux** | `aarch64` (`linux-aarch64`) | `IoUringProactor` *(fallback `EpollProactor`)* | `openssl >=3.0,<4` (`libssl.so.3`, transitive) | `ubuntu-24.04-arm` native + Package + Consumer |

### Exact Mojo Pin Policy (`==1.3.0.dev2026120805`)

- Precompiled `.mojoc` archives preserve non-elaborated IR and require an **exact `mojo-compiler` version match** across the entire stack (`perno`, `perno-tls`, `perno-http`, `perno-web`).
- All manifests (`pixi.toml`, `conda.recipe/recipe.yaml`, `.github/workflows/ci.yml`, `perno_web/_compat/__init__.mojo`) pin **`==1.3.0.dev2026120805`** with zero version ranges (`pin_compatible('mojo-compiler', exact=true)` in `conda.recipe/recipe.yaml`).
- Volatile Mojo nightly internals (`downcast`, `rebind_var`, `forget_deinit`, `optimization_level`, `sanitize_address`, `TESTED_MOJO_MIN_VERSION`, `TESTED_MOJO_SNAPSHOT`) live exclusively in `perno_web._compat`.

### Benchmark Toolchain Isolation

- External comparative benchmark toolchains (`go`, `rust`, `fastapi`, `granian`, `libnghttp2`, `wrk`) live **strictly** in the opt-in `[feature.bench]` environment (`pixi run -e bench ...`).
- Neither default `[dependencies]` nor `conda.recipe/recipe.yaml` depends on any benchmark toolchain; CI's `package` job enforces this explicitly against `info/index.json`.

---

## 2. Three-Tier Stability Contract

| Tier | Import Path | Primary Exports | Stability Commitment |
| :---: | :--- | :--- | :--- |
| **Tier 1** | `perno_web` | Curated application prelude (**54** symbols, strictly `<= 55` enforced by `pixi run test-prelude`; zero Tier-2 SPI leaks) | Core ergonomic API; breaking changes require deprecation & migration notes |
| **Tier 2** | `perno_web.spi` | Sans-I/O & systems interface: `RadixTree`, `PathParams`, `WebLimitsConfig`, `PathSecurity`, `MimeType`, `ResponseScratchPool`, `LocalRc`, `WebUpgradeHandler`, `WebUpgradePayload`, `ShardStreamTracker`, `WebIo`, `WsFrameCodec`, `WsCodecError`, `sha1`, `base64_encode`, `base64_decode`, `compute_ws_accept`, `WsReadHalf`, `WsWriteHalf`, `MultipartParser`, `MultipartConfig`, `MultipartEvent`, `MultipartPartMeta`, `MultipartField`, `PartHeader`, `FormParams`, `FormField`, `DeflateEncoder`, `DeflateDecoder`, `GzipEncoder`, `GzipDecoder`, `ZlibEncoder`, `ZlibDecoder`, `DecompressionLimits`, `Crc32`, `Adler32`, `CompressionService`, `DecompressionService`, `JsonWriter`, `JsonReader`, `JsonCodec`, `PooledIntoResponse`, `BodyLimitAware`, `TraceLayer`, etc. | ABI-locked within `0.x` minor releases |
| **Tier 3** | `perno_web.experimental` | `WebRuntimeStats`, `OpenApiRouteCatalog`, `OpenApiRouteEntry` (route metadata inspection over `Router.route_records()` / `RouteRecord` without schema codegen) | Evolving diagnostics & previews |
| **Internal** | `perno_web._compat` | `PERNO_WEB_VERSION`, `TESTED_MOJO_MIN_VERSION`, `TESTED_MOJO_SNAPSHOT`, compiler shims | Private to `perno-web` |

---

## 3. v0.1 Scope vs. v0.2 Deferred Items

| Feature | Status | Notes |
| :--- | :---: | :--- |
| Radix routing (`static > {param} > {*rest}`), `405 Allow`, `HEAD -> GET` fallback, `nest`/`merge`/`fallback` | **v0.1** | Zero-alloc `PathParams` (8 inline slots) + `RouteMeta`/`RouteRecord` hooks |
| Typed `FromRequestParts` / `FromRequest` extractors (0..4 arity) + `WebContext` + raw `Request` | **v0.1** | Compile-time separation of parts vs. single final body extractor |
| Pure-Mojo RFC 8259 JSON (`Json[T]` + `reflect[T]`) with `ResponseScratchPool` | **v0.1** | `alloc_spy == 0` steady-state routed JSON responses |
| Zero-vtable `perno.service.Layer` middleware (`RequestId`, `Cors`, `BodyLimit`, `Timeout`, `SecurityHeaders`, `Trace`) | **v0.1** | Static `|` composition (`WebStackLayer`, `LayeredMakeService`) |
| Shared `State[S]` (`Send + Copyable`) & per-shard `!Send` `ShardState[S]` (`MakeService`) | **v0.1** | Zero locks, zero cross-shard atomics on shard-local state |
| RFC 6455 WebSockets over `perno_http.UpgradedIo` (`WsFrameCodec`, split halves, UTF-8, masking) | **v0.1** | HTTP/1.1 `101` upgrade (`resp.extensions` payload handoff); rejects H2 |
| Server-Sent Events (`Sse`, `SseEvent`, `SseSender`) over `Body.Stream` / `H2BodySlot` | **v0.1** | `on_abort_fn` closes channel + trips `StopSource` immediately |
| Safe RFC 6265 cookies (`Cookie`, `CookieJar`, `Cookies`) | **v0.1** | Defaults `http_only=True`, `secure=True`, `SameSite.Lax`, `path="/"` |
| Forms (`Form[T]`) & streaming `Multipart` (`MultipartParser`, `MultipartField`, `UploadedFile`) | **v0.1** | Strict part/header/field/body caps |
| Static files (`ServeDir`, `ServeFile`, `Body.Stream`, `ETag`, `Range`, traversal/symlink/case checks) | **v0.1** | Explicit `Content-Length` on `Body.Stream`; `SimProactor`-safe `lstat` |
| Pure-Mojo DEFLATE/gzip/zlib (`CompressionLayer`, `DecompressionLayer`) | **v0.1** | Incremental decompression-bomb limits (`413` / `415` / `400`) |
| OpenAPI JSON/YAML schema generation | **v0.2** | Deferred; `RouteMeta`, `RouteRecord`, and `OpenApiRouteCatalog` provide hooks |
| Distributed server-side session stores | **v0.2** | Deferred; v0.1 ships stateless safe cookies (`Cookie`, `CookieJar`) |
| Reverse-proxy suites | **v0.2** | Deferred |

---

## 4. Four-Step Local Conda Build (`rattler-build`)

```bash
git clone https://github.com/IbarraSamuel/perno.git /tmp/_perno
git -C /tmp/_perno checkout ac7cc50178a51e2e0470addec370e7dcdba6c921
pixi exec rattler-build build --recipe /tmp/_perno/conda.recipe/recipe.yaml \
  -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda

git clone https://github.com/IbarraSamuel/perno-tls.git /tmp/_perno_tls
git -C /tmp/_perno_tls checkout c1c1f154381430b67554dbcd243e71c448c65790
pixi exec rattler-build build --recipe /tmp/_perno_tls/conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda

git clone https://github.com/IbarraSamuel/perno-http.git /tmp/_perno_http
git -C /tmp/_perno_http checkout 1662d55afd3fe45969815a234c012f9a28a9eb4d
pixi exec rattler-build build --recipe /tmp/_perno_http/conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda

pixi exec rattler-build build --recipe conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max-nightly -c conda-forge --output-dir dist-conda
```
