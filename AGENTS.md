# AGENTS.md — Perno-Web (`perno_web`)

Guide for AI coding agents **consuming** `perno-web` in Mojo applications and **contributing** to this repository.

## 1. Package Overview & Ecosystem Selection

`perno-web` is a zero-allocation, Axum-style web framework in pure Mojo built on `perno`, `perno-tls`, and `perno-http`. Core `perno-web` ships built-in pure-Mojo JSON (`Json[T]`) and is strictly `mojn`-free and `libcrypto`-free.

| Package | Repo | Use When You Need |
| :--- | :--- | :--- |
| **`perno`** | `IbarraSamuel/perno` | Custom TCP/UDP/Unix/file/subprocess async I/O, DST, or parallel compute |
| **`perno-tls`** | `IbarraSamuel/perno-tls` | TLS 1.2/1.3, mTLS, ALPN, SNI hot reload, `MaybeTlsStream` |
| **`perno-http`** | `IbarraSamuel/perno-http` | Raw HTTP/1.1 & HTTP/2 server, pooled client, Sans-I/O codecs |
| **`perno-web`** *(this repo)* | `IbarraSamuel/perno-web` | REST APIs, radix routing, typed extractors, middleware, WS/SSE, OpenAPI 3.1, auth, metrics |

Optional sibling inside this repo (NEVER leak into core `perno_web/`):
- [`perno_web_mojn/AGENTS.md`](perno_web_mojn/AGENTS.md) — opt-in `mojn` (`>=0.3.1,<0.4`) companion (`Mojn[T]`, `json_attr.*`, `MojnDoc`, `MojnNdjson`, `MojnJwtClaims`).

## 2. Installation & Environment Constraints

```toml
[workspace]
name = "my-web-app"
version = "0.1.0"
channels = ["https://conda.modular.com/max/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0"
perno-web = { git = "https://github.com/IbarraSamuel/perno-web", tag = "v1.3.3" }
```

- **Exact compiler pin:** `.mojoc` archives require `mojo ==1.3.0`.
- **Supported platforms:** `osx-arm64`, `linux-64`, `linux-aarch64`.
- **Linux containers / seccomp:** Set `PERNO_ALLOW_EPOLL_FALLBACK=1` if `io_uring_setup` is blocked.

## 3. Consumer Guide — Public API & Imports

- **Tier 1 (`from perno_web import ...`)** — curated prelude (`55/55` cap):
  - App & server: `App`, `Router`, `RouteMeta`, `MethodFilter`, `WebContext`, `RequestParts`, `serve`, `serve_tls`, `Request`, `Response`, `StatusCode`, `Html`, `Redirect`, `WebError`, `WebErrorCode`, `Rejection`, `IntoResponse`.
  - Extractors: `FromRequestParts`, `FromRequest`, `Path`, `Query`, `Headers`, `Cookies`, `State`, `StateRef`, `ShardState`, `Extension`, `ConnInfo`, `Json`, `Form`, `Multipart`, `UploadedFile`, `RawBytes`, `Text`.
  - Real-time & static: `WebSocketUpgrade`, `WebSocket`, `WsMessage`, `WsCloseCode`, `WsConfig`, `Sse`, `SseEvent`, `SseSender`, `Cookie`, `CookieJar`, `SameSite`, `RequestId`, `ServeDir`, `ServeFile`.
  - Middleware layers: `CorsLayer`, `RequestIdLayer`, `CompressionLayer`, `DecompressionLayer`, `BodyLimitLayer`, `SecurityHeadersLayer`, `TimeoutLayer`.
- **Tier 1 Feature Facades (opt-in production batteries, zero `mojn`/`libcrypto`):**
  - `perno_web.openapi` — `OpenApiInfo`, `OpenApiSpec`, `OpenApiBuilder`, `OpenApiDocsConfig`, `OpenApiDocsRouter`.
  - `perno_web.security` — `ClientIp`, `OriginalProto`, `TrustedProxyConfig`, `TrustedProxyLayer`, `RateLimitConfig`, `RateLimitLayer`, `CsrfLayer`, etc.
  - `perno_web.auth` — `BearerAuth`, `ApiKeyConfig`, `ApiKeyAuth`, `JwtHeader`, `StandardJwtClaims`, `JwtValidationConfig`, `VerifiedJwt`, `JwtVerifier`, `JwtKeyRing`, `JwtSigner`, `JwtAuth` (`HS256`/`EdDSA`, forbids `alg=none`).
  - `perno_web.session` — `CookieKeyRing`, `SignedCookieJar`, `EncryptedCookieJar`, `SessionData`, `SessionStore`, `InMemorySessionStore`, `Session`, `SessionLayer`.
  - `perno_web.metrics` — `MetricsRegistry`, `MetricsLayer`, `MetricsService`, `WebRuntimeStats`.
  - `perno_web.stream` — `Ndjson`, `NdjsonStream`, `NdjsonLineReader`, `NdjsonSender`, `NdjsonResponse`.
- **Tier 2 (`from perno_web.spi import ...`)** — notably **`TestClient`** (`from perno_web.spi import TestClient`), plus `RadixTree`, `PathParams`, `WebLimitsConfig`, `PathSecurity`, `MimeType`, `ResponseScratchPool`, `LocalRc`, `WebUpgradeHandler`, `WebIo`, `WsFrameCodec`, `MultipartParser`, `DeflateEncoder`, `GzipDecoder`, `JsonWriter`, `JsonReader`, `TraceLayer`.
- **Tier 3 (`from perno_web.experimental import ...`)** — `WebRuntimeStats`, `OpenApiRouteCatalog`, `OpenApiRouteEntry`.
- **DO NOT IMPORT** private `perno_web._*` modules or internal upstream modules (`perno.core.*`, `perno.sys.*`, `perno.proactor.*`, `perno.sched.*`).

## 4. Consumer Guide — Essential Patterns

- **Handler extractor order:** Put all `FromRequestParts` extractors (`Path`, `Query`, `Headers`, `Cookies`, `State`, `StateRef`, `ShardState`, `Extension`, `ConnInfo`) **before** the single `FromRequest` body extractor (`Json`, `Form`, `Multipart`, `RawBytes`, `Text`, `Ndjson`).
- **Built-in JSON supports non-`Defaultable` structs:** Plain `@fieldwise_init struct Item(Deinitable, Movable):` works directly with `Json[Item]`.
- **Shared vs. per-shard state:** Use `State` / `StateRef` for `Send` shared state; use `ShardState` (created via a `Send` factory) for `!Send` shard-local state.
- **Middleware `|` order:** `inner_layer | outer_layer` runs `outer_layer` first on request and last on response. Combine layers and pass to `serve(app^, layers^, addr)` or `Router.layer(...)`.
- **Zero-socket testing:** Import `TestClient` from `perno_web.spi` (`var client = TestClient(app^.into_service() | RequestIdLayer())` or `TestClient.from_app(app^)`).
- **Live TLS reload:** Use `serve_tls` / `serve_tls_listener` with `TlsReloadHandle` and inspect mTLS info via `ConnInfo`.

## 5. Common Compiler Errors & Traps

| Error / Symptom | Cause | Fix |
| :--- | :--- | :--- |
| Import error for `TestClient` | Imported from `perno_web` instead of `perno_web.spi` | Use `from perno_web.spi import TestClient` |
| `FromRequest` in parts slot error | Placed body extractor (`Json`, `Text`, `RawBytes`, etc.) before a parts extractor (`Path`, `Query`, `State`, ...) | Move the single body extractor to the **last** parameter |
| `!Send` error on `App` state or `RateLimitService` | Shared state / service is not `Send` | Make shared state `Send`, or use `ShardState` with a `Send` factory |
| `!Send` error on `ShardState` factory | Factory closure captures `!Send` values | Ensure the factory itself is `Send` and constructs `!Send` state per shard |
| Multipart field origin error | Borrowed `Multipart` field escaped request lifetime | Copy needed bytes/strings before returning |
| Import error for `RadixTree`, `WsFrameCodec`, `DeflateEncoder` | Tried importing Tier-2 SPI symbols from `perno_web` | Import from `perno_web.spi` |
| `mojn` or `libcrypto` leak failure in CI | Imported `mojn` or called `libcrypto` inside core `perno_web/` | Keep `mojn` strictly inside `perno_web_mojn/` |

## 6. Task-to-File Lookup Map

| If you need to... | Read | Runnable Example |
| :--- | :--- | :--- |
| Build first server, routing, extractors, state, middleware, v0.2 facades | `docs/getting-started.md` | `examples/serve_http_and_tls.mojo`, `examples/hello_web.mojo`, `examples/rest_json_api.mojo` |
| Add OpenAPI 3.1, JWT, CSRF, rate limiting, sessions, `/metrics`, NDJSON | `docs/getting-started.md`, `docs/security.md` | `examples/production_api_v02.mojo` |
| Add WebSockets (H1/H2) or SSE | `docs/getting-started.md`, `docs/security.md` | `examples/ws_sse_realtime.mojo` |
| Serve static files (`ServeDir`) or streaming compression | `docs/architecture.md`, `docs/security.md` | `examples/static_and_compression.mojo` |
| Enable live mTLS and certificate rotation | `docs/getting-started.md` | `examples/tls_mtls_reload.mojo` |
| Understand radix routing, `ResponseScratchPool`, `RouterService` | `docs/architecture.md` | — |
| Check benchmarks, API tiers, or `rattler-build` recipes | `docs/benchmarks.md`, `docs/compatibility.md` | `examples/README.md` |

## 7. Contributor Guide — Repo Layout, Invariants & Verification

- **Layout:** `perno_web/` (core + 6 facades), `perno_web_mojn/` (isolated `-e mojn` sibling), `tests/` (`tests/compile_fail/`, `tests/test_docs.mojo`, `tests/test_perno_web_mojn.mojo`), `examples/`, `bench/`, `docs/`, `conda.recipe/`, `DESIGN.md`.
- **Hard CI invariants (see `CONTRIBUTING.md`):**
  1. **Zero warnings (`--Werror`)** and clean `git diff` after `pixi run format`.
  2. **Tier-1 prelude budget `<= 55` symbols** (`pixi run test-prelude`) plus allowlists on all 6 feature facades (`openapi`, `security`, `auth`, `session`, `metrics`, `stream`).
  3. **Zero private upstream imports:** Strictly use `perno`, `perno.{bytes,io,resilience,introspect,service,spi}`, `perno_tls`, `perno_http`, `perno_http.spi`, `perno_compress`, `perno_ws`.
  4. **Zero `mojn` / `libcrypto` in core `perno_web/`**.
  5. **Zero steady-state heap allocations (`alloc_spy == 0`)** and `size_of[RouterService]() <= 256` (`pixi run test-alloc-spy`).
  6. **Doc tests (`tests/test_docs.mojo`):** Core scans `README.md`, `docs/*.md`, and non-`mojn_` `examples/*.mojo` **without** `-I perno_web_mojn` — do NOT put `mojn` ` ```mojo ` blocks in `docs/*.md`. Use `<!-- doc-test: fragment -->` / `<!-- doc-test: compile-fail -->`. Thresholds: core `compiled >= 8`, `compile_fail >= 6`, `examples >= 4`; `--mojn` `compiled >= 1`.
- **Key verification commands:**
  - `pixi run test-all` — full core suite (unit, compile-fail, cross, docs, prelude, examples, bench-build, `.mojoc`).
  - `pixi run test-prelude` / `test-alloc-spy` / `test-dst` / `test-docs` / `test-compile-fail`.
  - `pixi run test-asan` / `test-tsan`.
  - `pixi run -e mojn test-mojn` / `test-mojn-docs` / `test-mojn-examples` / `test-mojoc-mojn`.
  - `pixi run format` — format `perno_web`, `perno_web_mojn`, `tests`, `examples`, and `bench`.
