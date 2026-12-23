# Changelog

All notable changes to `perno-web` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and `perno-web` adheres to lockstep `0.2.0` minor versioning across the Perno stack (`perno`, `perno-tls`, `perno-http`, `perno-compress`, `perno-ws`, `perno-web`).

## [Unreleased]

## [v1.3.2] - 2026-12-22

Patch release for Mojo `1.3.0` (`package.version = "0.2.0"` across `perno-web` and optional `perno_web_mojn`).

### Changed

- **Upstream Pins (`v1.3.2` stack)**:
  - Updated pinned upstream dependencies (and CI packaging checkouts) from `v1.3.1` to `v1.3.2` across `perno` (`be7a4b2`), `perno-tls` (`8777e02`), and `perno-http`/`perno-compress`/`perno-ws` (`0f106cc`), keeping optional `mojn` pinned at `5b73f0454ed43892f7fa6a8ae564ae36db52cfa3`, and refreshed `pixi.lock`.

## [v1.3.1] - 2026-12-22

Patch release for Mojo `1.3.0` (`package.version = "0.2.0"` across `perno-web` and optional `perno_web_mojn`).

### Changed

- **Packaging & Upstream Pins (`pixi-build-mojo >=0.3.0,<1`, `v1.3.1` stack)**:
  - Updated `pixi.toml` and `perno_web_mojn/pixi.toml` to require `pixi-build-mojo >=0.3.0,<1` with explicit `format = "precompiled"` under `[package.build.config.pkg]`.
  - Updated pinned upstream dependencies (and CI packaging checkouts) to `v1.3.1` across `perno`, `perno-tls`, `perno-http`, `perno-compress`, and `perno-ws`, updated optional `mojn` pin to `5b73f0454ed43892f7fa6a8ae564ae36db52cfa3`, and refreshed `pixi.lock`.

### Security & Bug Fixes

- **JWT Clock & Layered Route Safety (`P0-2`)**: Wired `parts._io` in `_RouteLeafService._dispatch` (`router.mojo`) and made `VerifiedJwt.from_request_parts` fail closed when wall clock is unavailable (`auth.mojo`).
- **Per-Shard `RateLimitService` `Send` Soundness & Collision Resistance (`P1-25`, `P1-29`)**: Separated local `!Send` vs shared `Send` rate-limit stores, switched `_RateLimitTable` and `InMemorySessionStore` to seeded SipHash-1-3 with O(1) per-bucket hash+LRU indexing, and reduced default `RATE_LIMIT_DEFAULT_MAX_ENTRIES` to `4096`.
- **Zero-Alloc `Router.layer` & Strict `alloc_spy` (`P1-26`, `P1-30`)**: Eliminated steady-state `Extensions` heap allocations for parameterized layered routes and restricted `alloc_spy.c` 40-byte exemptions strictly to OpenSSL frames.
- **Untyped `raises` v0.2 Error Codes & H2 WebSocket `ConnectionInfo` (`P1-27`, `P1-28`)**: Mapped all v0.2 `WebErrorCode` variants (`28..32`) in `_error_to_response` and wired `parts.connection_info` on RFC 8441 H2 Extended CONNECT WebSockets.
- **CSRF, SessionConfig, & `SpoolFile` Lifecycle (`P2-12`, `P2-20d`)**: `CsrfConfig` eagerly validates cookie prefix/attribute invariants (defaulting to `"csrf"` when `secure=False` and raising `WebError` on explicit invalid `__Host-` + `secure=False`), `CsrfService` no longer swallows `Cookie.create` errors, `SessionService` validates `SessionConfig` before mutating `SessionStore`, `SpoolFile` cleans up orphaned temp files on handler error/drop, and `persist_to(..., overwrite=False)` enforces consistent overwrite semantics across same-FS and cross-FS paths.

### Performance & Ergonomics

- **Scratch Pool Shrink Cap & Compact `RequestIdService` (`P2-5`)**: Added `max_retained_slab_bytes` (default `512 KiB`) shrink cap to `ResponseScratchPool` and right-sized `RequestIdService` to `32 x 64 B` (`2 KiB/shard` vs `128 KiB/shard`, `alloc_spy == 0`).
- **Static Files Caching & O(1) `strict_case` (`P2-6`)**: Cached canonicalized `root` in `ServeDir` (and parent path in `ServeFile`) and replaced per-segment `read_dir` enumeration under `strict_case=True` with single-call canonical verification.
- **Accurate `HttpErrorCode` Mapping & Async `TestClient` (`P2-14`)**: Mapped all 35 `HttpErrorCode` variants in `WebError.from_http_error` / `Rejection.from_http_error` and added `TestClient.{send_with_io, get_with_io, post_with_io, send_sim, get_sim, post_sim}` for deterministic `SimProactor` async/streaming tests.
- **`TlsReloadHandle` Introspection (`P2-16b`)**: Added wait-free `reload_count()`, `ticket_rotation_count()`, `has_reloaded()`, and `stats() -> TlsReloadStats` on `TlsReloadHandle` (exported via `perno_web.spi`).
- **OpenAPI 3.1 Schema Completeness & Interactive CSP Docs (`P2-17`)**: Added `EnumLike`, `Array[T, N]`, `Tuple`, and typed `Dict[String, V]` reflection in `SchemaRegistry`, disambiguated colliding short struct names across `perno_web` and `perno_web_mojn`, preserved multi-header `ApiKeyAuth` schemes, HTML-escaped docs titles/paths, and served a self-contained interactive docs viewer under strict CSP.
- **Internal Deduplication & Mojo 1.3.0 Idioms (`P2-18d`, `P2-19d`, `P2-21c`)**: Consolidated `_CompStreamTracker` into `ShardStreamTracker`, factored all `WaitNode` task boxes into `perno_web._task_box` (`spawn_tracked_task`), centralized formatting/escaping in `perno_web._fmt`, removed `T: Defaultable` from `Path[T]`/`Query[T]`/`Form[T]` via `MaybeUninit[T]`, converted `WebErrorCode`/`JwtAlgorithm`/`RateLimitAlgorithm`/`RateLimitKeyKind` to native Mojo 1.3.0 `enum`s, eliminated intermediate `List[UInt8]` copies in `JsonReader._unescape_string`, added `fill_hash_seed(io)` to `MojnJwtClaims`, migrated 100% of `*UntrackedOrigin` to `*UnsafeUntrackedOrigin`, and removed internal `perno.io` / test imports.

## [1.3.0] - 2026-12-20

### Changed

- **Stable Mojo `1.3.0` (`421b1046`) Toolchain Upgrade**:
  - Upgraded core `perno-web` and optional `perno_web_mojn` to stable Mojo **`==1.3.0`** (`421b1046`) on `https://conda.modular.com/max/` across `pixi.toml`, `perno_web_mojn/pixi.toml`, Conda recipes, CI workflows, `perno_web._compat`, and documentation.
  - Updated pinned upstream dependencies to their `v1.3.0` tags: `perno` (`14a268990e0524cd0cf817c1292e75656ea714c3`), `perno-tls` (`43c1cffe03d9a08c17c8b7c9230e2e19f10501a7`), `perno-http` / `perno-compress` / `perno-ws` (`d14854229351689b6ee0dfe42b7ca3fa06265127`), and optional `mojn` (`d14d7cd36edd3cdab972a5ca002e53f2d5be2c87`).
  - Isolated `EnumLike` (`std.builtin._enum`) in `perno_web._compat`, updated `perno_web/json.mojo` enum reflection to wrap `!kgen.string` case names via `StaticString(StringLiteral[case_names[i]]())`, and migrated declarations across source, tests, examples, and docs to stabilized `enum`/`union` syntax.
- **Documentation & Benchmarks**:
  - Cleaned up stale prerelease references across `COMPATIBILITY.md`, `README.md`, `DESIGN.md`, `docs/*.md`, and `perno_web_mojn/README.md`.
  - Refreshed W1–W5 comparative benchmarks (including optional `perno-web-mojn` W3 and competitor comparisons) in `bench/BENCHMARK_REPORT.md` (and benchmark highlights in `README.md` and `perno_web_mojn/README.md`) on Mojo `1.3.0 (421b1046)`.

## [0.2.0] - 2026-12-11

### Compatibility & Upgrade Notes

- **100% additive Tier-1 surface (`55/55` `+0` exports in `perno_web`)**: all existing v0.1 imports and handler signatures remain source-compatible.
- All new v0.2 capabilities live in six opt-in feature facades:
  - `perno_web.openapi`
  - `perno_web.security`
  - `perno_web.auth`
  - `perno_web.session`
  - `perno_web.metrics`
  - `perno_web.stream`
- Core `perno_web` remains **100% `mojn`-free** and introduces **zero** new FFI or `libcrypto` runtime dependencies (all new v0.2 cryptography is pure Mojo).

### Added

- **Lockstep `0.2.0` Upstream Adoption**:
  - Pinned `perno 0.2.0` (`f5f8a81c06da0c534202d2e49bf2502c3ac63f48`), `perno-tls 0.2.0` (`f2f3fe24c94242913fb7079f05be439078c155a5`), `perno-http 0.2.0`, `perno-compress 0.2.0`, and `perno-ws 0.2.0` (`e06f7f60a8f7686701b723b983879ed337c7c00b`).
  - `perno_web.compression`: thin `CompressionLayer` & `DecompressionLayer` over `perno_compress` adding `zstd` (level 3) and Brotli `br` (quality 4) alongside `gzip`/`deflate`, streaming `Body.Stream` compression, `Cache-Control: no-transform` + `NoCompression` BREACH opt-out, and pre-limit decompression-bomb protection (`413`).
  - `perno_web.ws`: thin `WebSocketUpgrade` over `perno_ws` supporting both HTTP/1.1 `101` upgrades and RFC 8441 HTTP/2 Extended CONNECT (`200 OK`, requiring `Sec-WebSocket-Version: 13` without `Sec-WebSocket-Key`), RFC 7692 `permessage-deflate`, and `WsHeartbeat`. (`WebSocket` is now a direct re-export of `perno_ws.WebSocket`, raising `WsError` / `WsErrorCode` directly.)
  - `perno_web.form_multipart`: delegated Sans-I/O framing to `perno_http.spi.MultipartParser` and added async off-reactor multipart disk spooling (`SpoolFile`, `UploadedFile.{read_at, read_all, persist_to, async_cleanup}`, `File.create_unique_at(dirfd, mode=0o600)` + `O_EXCL`/`O_NOFOLLOW`, `max_disk_bytes = 64 MiB`, `max_open_spool_files = 16`, explicit `async_cleanup(io)` on every error/disconnect path).
- **Pure-Mojo Constant-Time Cryptography (`perno_web._crypto`, internal)**:
  - `SHA-256`, `SHA-512` (FIPS 180-4), `HMAC-SHA256` (RFC 4231), `HKDF-SHA256` (RFC 5869), `ChaCha20-Poly1305` (RFC 8439), `XChaCha20-Poly1305` (192-bit `io_fill_random` nonces), strict unpadded `base64url`, and `Ed25519` over `SHA-512` (constant-time scalar multiplication + strict RFC 8032 / Wycheproof malleability rejection for $S \ge L$, small-order points, non-canonical field elements, and negative zero), using `perno.spi.{constant_time_eq, secure_zero}`.
- **OpenAPI 3.1 (`perno_web.openapi`)**:
  - Zero-private-API OpenAPI 3.1.0 generation via public `std.reflection.reflect[T]` plus `OpenApiSchema` / `OpenApiInput` / `OpenApiOutput` traits and `SchemaRegistry.register_raw_schema` (enabling `perno_web_mojn` wire-accurate schemas).
  - Optional 8-byte thin `schema_fn` hook on `RouteRecord` (zero hot-path cost), cycle-guarded (`visiting` + `max_depth = 32`) `OpenApiBuilder.{from_router, from_app}`, pre-rendered cached `Bytes` `GET /openapi.json` (`alloc_spy == 0`), and opt-in CSP-hardened `OpenApiDocsRouter` (disabled by default).
- **Production Security Middleware (`perno_web.security`)**:
  - `TrustedProxyLayer` + `ClientIp` + `OriginalProto`: default-deny `perno.io.CidrRange` allowlist, right-to-left RFC 7239 `Forwarded` / `X-Forwarded-For` peeling (`max_hops = 8`), `::ffff:` IPv4-mapped IPv6 unmapping.
  - `RateLimitLayer`: pre-allocated per-shard open-addressed LRU table (`max_entries = 65_536`, `alloc_spy == 0`) wrapping `perno.resilience.{GcraRateLimiter, TokenBucket}` driven by `io.io_now_ns()`, returning `429` + `Retry-After` + `X-RateLimit-*`, with optional striped cross-shard mode.
  - `CsrfLayer` + `CsrfToken` + `verify_csrf_form_token`: Fetch Metadata (`Sec-Fetch-Site`) + BREACH XOR-masked HMAC double-submit cookie (`__Host-csrf` + `Secure` by default, configurable for non-TLS dev/tests), zero body buffering on streaming/multipart requests.
- **Authentication & JWT (`perno_web.auth`)**:
  - `BearerAuth`, constant-time `ApiKeyAuth[header_name]` / `ApiKeyConfig`, and `JwtAuth[Claims]` / `VerifiedJwt` / `JwtKeyRing` / `JwtSigner` (`HS256` & `EdDSA`, mandatory `alg` allowlist rejecting `alg=none`, `io.io_wall_now_ns()` `exp`/`nbf`/`iat` + `leeway_secs`, `iss`/`aud` string & array validation, `kid` key rotation, zero-copy `VerifiedJwt.claims_bytes()` seam for `perno_web_mojn`).
- **Signed/Encrypted Cookies & Sessions (`perno_web.session`)**:
  - `CookieKeyRing` (rotation + `secure_zero` on drop), `SignedCookieJar` (HKDF + HMAC over `name || 0x00 || value`), `EncryptedCookieJar` (`XChaCha20-Poly1305` with 192-bit nonces and `name || 0x00 || scope` AAD, `<= 4096 B`), `trait SessionStore`, TSan-clean sharded `InMemorySessionStore` (DST virtual clock TTL + exact LRU cap), and `SessionLayer` / `Session` (`.regenerate_id()`, `.destroy()`).
- **All-Shard Metrics & Prometheus Exposition (`perno_web.metrics`)**:
  - `@align(128)` cache-line-padded per-shard slots with relaxed atomics and `perno.introspect.HdrLatencyHistogram` (`sum_ns`, `count_le_ns`), TSan-clean all-shard `MetricsRegistry.{snapshot, render_prometheus}`, `MetricsLayer` (`alloc_spy == 0` on request hot path), and `Router.with_metrics` / `App.with_metrics` (preserving `size_of[RouterService]() <= 256 B`).
- **Streaming NDJSON (`perno_web.stream` & `perno_web.spi`)**:
  - Shared `NdjsonLineReader` + `is_ndjson_content_type` + `WebLimitsConfig.{ndjson_max_line_bytes, ndjson_max_items, ndjson_max_total_bytes}` enforcing `413` while accumulating before `\n`.
  - `NdjsonStream`, `Ndjson[T]`, `NdjsonSender[T]`, and `NdjsonResponse.{spawn, spawn_ctx}` over `BodyChannel` (safe with `TimeoutLayer` and `on_shard_shutdown` drain).
- **Optional `perno_web_mojn` `0.2.0` (`mojn 0.3.1`, strictly isolated in `[feature.mojn]`)**:
  - OpenAPI 3.1 / JSON Schema Draft 2020-12 bridge (`OpenApiSchema`/`OpenApiInput`/`OpenApiOutput` on `Mojn[T]`, `MojnPretty[T]`, `MojnDoc`, `MojnNdjson[T]`, `MojnNdjsonReader[T]`, `MojnNdjsonStream`, `MojnNdjsonResponse`, `MojnJwtClaims[T]`) via `mojn.write_json_schema[T]` + `SchemaRegistry.register_raw_schema` + `JsonSchemaOverride` on `JsonBytes`, `JsonInlineStr[N]`, and `JsonRaw`.
  - Streaming NDJSON (`MojnNdjson[T]`, `MojnNdjsonReader[T]`, `MojnNdjsonStream`, `MojnNdjsonSender[T]`, `MojnNdjsonResponse`) sharing `perno_web.spi.NdjsonLineReader` (pre-`\n` `413`, per-stream `fill_hash_seed(io)`, `TimeoutLayer`-safe `BodyChannel`, `alloc_spy == 0`).
  - Zero-crypto-duplication JWT claims decoding (`MojnJwtClaims[T]`, `decode_jwt_claims[T]`) over `perno_web.auth.VerifiedJwt.claims_bytes()` supporting `@__annotation(json_attr.*)` and RFC 7519 `aud: OneOf[String, List[String]]`.

## [0.1.0] - 2026-12-08

- Initial `perno-web` release: radix routing, typed extractors, built-in `Json[T]`, middleware layers, WebSockets, SSE, cookies, forms/multipart, static files, DEFLATE/gzip/zlib compression, live TLS reload, and optional `perno_web_mojn` companion.
