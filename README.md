# Perno-Web

[![CI](https://github.com/IbarraSamuel/perno-web/actions/workflows/ci.yml/badge.svg)](https://github.com/IbarraSamuel/perno-web/actions/workflows/ci.yml)
[![Mojo 1.3.0](https://img.shields.io/badge/Mojo-1.3.0-orange)](https://www.modular.com/mojo)
[![Version](https://img.shields.io/badge/Version-1.3.3-informational)](CHANGELOG.md)
[![Platforms](https://img.shields.io/badge/Platforms-macOS%20arm64%20%7C%20Linux%20x86__64%20%7C%20Linux%20arm64-lightgrey)](docs/compatibility.md)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Fast, ergonomic, zero-allocation web framework in pure Mojo.**

Build typed REST APIs, real-time WebSocket and SSE services, and static file servers over HTTP/1.1 and HTTP/2. Built on [Perno](https://github.com/IbarraSamuel/perno), [Perno-TLS](https://github.com/IbarraSamuel/perno-tls), and [Perno-HTTP](https://github.com/IbarraSamuel/perno-http), `perno-web` combines Axum-style typed extractors, composable `|` middleware, built-in zero-dependency JSON, OpenAPI 3.1, JWT auth, rate limiting, and Prometheus metrics — with zero steady-state heap allocations on core hot paths. Need raw HTTP/1.1 & HTTP/2 without a web framework? Use [`perno-http`](https://github.com/IbarraSamuel/perno-http).

## Features

- **Fast Radix Routing & Typed Extractors**: Zero-copy path/query/header/cookie/state/mTLS and JSON/form/multipart extractors with compile-time body separation and typed `IntoResponse` errors.
- **Built-In Pure-Mojo JSON (Zero Extra Dependencies)**: Reflection-based `Json[T]` for non-`Defaultable` structs, `Optional`, `List`, `Dict`, `Array`, `Tuple`, and fieldless `enum` with pooled zero-alloc serialization.
- **Composable Middleware & Multi-Shard State**: Static `|` middleware stacking (`RequestId`, `Cors`, `BodyLimit`, `Timeout`, `SecurityHeaders`, `Compression`, `Decompression`), shared `StateRef`, and lock-free per-shard `ShardState`.
- **Real-Time & Static Assets**: WebSockets (HTTP/1.1 + RFC 8441 HTTP/2 + `permessage-deflate`), Server-Sent Events (`Sse`), streaming NDJSON, async multipart disk spooling, TOCTOU-free `ServeDir`/`ServeFile`, and live TLS reload (`TlsReloadHandle`).
- **Opt-In Production Batteries**: Allowlisted facades for OpenAPI 3.1 (`perno_web.openapi`), trusted proxy/rate limiting/CSRF (`perno_web.security`), pure-Mojo `HS256`/`EdDSA` JWT & API-key auth (`perno_web.auth`), signed/encrypted cookies & sessions (`perno_web.session`), all-shard Prometheus `/metrics` (`perno_web.metrics`), and NDJSON (`perno_web.stream`).
- **Zero-Socket Testing & Deterministic Simulation**: Test full middleware stacks in-process with `TestClient`, or run deterministic fault-injected simulations under `SimProactor`.

## Installation

Add `perno-web` to your `pixi.toml` with the exact Mojo `==1.3.0` pin required for `.mojoc` IR compatibility:

```toml
[workspace]
name = "my-web-app"
version = "0.1.0"
channels = ["https://conda.modular.com/max/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0"
perno-web = { git = "https://github.com/IbarraSamuel/perno-web", tag = "v1.3.0" }
```

```bash
pixi install
pixi run mojo run --Werror main.mojo
pixi run mojo build --Werror -O3 main.mojo -o my-web-app
```

Supports `osx-arm64`, `linux-64`, and `linux-aarch64` (see [docs/compatibility.md](docs/compatibility.md) for toolchain and packaging details).

> **Optional `perno_web_mojn` Companion:** Core `perno-web` is **100% `mojn`-free** and includes its own zero-dependency `Json[T]`. If you also want `mojn` schema annotations (`json_attr.*`), tagged `union`/`OneOf`, wire-accurate `mojn` OpenAPI 3.1 schemas, `MojnNdjson`, `MojnJwtClaims`, or safe non-trapping `MojnDoc` + RFC 6901 `query_pointer`, opt into the isolated sibling package **[`perno_web_mojn`](perno_web_mojn/README.md)**.

## Quickstart

Start a multi-shard HTTP/1.1 + HTTP/2 server with typed path extraction, non-`Defaultable` JSON, and static `|` middleware stacking:

```mojo
from perno import SockAddr
from perno_web import (
    App,
    Json,
    Path,
    RequestIdLayer,
    SecurityHeadersLayer,
    serve,
)


@fieldwise_init
struct Item(Deinitable, Movable):
    var id: Int
    var ok: Bool


def health() -> StaticString:
    return "ok"


def get_item(var id: Path[Int]) -> Json[Item]:
    return Json(Item(id.value, True))


def main() raises:
    var app = App()
    app.get("/health", health)
    app.get("/items/{id}", get_item)

    var layers = RequestIdLayer() | SecurityHeadersLayer()
    serve(app^, layers^, SockAddr.loopback(8080))
```

Test services in-process with zero sockets using `TestClient` (see [docs/getting-started.md](docs/getting-started.md) for custom `RuntimeConfig`, state, and v0.2 facades):

<!-- doc-test: fragment -->
```mojo
from perno_web.spi import TestClient

var client = TestClient(app^.into_service() | RequestIdLayer())
var resp = client.get("/items/42")  # 200 OK -> {"id":42,"ok":true}
```

## Performance Highlights

Measured on Apple M1 (4 P-cores, macOS ARM64, `Mojo 1.3.0 --Werror -O3`, 0 errors; see **[docs/benchmarks.md](docs/benchmarks.md)** & [bench/BENCHMARK_REPORT.md](bench/BENCHMARK_REPORT.md)):

| Workload | `perno-web` (1c / 4c) | Open-Loop p50 / p99 (µs) | Rust `axum` / `actix` (4c) | Go `fiber` / `nethttp` (4c) | Python `fastapi` (4c) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Plaintext H1.1 (`GET /`) | **256.6k** / **203.2k** RPS | 229 / 393 | 201.8k / 209.6k | 191.8k / 181.6k | 27.2k |
| 50-Route Radix + Path/Query | **216.3k** / **167.0k** RPS | 221 / 393 | 198.2k / 95.9k | 200.3k / 163.6k | 21.4k |
| JSON Round-Trip (`Json[T]` / `Mojn[T]`) | **219.1k** / **223.8k** (1c) | 221 / 393 | 191.7k / 203.0k | 195.2k / 165.3k | 12.7k |
| Middleware Stack (H2 TLS 1.3) | **150.5k** / **439.1k** RPS | 238 / 393 | 344.1k / 569.2k | N/A / 124.1k | 20.5k |
| WebSocket Echo (32 B) | **276.8k** / **250.0k** msg/s | 229 / 393 | 217.9k / 250.8k | 228.7k / 229.6k | 158.5k |

*Note: On macOS Apple Silicon, 4-core loopback H1.1 shares the 4 P-cores with the load generator and uses Shard-0 FD handoff (no kernel `SO_REUSEPORT` round-robin), so 1-core H1.1 can exceed 4-core while H2 TLS 1.3 scales across cores. Full details in [docs/benchmarks.md](docs/benchmarks.md).*

## Perno Ecosystem

```mermaid
flowchart BT
    perno["perno (Async I/O, Fibers, DST, Compute)"]
    tls["perno-tls (OpenSSL 3.x TLS 1.2/1.3)"]
    http["perno-http (HTTP/1.1 & HTTP/2 Engine)"]
    web["perno-web (Web Framework)"]

    perno --> tls
    perno --> http
    tls --> http
    http --> web
    tls --> web
    perno --> web

    compute["perno-compute (opt-in)"] -.-> perno
    compress["perno-compress (opt-in)"] -.-> http
    ws["perno-ws (opt-in)"] -.-> http
    mojn["perno-web-mojn (opt-in)"] -.-> web
```

| Package | Layer | Use When You Need | Optional Siblings |
| :--- | :--- | :--- | :--- |
| [**`perno`**](https://github.com/IbarraSamuel/perno) | Async Runtime | Thread-per-core `io_uring`/`kqueue`/`epoll`, stackful fibers, DST (`SimProactor`), sync primitives | [`perno-compute`](https://github.com/IbarraSamuel/perno/tree/main/perno_compute), [`perno-gpu`](https://github.com/IbarraSamuel/perno/tree/main/perno_gpu) |
| [**`perno-tls`**](https://github.com/IbarraSamuel/perno-tls) | Transport Security | Zero-alloc OpenSSL 3.x TLS 1.2/1.3, mTLS, ALPN, SNI hot reload, `MaybeTlsStream` | — |
| [**`perno-http`**](https://github.com/IbarraSamuel/perno-http) | Protocol Engine | Raw HTTP/1.1 & HTTP/2 multi-shard server, pooled client, Sans-I/O SIMD codecs | [`perno-compress`](https://github.com/IbarraSamuel/perno-http/tree/main/perno_compress), [`perno-ws`](https://github.com/IbarraSamuel/perno-http/tree/main/perno_ws) |
| **[`perno-web`](https://github.com/IbarraSamuel/perno-web)** *(this repo)* | **Web Framework** | Radix routing, typed extractors, middleware, JSON, WS/SSE, OpenAPI 3.1, auth, metrics | [`perno-web-mojn`](perno_web_mojn/README.md) |

## API Stability

- **Tier 1 (`perno_web`)**: Curated 55-symbol application prelude; 100% v0.1 source-compatible.
- **Tier 1 Feature Facades (`perno_web.{openapi, security, auth, session, metrics, stream}`)**: Opt-in v0.2 production batteries with zero `mojn` or `libcrypto` dependencies.
- **Tier 2 (`perno_web.spi`) & Tier 3 (`perno_web.experimental`)**: Sans-I/O codecs, server/test harnesses, scratch pools, and evolving diagnostics. See [docs/compatibility.md](docs/compatibility.md) for the complete symbol catalog.

## Documentation & Examples

| Guide | Contents |
| :--- | :--- |
| **[Getting Started](docs/getting-started.md)** | Installation, `serve()` & signal shutdown, extractors, multi-state, `|` middleware, TLS reload & v0.2 facades |
| **[Architecture & Zero-Alloc](docs/architecture.md)** | Radix routing, `ResponseScratchPool`, `perno.service` lifecycle, `BodyChannel` streaming & `ServeDir` |
| **[Security & Resource Caps](docs/security.md)** | Body/decompression limits, TOCTOU-free static serving, WebSockets, pure-Mojo crypto, auth, CSRF & Tier-1 isolation |
| **[Benchmarks](docs/benchmarks.md)** | W1–W5 comparative tables, methodology, Apple M1 contention notes & reproduction commands |
| **[Compatibility & API Tiers](docs/compatibility.md)** | Platform matrix, exact `==1.3.0` pin policy, full symbol catalog & `rattler-build` recipes |
| **[Optional `perno_web_mojn`](perno_web_mojn/README.md)** | Opt-in `mojn` v0.3.1 integration (`Mojn[T]`, `MojnDoc`, OpenAPI 3.1 schemas, `MojnNdjson`, `MojnJwtClaims`, custom codecs) |
| **[Design Spec](DESIGN.md)** · **[Changelog](CHANGELOG.md)** | Module DAG & release history |

Run any example locally with `pixi run mojo run --Werror -I . examples/<file>.mojo` (or `pixi run -e mojn test-mojn-examples` for `mojn_companion.mojo`):

| Example | Demonstrates |
| :--- | :--- |
| [`serve_http_and_tls.mojo`](examples/serve_http_and_tls.mojo) | Standalone Tier-1 `serve()` & `serve_tls()` multi-shard HTTP/HTTPS server with JSON, `|` middleware & loopback demo certs |
| [`hello_web.mojo`](examples/hello_web.mojo) | Radix routing, `Path`, `|` middleware, per-route `Router.layer`, `TestClient` & `serve_listener` |
| [`rest_json_api.mojo`](examples/rest_json_api.mojo) | Non-`Defaultable` JSON DTOs, `StateRef`, `!Send` `ShardState`, `Query`, `Form`, `CookieJar` & typed errors |
| [`production_api_v02.mojo`](examples/production_api_v02.mojo) | OpenAPI 3.1, `HS256` JWT, `TrustedProxyLayer`, `RateLimitLayer`, `CsrfLayer`, `SessionLayer`, `/metrics` & `Ndjson` |
| [`ws_sse_realtime.mojo`](examples/ws_sse_realtime.mojo) | HTTP/1.1 & RFC 8441 HTTP/2 WebSockets (`permessage-deflate`, `WsHeartbeat`, `into_split`) & `BodyChannel` SSE |
| [`static_and_compression.mojo`](examples/static_and_compression.mojo) | Async TOCTOU-free `ServeDir` (`ETag`, `If-Range`, `Range`) + streaming `zstd`, `br` & `gzip` compression/decompression |
| [`tls_mtls_reload.mojo`](examples/tls_mtls_reload.mojo) | Live HTTPS mTLS (`serve_tls_listener`), `TlsReloadHandle` cert/ticket rotation & `ConnInfo` |
| [`mojn_companion.mojo`](examples/mojn_companion.mojo) | Optional `-e mojn`: `Mojn[T]`, `json_attr`, tagged `union`/`OneOf`, `MojnDoc`, OpenAPI 3.1, `MojnNdjson` & `MojnJwtClaims` |

## Development

```bash
pixi install
pixi run test-all
```

See **[CONTRIBUTING.md](CONTRIBUTING.md)** for the full test, sanitizer (ASan/TSan), `alloc_spy`, `.mojoc`, and `-e mojn` verification matrix.

## License

Licensed under the [Apache License 2.0](LICENSE). To report security vulnerabilities, see [SECURITY.md](SECURITY.md).
