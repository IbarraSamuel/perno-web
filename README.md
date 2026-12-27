# Perno-Web

[![CI](https://github.com/IbarraSamuel/perno-web/actions/workflows/ci.yml/badge.svg)](https://github.com/IbarraSamuel/perno-web/actions/workflows/ci.yml)
[![Mojo 1.3.0](https://img.shields.io/badge/Mojo-1.3.0-orange)](https://www.modular.com/mojo)
[![Version](https://img.shields.io/badge/Version-1.3.3-informational)](CHANGELOG.md)
[![Platforms](https://img.shields.io/badge/Platforms-macOS%20arm64%20%7C%20Linux%20x86__64%20%7C%20Linux%20arm64-lightgrey)](docs/compatibility.md)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**A fast, ergonomic web framework in pure Mojo.**

Build typed REST APIs, real-time WebSocket and SSE apps, and static file servers over HTTP/1.1 and HTTP/2. Built on [Perno](https://github.com/IbarraSamuel/perno), [Perno-TLS](https://github.com/IbarraSamuel/perno-tls), and [Perno-HTTP](https://github.com/IbarraSamuel/perno-http), Perno-Web pairs Axum-style typed extractors and simple `|` middleware stacking with built-in JSON and production add-ons — without steady-state heap allocations on core hot paths. Need raw HTTP/1.1 and HTTP/2 without a framework? Use [Perno-HTTP](https://github.com/IbarraSamuel/perno-http).

## Why Perno-Web

- **Clean routing & typed extractors:** Fast radix routing with zero-copy extractors for paths, queries, headers, cookies, shared or per-shard state, JSON, forms, and file uploads.
- **Built-in JSON out of the box:** Serialize and deserialize ordinary Mojo structs, lists, dicts, optionals, and enums with zero extra dependencies.
- **Simple middleware & real-time features:** Stack middleware with `|`, serve WebSockets (HTTP/1.1 and HTTP/2), Server-Sent Events, streaming NDJSON, and safe static files, and reload TLS certificates live.
- **Batteries included when you need them:** Opt-in modules for OpenAPI 3.1, JWT and API-key auth, signed/encrypted cookies and sessions, rate limiting, CSRF protection, trusted proxies, and Prometheus `/metrics`.
- **Fast testing without sockets:** Test routes and full middleware stacks in memory with `TestClient`, or run deterministic simulations with Perno's simulator.

## Installation

Add `perno-web` to your `pixi.toml` from [Mojo Forge](https://prefix.dev/mojo-forge):

```toml
[workspace]
name = "my-web-app"
version = "0.1.0"
channels = ["https://prefix.dev/max", "https://prefix.dev/mojo-forge", "https://prefix.dev/conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]

[dependencies]
mojo = "==1.3.0"
perno-web = ">=1.3.3,<1.4"
```

```bash
pixi install
pixi run mojo run --Werror main.mojo
pixi run mojo build --Werror -O3 main.mojo -o my-web-app
```

Supports macOS Apple Silicon and Linux (`x86_64` and `arm64`). Because precompiled Mojo archives require an exact compiler match, keep `mojo = "==1.3.0"` — see [Compatibility & Packaging](docs/compatibility.md) for details.

> Need `mojn` schema annotations, tagged unions, dynamic JSON pointer queries, or `mojn`-backed OpenAPI schemas? Core `perno-web` has no `mojn` dependency — opt into [`perno_web_mojn`](perno_web_mojn/README.md) whenever you want it.

## Quickstart

Start a multi-shard HTTP/1.1 and HTTP/2 server with typed path extraction, built-in JSON responses, and stacked middleware:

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

Test your app and middleware in memory without opening any sockets (see [Getting Started](docs/getting-started.md) for state, custom configs, and production modules):

<!-- doc-test: fragment -->
```mojo
from perno_web.spi import TestClient

var client = TestClient(app^.into_service() | RequestIdLayer())
var resp = client.get("/items/42")  # 200 OK -> {"id":42,"ok":true}
```

## Performance at a Glance

Measured on Apple Silicon M1 (4 P-cores, macOS ARM64, Mojo `1.3.0`, `-O3`, zero errors):

- **Plaintext HTTP/1.1 (1 core):** `256.6k RPS` (vs. `209.6k` Actix, `201.8k` Axum, `191.8k` Fiber, `27.2k` FastAPI at 4 cores).
- **JSON round-trip (1 core):** `219.1k RPS` built-in / `223.8k RPS` with `perno_web_mojn` (`221 µs` p50).
- **Middleware stack over HTTP/2 TLS 1.3 (4 cores):** `439.1k RPS` (vs. `344.1k` Axum, `124.1k` Go `net/http`, `20.5k` FastAPI).
- **WebSocket echo (32 B, 1 core):** `276.8k msg/s` (vs. `250.8k` Actix, `228.7k` Fiber, `158.5k` FastAPI at 4 cores).

See [Benchmarks](docs/benchmarks.md) and the [full benchmark report](bench/BENCHMARK_REPORT.md) for 1-core vs. 4-core tables, Apple Silicon loopback notes, and reproduction commands.

## The Perno Ecosystem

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

| Package | Role | Best For |
| :--- | :--- | :--- |
| [**`perno`**](https://github.com/IbarraSamuel/perno) | Async runtime | Custom network servers, RPC engines, deterministic testing, and parallel compute |
| [**`perno-tls`**](https://github.com/IbarraSamuel/perno-tls) | Transport security | Adding TLS 1.2/1.3, mTLS, ALPN, and hot certificate reloads to TCP streams |
| [**`perno-http`**](https://github.com/IbarraSamuel/perno-http) | Protocol engine | High-speed HTTP/1.1 and HTTP/2 servers, pooled clients, and raw protocol codecs |
| [**`perno-web`**](https://github.com/IbarraSamuel/perno-web) *(this repo)* | Web framework | REST APIs, routing, typed extractors, middleware, WebSockets, SSE, and auth |

## Documentation & Resources

Perno-Web keeps its core web API in `perno_web`, opt-in production modules in `perno_web.{openapi, security, auth, session, metrics, stream}`, low-level codecs and `TestClient` in `perno_web.spi`, and evolving diagnostics in `perno_web.experimental`. See [Compatibility & Packaging](docs/compatibility.md) for the full symbol catalog.

- **Guides**
  - [Getting Started](docs/getting-started.md) — Routing, extractors, state, middleware, WebSockets/SSE, live TLS reload, and production add-ons.
  - [Examples](examples/README.md) — 8 runnable examples covering HTTP/HTTPS servers, JSON APIs, auth/OpenAPI/metrics, WebSockets/SSE, static files, mTLS, and `mojn`.
- **Deep Dives**
  - [Architecture & Memory](docs/architecture.md) — Radix routing, buffer pooling, middleware lifecycle, streaming, and static file serving.
  - [Security & Resource Caps](docs/security.md) — Request/decompression limits, safe static serving, WebSockets, auth, CSRF, and rate limiting.
  - [Benchmarks](docs/benchmarks.md) — Full benchmark tables, methodology, and reproduction commands.
  - [Compatibility & Packaging](docs/compatibility.md) — Supported platforms, version pinning, full API list, and Conda packaging.
- **Optional Add-On Package**
  - [`perno_web_mojn`](perno_web_mojn/README.md) — Opt-in `mojn` integration for schema annotations, tagged unions, dynamic JSON documents, and streaming NDJSON.
- **For AI Coding Agents & Contributors**
  - [`AGENTS.md`](AGENTS.md) — Concise guide for AI coding agents consuming or contributing to `perno-web` (also referenced by [`CLAUDE.md`](CLAUDE.md)).
  - [Design Spec (`DESIGN.md`)](DESIGN.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Security Policy](SECURITY.md)

## Development

```bash
pixi install
pixi run test-all
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full test, sanitizer, packaging, and optional `mojn` workflow.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). To report security issues, see [SECURITY.md](SECURITY.md).
