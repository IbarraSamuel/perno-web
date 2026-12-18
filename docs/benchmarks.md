# Benchmarks & Performance Methodology

`perno-web` is benchmarked across five realistic HTTP/1.1, HTTP/2 TLS 1.3, JSON, middleware, and WebSocket workloads against raw `perno-http`, Rust (`axum`, `actix`), Go (`fiber`, `net/http`), and Python (`fastapi` on `granian`).

> **Related Guides:** [README](../README.md) · [Getting Started](getting-started.md) · [Architecture](architecture.md) · [Security](security.md) · [Compatibility](compatibility.md) · [Full Raw Benchmark Report](../bench/BENCHMARK_REPORT.md)

---

## Environment & Methodology

- **Measured:** `2026-12-18` on Apple M1 (`4` P-cores, `8 GiB` RAM, macOS 27.2.1 ARM64)
- **Toolchain:** `Mojo 1.3.0 (421b1046)` (`mojo build --Werror -O3`), `rustc 1.100.1` (`--release`), `go 1.27.5`, `Python 3.12.16` (`fastapi 0.168.2` / `granian 2.8.10`), `OpenSSL 3.6.5`
- **Load Generators:** `wrk 4.2.0`, `oha 1.17.0`, `h2load nghttp2/1.71.0`, plus open-loop Mojo `HdrLatencyHistogram` (`5,000` req/s)
- **Fairness Controls:** Release builds, `3s` warmup + `10s` measured window, `0` errors across all workloads, identical payloads and TLS 1.3 cipher (`TLS_AES_128_GCM_SHA256`, ECDSA P-256).

> **Apple M1 Loopback Contention Note:** On macOS Apple Silicon (no kernel `SO_REUSEPORT` round-robin load balancing), `perno-http`/`perno-web` Shard 0 accepts connections and hands off file descriptors across P-core shards via lock-free SPSC rings, and all 4 P-cores are shared between the 4-worker server and the loopback load generator. As a result, 1-core HTTP/1.1 throughput can exceed 4-core loopback throughput on M1, while CPU-bound HTTP/2 TLS 1.3 scales strongly across cores (`150.5k` -> `439.1k` RPS). On Linux, each shard binds independently via `SO_REUSEPORT` with `taskset` core isolation.

---

## Comparative Summary (`Mojo 1.3.0`)

| Workload | `perno-web` (1c / 4c) | Open-Loop p50 / p99 / p99.9 (µs) | `perno-http` (1c / 4c) | Rust `axum` / `actix` (4c) | Go `fiber` / `nethttp` (4c) | Python `fastapi` (4c) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **W1** Plaintext H1.1 (`GET /`) | **256,636** / **203,162** RPS | 229.4 / 393.2 / 409.6 | 171,241 / 201,755 | 201,774 / 209,578 | 191,750 / 181,644 | 27,160 |
| **W2** 50-Route Radix + Path/Query | **216,321** / **167,011** RPS | 221.2 / 393.2 / 442.4 | 239,832 / 169,102 | 198,191 / 95,911 | 200,290 / 163,589 | 21,394 |
| **W3** JSON Round-Trip (`Json[T]`) | **219,070** / **206,769** RPS | 221.2 / 393.2 / 409.6 | 251,917 / 208,994 | 191,746 / 203,010 | 195,164 / 165,266 | 12,680 |
| **W3** JSON Round-Trip (`Mojn[T]`) | **223,782** / **207,379** RPS | 221.2 / 393.2 / 426.0 | *(baseline above)* | *(same)* | *(same)* | *(same)* |
| **W4** Middleware Stack (H1.1) | **235,189** / **210,569** RPS | 221.2 / 393.2 / 409.6 | 264,801 / 209,451 | 195,519 / 205,636 | 200,249 / 172,142 | 22,742 |
| **W4** Middleware Stack (H2 TLS 1.3) | **150,531** / **439,133** RPS | 237.6 / 393.2 / 393.2 | 253,347 / 665,582 | 344,097 / 569,165 | N/A / 124,053 | 20,451 |
| **W5** WebSocket Echo (32 B) | **276,760** / **250,041** msg/s | 229.4 / 393.2 / 442.4 | 277,691 / 248,099 | 217,868 / 250,823 | 228,744 / 229,590 | 158,456 |

### Notes

- **Go `fiber` (`fasthttp`) on W4 H2 TLS 1.3:** `fiber` is built on `fasthttp` (HTTP/1.1-only, no HTTP/2 ALPN framing) and is therefore marked `N/A`.
- **Core `Json[T]` vs. Optional `Mojn[T]`:** Both serialize directly into `perno-web`'s shard-local `ResponseScratchPool` (`alloc_spy == 0`). `perno_web_mojn` lives strictly in `[feature.mojn]` so core `perno-web` remains `mojn`-free.
- **Full per-framework 1-core & 4-core tables and pinned stack SHAs:** See [`bench/BENCHMARK_REPORT.md`](../bench/BENCHMARK_REPORT.md).

---

## Reproducing Locally

External benchmark toolchains live in the isolated `[feature.bench]` environment:

```bash
pixi install -e bench
pixi run -e bench bench-all
# Or individual workloads:
pixi run -e bench bench-w1
pixi run -e bench bench-w2
pixi run -e bench bench-w3
pixi run -e bench bench-w4
pixi run -e bench bench-w5
```
