# Perno-Web Comparative Benchmark Report

## 1. Environment & Methodology

- **Date:** 2026-12-18
- **Hardware:** Apple M1 (`4` P-cores, multi-core bench `4` workers, RAM `8 GiB`)
- **OS / Kernel:** macOS 27.2.1 (27.2.0)
- **Mojo:** `Mojo 1.3.0 (421b1046)` (`mojo build --Werror -O3`)
- **Pinned Stack SHAs:** `perno@d839428eb5e2 (d839428eb5e2684244b9b1ed4fa287af25576ca0); perno-tls@cac2fa978261 (cac2fa978261487ae4610eb13d381228838d7d36); perno-http@2f5477e453e0 (2f5477e453e0d2d3ec4e2711dd626d17cb706429); optional mojn@d14d7cd36edd (d14d7cd36edd3cdab972a5ca002e53f2d5be2c87)`
- **Rust:** `rustc 1.100.1 (20ddd0171 2026-11-25)` (`cargo build --release`)
- **Go:** `go version go1.27.5 darwin/arm64` (`go build`)
- **Python:** `Python 3.12.16` (`fastapi 0.168.2, granian 2.8.10`)
- **OpenSSL:** `OpenSSL 3.6.5 29 Sep 2026 (Library: OpenSSL 3.6.5 29 Sep 2026)`
- **Load Generators:** wrk=`wrk 4.2.0 [kqueue] Copyright (C) 2012 Will Glozer`, oha=`oha 1.17.0`, h2load=`h2load nghttp2/1.71.0`, plus open-loop Mojo `HdrLatencyHistogram` (`5000` req/s)
- **Fairness Controls:** Release builds, `3s` warmup + `10s` measured window, separate server vs. generator cores/processes, identical payloads and TLS 1.3 cipher (`TLS_AES_128_GCM_SHA256`, ECDSA P-256).

### Reproduction Commands
```bash
pixi install -e bench
pixi run -e bench bench-w1
pixi run -e bench bench-w2
pixi run -e bench bench-w3
pixi run -e bench bench-w4
pixi run -e bench bench-w5
pixi run -e bench bench-all
```

## 2. W1 — 1-Route Plaintext (`GET /` -> `Hello, World!`, H1.1 Keep-Alive)

| Framework | 1-Core RPS | 4-Core RPS | Open-Loop p50 / p99 / p99.9 (µs) |
| :--- | :---: | :---: | :---: |
| `perno-web` | 256,636 | 203,162 | 229.4 / 393.2 / 409.6 |
| `perno-http` | 171,241 | 201,755 | 213.0 / 376.8 / 426.0 |
| `axum` | 201,855 | 201,774 | 229.4 / 409.6 / 426.0 |
| `actix` | 213,501 | 209,578 | 221.2 / 393.2 / 426.0 |
| `fiber` | 213,139 | 191,750 | 229.4 / 376.8 / 409.6 |
| `nethttp` | 118,584 | 181,644 | 229.4 / 376.8 / 409.6 |
| `fastapi` | 9,623 | 27,160 | 409.6 / 622.6 / 1048.6 |

## 3. W2 — 50-Route Radix + Path-Param & Query Extraction (`GET /api/v1/orgs/{org}/users/{id}?active=true`)

| Framework | 1-Core RPS | 4-Core RPS | Open-Loop p50 / p99 / p99.9 (µs) |
| :--- | :---: | :---: | :---: |
| `perno-web` | 216,321 | 167,011 | 221.2 / 393.2 / 442.4 |
| `perno-http` | 239,832 | 169,102 | 221.2 / 393.2 / 442.4 |
| `axum` | 170,601 | 198,191 | 221.2 / 393.2 / 426.0 |
| `actix` | 43,733 | 95,911 | 229.4 / 426.0 / 1114.1 |
| `fiber` | 162,085 | 200,290 | 229.4 / 393.2 / 442.4 |
| `nethttp` | 91,700 | 163,589 | 229.4 / 376.8 / 409.6 |
| `fastapi` | 5,880 | 21,394 | 507.9 / 786.4 / 3801.1 |

## 4. W3 — JSON Request + Response Round-Trip (`POST /api/v1/echo`)

| Framework | 1-Core RPS | 4-Core RPS | Open-Loop p50 / p99 / p99.9 (µs) |
| :--- | :---: | :---: | :---: |
| `perno-web` (`Json[T]`) | 219,070 | 206,769 | 221.2 / 393.2 / 409.6 |
| `perno-web-mojn` (`Mojn[T]`) | 223,782 | 207,379 | 221.2 / 393.2 / 426.0 |
| `perno-http` | 251,917 | 208,994 | 221.2 / 376.8 / 409.6 |
| `axum` | 147,362 | 191,746 | 221.2 / 393.2 / 426.0 |
| `actix` | 166,044 | 203,010 | 221.2 / 393.2 / 426.0 |
| `fiber` | 146,692 | 195,164 | 229.4 / 376.8 / 409.6 |
| `nethttp` | 89,719 | 165,266 | 229.4 / 393.2 / 442.4 |
| `fastapi` | 4,385 | 12,680 | 48234.5 / 82778.0 / 82778.0 |

## 5. W4 — Stacked Middleware (`State` + `RequestId` + Security Headers) over H1.1 & H2 TLS 1.3

| Framework | H1.1 1-Core RPS | H1.1 4-Core RPS | H1.1 Open-Loop p50/p99/p99.9 (µs) | H2 TLS 1.3 1-Core RPS | H2 TLS 1.3 4-Core RPS | H2 Open-Loop p50/p99/p99.9 (µs) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `perno-web` | 235,189 | 210,569 | 221.2 / 393.2 / 409.6 | 150,531 | 439,133 | 237.6 / 393.2 / 393.2 |
| `perno-http` | 264,801 | 209,451 | 221.2 / 393.2 / 409.6 | 253,347 | 665,582 | 245.8 / 376.8 / 409.6 |
| `axum` | 165,591 | 195,519 | 221.2 / 393.2 / 426.0 | 172,123 | 344,097 | 221.2 / 393.2 / 426.0 |
| `actix` | 179,536 | 205,636 | 237.6 / 393.2 / 442.4 | 201,965 | 569,165 | 245.8 / 393.2 / 475.1 |
| `fiber` | 178,910 | 200,249 | 245.8 / 393.2 / 409.6 | N/A (H1.1-only) | N/A (H1.1-only) | N/A (H1.1-only) |
| `nethttp` | 103,994 | 172,142 | 245.8 / 409.6 / 426.0 | 50,616 | 124,053 | 254.0 / 442.4 / 475.1 |
| `fastapi` | 7,104 | 22,742 | 524.3 / 786.4 / 3014.7 | 5,472 | 20,451 | 557.1 / 819.2 / 6029.3 |

## 6. W5 — RFC 6455 WebSocket Echo Throughput & Open-Loop Latency

| Framework | 1-Core msg/s | 4-Core msg/s | 4-Core MB/s | Open-Loop p50 / p99 / p99.9 (µs) |
| :--- | :---: | :---: | :---: | :---: |
| `perno-web` | 276,760 | 250,041 | 7.63 | 229.4 / 393.2 / 442.4 |
| `perno-http` | 277,691 | 248,099 | 7.57 | 229.4 / 393.2 / 442.4 |
| `axum` | 210,147 | 217,868 | 6.65 | 229.4 / 409.6 / 442.4 |
| `actix` | 242,543 | 250,823 | 7.65 | 229.4 / 393.2 / 442.4 |
| `fiber` | 242,668 | 228,744 | 6.98 | 245.8 / 393.2 / 409.6 |
| `nethttp` | 247,459 | 229,590 | 7.01 | 245.8 / 393.2 / 426.0 |
| `fastapi` | 157,530 | 158,456 | 4.84 | 245.8 / 409.6 / 442.4 |

## 7. Honest Protocol & Architectural Notes

- **Go `fiber` (`fasthttp`) HTTP/1.1-only scope:** `fiber` is built on `fasthttp` which only supports HTTP/1.1 (no HTTP/2 framing or ALPN `h2`) and reuses mutable non-owning slices invalidated after handler return. Therefore `fiber` is transparently marked `N/A (H1.1-only)` on W4 H2 TLS 1.3.
- **macOS vs. Linux `SO_REUSEPORT`:** On macOS Apple Silicon (no kernel `SO_REUSEPORT` round-robin load balancing), `perno-http`/`perno-web` Shard 0 accepts connections and hands off FDs across P-core shards via lock-free SPSC rings, whereas on Linux each shard binds independently with `SO_REUSEPORT` and `taskset` isolates server cores from load-generator cores.
- **`perno-web` vs. `perno-http` baseline:** `perno-http` represents the raw zero-overhead HTTP/1.1 + HTTP/2 server baseline without radix tree dispatch, typed extractors, or middleware layers, allowing direct measurement of `perno-web` abstraction cost.
- **W3 `perno-web` (`Json[T]`) vs. `perno-web-mojn` (`Mojn[T]`):** `perno-web` (`Json[T]`) uses the zero-dependency built-in pure-Mojo JSON engine (`MaybeUninit[T]`, borrowed `Span` key matching, Eisel-Lemire/Dragonbox, 16-byte SIMD string escaping, pooled `ResponseScratchPool`). `perno-web-mojn` (`Mojn[T]`) is the strictly opt-in sibling package backed by `mojn` v0.3.1 (`ByteBufferSink` over `ResponseScratchPool`, `Mode.strict`, `ParseLimits.web`, deterministic `io_fill_random` seeding), built exclusively under `pixi run -e mojn` so core `perno-web` and `[feature.bench]` remain 100% `mojn`-free.
