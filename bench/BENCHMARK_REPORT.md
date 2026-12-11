# Perno-Web Comparative Benchmark Report

## 1. Environment & Methodology

- **Hardware:** Apple M1 (`4` P-cores, multi-core bench `4` workers, RAM `8 GiB`)
- **OS / Kernel:** macOS 27.2.1 (27.2.0)
- **Mojo:** `Mojo 1.3.0.dev2026120805 (c785b827)` (`mojo build --Werror -O3`)
- **Pinned Stack SHAs:** `perno@6a7602876f91 (6a7602876f91839944de0cf213e66b7d03b66d2f); perno-tls@120513f343a4 (120513f343a4ad521a07f4e10907510b23179f83); perno-http@41347af2ba67 (41347af2ba6754e33bddb348e4842d3b9912bd85); optional mojn@b9a3fe647d06 (b9a3fe647d0677ddf455a9ab76d43bced5428f0a)`
- **Rust:** `rustc 1.100.1 (20ddd0171 2026-11-25)` (`cargo build --release`)
- **Go:** `go version go1.27.5 darwin/arm64` (`go build`)
- **Python:** `Python 3.12.16` (`fastapi 0.166.0, granian 2.8.10`)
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
| `perno-web` | 197,038 | 182,648 | 229.4 / 393.2 / 442.4 |
| `perno-http` | 181,823 | 191,530 | 221.2 / 393.2 / 524.3 |
| `axum` | 194,052 | 183,679 | 229.4 / 409.6 / 458.8 |
| `actix` | 211,033 | 188,890 | 229.4 / 409.6 / 5767.2 |
| `fiber` | 213,229 | 141,371 | 254.0 / 409.6 / 852.0 |
| `nethttp` | 121,426 | 155,438 | 254.0 / 688.1 / 3538.9 |
| `fastapi` | 9,291 | 21,959 | 426.0 / 655.4 / 917.5 |

## 3. W2 — 50-Route Radix + Path-Param & Query Extraction (`GET /api/v1/orgs/{org}/users/{id}?active=true`)

| Framework | 1-Core RPS | 4-Core RPS | Open-Loop p50 / p99 / p99.9 (µs) |
| :--- | :---: | :---: | :---: |
| `perno-web` | 225,497 | 201,869 | 245.8 / 409.6 / 8388.6 |
| `perno-http` | 248,701 | 204,935 | 237.6 / 393.2 / 458.8 |
| `axum` | 169,686 | 199,307 | 245.8 / 426.0 / 442.4 |
| `actix` | 43,949 | 109,376 | 237.6 / 393.2 / 442.4 |
| `fiber` | 174,095 | 199,286 | 245.8 / 393.2 / 426.0 |
| `nethttp` | 109,804 | 175,989 | 245.8 / 409.6 / 458.8 |
| `fastapi` | 6,523 | 20,749 | 524.3 / 819.2 / 2359.3 |

## 4. W3 — JSON Request + Response Round-Trip (`POST /api/v1/echo`)

| Framework | 1-Core RPS | 4-Core RPS | Open-Loop p50 / p99 / p99.9 (µs) |
| :--- | :---: | :---: | :---: |
| `perno-web` (`Json[T]`) | 225,476 | 206,843 | 237.6 / 409.6 / 458.8 |
| `perno-web-mojn` (`Mojn[T]`) | 230,581 | 205,829 | 237.6 / 393.2 / 458.8 |
| `perno-http` | 254,805 | 208,102 | 237.6 / 393.2 / 442.4 |
| `axum` | 147,146 | 191,424 | 245.8 / 409.6 / 655.4 |
| `actix` | 169,930 | 209,321 | 237.6 / 393.2 / 458.8 |
| `fiber` | 147,793 | 194,944 | 237.6 / 393.2 / 426.0 |
| `nethttp` | 90,393 | 153,031 | 254.0 / 409.6 / 442.4 |
| `fastapi` | 4,269 | 10,381 | 1179.6 / 11010.0 / 19922.9 |

## 5. W4 — Stacked Middleware (`State` + `RequestId` + Security Headers) over H1.1 & H2 TLS 1.3

| Framework | H1.1 1-Core RPS | H1.1 4-Core RPS | H1.1 Open-Loop p50/p99/p99.9 (µs) | H2 TLS 1.3 1-Core RPS | H2 TLS 1.3 4-Core RPS | H2 Open-Loop p50/p99/p99.9 (µs) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `perno-web` | 185,161 | 125,373 | 237.6 / 409.6 / 491.5 | 123,456 | 351,677 | 254.0 / 557.1 / 1507.3 |
| `perno-http` | 238,028 | 188,361 | 229.4 / 393.2 / 458.8 | 236,086 | 565,501 | 254.0 / 622.6 / 3801.1 |
| `axum` | 155,301 | 155,378 | 245.8 / 426.0 / 1572.9 | 134,207 | 247,096 | 376.8 / 56623.1 / 71303.2 |
| `actix` | 116,631 | 177,139 | 229.4 / 409.6 / 442.4 | 81,267 | 463,974 | 245.8 / 475.1 / 3538.9 |
| `fiber` | 153,490 | 159,416 | 245.8 / 426.0 / 1245.2 | N/A (H1.1-only) | N/A (H1.1-only) | N/A (H1.1-only) |
| `nethttp` | 69,053 | 165,588 | 245.8 / 426.0 / 1179.6 | 35,458 | 120,974 | 254.0 / 442.4 / 491.5 |
| `fastapi` | 4,821 | 20,755 | 507.9 / 753.7 / 1638.4 | 3,153 | 18,765 | 557.1 / 35651.6 / 52428.8 |

## 6. W5 — RFC 6455 WebSocket Echo Throughput & Open-Loop Latency

| Framework | 1-Core msg/s | 4-Core msg/s | 4-Core MB/s | Open-Loop p50 / p99 / p99.9 (µs) |
| :--- | :---: | :---: | :---: | :---: |
| `perno-web` | 279,377 | 245,642 | 7.50 | 229.4 / 426.0 / 2621.4 |
| `perno-http` | 258,280 | 251,223 | 7.67 | 245.8 / 393.2 / 426.0 |
| `axum` | 197,386 | 190,864 | 5.82 | 237.6 / 409.6 / 442.4 |
| `actix` | 242,615 | 249,854 | 7.62 | 237.6 / 393.2 / 426.0 |
| `fiber` | 237,365 | 230,599 | 7.04 | 245.8 / 393.2 / 622.6 |
| `nethttp` | 245,291 | 225,098 | 6.87 | 245.8 / 393.2 / 1245.2 |
| `fastapi` | 151,146 | 107,864 | 3.29 | 245.8 / 475.1 / 15728.6 |

## 7. Honest Protocol & Architectural Notes

- **Go `fiber` (`fasthttp`) HTTP/1.1-only scope:** `fiber` is built on `fasthttp` which only supports HTTP/1.1 (no HTTP/2 framing or ALPN `h2`) and reuses mutable non-owning slices invalidated after handler return. Therefore `fiber` is transparently marked `N/A (H1.1-only)` on W4 H2 TLS 1.3.
- **macOS vs. Linux `SO_REUSEPORT`:** On macOS Apple Silicon (no kernel `SO_REUSEPORT` round-robin load balancing), `perno-http`/`perno-web` Shard 0 accepts connections and hands off FDs across P-core shards via lock-free SPSC rings, whereas on Linux each shard binds independently with `SO_REUSEPORT` and `taskset` isolates server cores from load-generator cores.
- **`perno-web` vs. `perno-http` baseline:** `perno-http` represents the raw zero-overhead HTTP/1.1 + HTTP/2 server baseline without radix tree dispatch, typed extractors, or middleware layers, allowing direct measurement of `perno-web` abstraction cost.
- **W3 `perno-web` (`Json[T]`) vs. `perno-web-mojn` (`Mojn[T]`):** `perno-web` (`Json[T]`) uses the zero-dependency built-in pure-Mojo JSON engine (`MaybeUninit[T]`, borrowed `Span` key matching, Eisel-Lemire/Dragonbox, 16-byte SIMD string escaping, pooled `ResponseScratchPool`). `perno-web-mojn` (`Mojn[T]`) is the strictly opt-in sibling package backed by `mojn` v0.3 (`ByteBufferSink` over `ResponseScratchPool`, `Mode.strict`, `ParseLimits.web`, deterministic `io_fill_random` seeding), built exclusively under `pixi run -e mojn` so core `perno-web` and `[feature.bench]` remain 100% `mojn`-free.
