# Perno-Web Comparative Benchmark Report

## 1. Environment & Methodology

- **Hardware:** Apple M1 (`4` P-cores, multi-core bench `4` workers, RAM `8 GiB`)
- **OS / Kernel:** macOS 27.2.1 (27.2.0)
- **Mojo:** `Mojo 1.3.0.dev2026120805 (c785b827)` (`mojo build --Werror -O3`)
- **Pinned Stack SHAs:** `perno@ac7cc50178a5 (ac7cc50178a51e2e0470addec370e7dcdba6c921); perno-tls@c1c1f1543814 (c1c1f154381430b67554dbcd243e71c448c65790); perno-http@1662d55afd3f (1662d55afd3fe45969815a234c012f9a28a9eb4d)`
- **Rust:** `rustc 1.100.1 (20ddd0171 2026-11-25)` (`cargo build --release`)
- **Go:** `go version go1.27.4 darwin/arm64` (`go build`)
- **Python:** `Python 3.12.16` (`fastapi 0.165.2, granian 2.8.10`)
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
| `perno-web` | 189,706 | 164,260 | 229.4 / 393.2 / 442.4 |
| `perno-http` | 198,394 | 163,966 | 229.4 / 393.2 / 458.8 |
| `axum` | 205,810 | 206,906 | 237.6 / 409.6 / 458.8 |
| `actix` | 219,376 | 214,167 | 229.4 / 393.2 / 442.4 |
| `fiber` | 216,967 | 206,533 | 245.8 / 393.2 / 426.0 |
| `nethttp` | 124,163 | 182,571 | 254.0 / 393.2 / 442.4 |
| `fastapi` | 9,716 | 26,630 | 426.0 / 655.4 / 884.7 |

## 3. W2 — 50-Route Radix + Path-Param & Query Extraction (`GET /api/v1/orgs/{org}/users/{id}?active=true`)

| Framework | 1-Core RPS | 4-Core RPS | Open-Loop p50 / p99 / p99.9 (µs) |
| :--- | :---: | :---: | :---: |
| `perno-web` | 164,461 | 161,392 | 237.6 / 393.2 / 442.4 |
| `perno-http` | 183,896 | 165,102 | 229.4 / 393.2 / 442.4 |
| `axum` | 176,173 | 200,801 | 245.8 / 426.0 / 458.8 |
| `actix` | 44,557 | 110,818 | 245.8 / 409.6 / 5242.9 |
| `fiber` | 173,786 | 198,150 | 245.8 / 393.2 / 409.6 |
| `nethttp` | 114,278 | 175,812 | 254.0 / 393.2 / 426.0 |
| `fastapi` | 7,097 | 21,711 | 557.1 / 786.4 / 1966.1 |

## 4. W3 — JSON Request + Response Round-Trip (`POST /api/v1/echo`)

| Framework | 1-Core RPS | 4-Core RPS | Open-Loop p50 / p99 / p99.9 (µs) |
| :--- | :---: | :---: | :---: |
| `perno-web` | 153,415 | 163,791 | 229.4 / 393.2 / 426.0 |
| `perno-http` | 178,966 | 164,912 | 229.4 / 393.2 / 442.4 |
| `axum` | 150,347 | 191,644 | 245.8 / 393.2 / 442.4 |
| `actix` | 175,674 | 207,008 | 229.4 / 393.2 / 442.4 |
| `fiber` | 148,787 | 197,500 | 245.8 / 393.2 / 409.6 |
| `nethttp` | 92,038 | 166,969 | 254.0 / 393.2 / 426.0 |
| `fastapi` | 4,590 | 11,986 | 852.0 / 7602.2 / 11534.3 |

## 5. W4 — Stacked Middleware (`State` + `RequestId` + Security Headers) over H1.1 & H2 TLS 1.3

| Framework | H1.1 1-Core RPS | H1.1 4-Core RPS | H1.1 Open-Loop p50/p99/p99.9 (µs) | H2 TLS 1.3 1-Core RPS | H2 TLS 1.3 4-Core RPS | H2 Open-Loop p50/p99/p99.9 (µs) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `perno-web` | 171,988 | 163,242 | 229.4 / 393.2 / 442.4 | 116,938 | 262,979 | 262.1 / 426.0 / 458.8 |
| `perno-http` | 190,899 | 163,509 | 229.4 / 409.6 / 475.1 | 180,478 | 313,118 | 254.0 / 393.2 / 426.0 |
| `axum` | 166,148 | 196,316 | 245.8 / 426.0 / 442.4 | 169,978 | 345,944 | 237.6 / 409.6 / 442.4 |
| `actix` | 182,248 | 208,260 | 221.2 / 393.2 / 442.4 | 200,832 | 573,216 | 237.6 / 393.2 / 442.4 |
| `fiber` | 181,449 | 202,026 | 254.0 / 393.2 / 409.6 | N/A (H1.1-only) | N/A (H1.1-only) | N/A (H1.1-only) |
| `nethttp` | 107,184 | 172,677 | 245.8 / 393.2 / 442.4 | 51,272 | 124,936 | 254.0 / 442.4 / 475.1 |
| `fastapi` | 7,521 | 22,210 | 491.5 / 753.7 / 786.4 | 5,592 | 20,475 | 557.1 / 786.4 / 1769.5 |

## 6. W5 — RFC 6455 WebSocket Echo Throughput & Open-Loop Latency

| Framework | 1-Core msg/s | 4-Core msg/s | 4-Core MB/s | Open-Loop p50 / p99 / p99.9 (µs) |
| :--- | :---: | :---: | :---: | :---: |
| `perno-web` | 266,758 | 244,408 | 7.46 | 237.6 / 393.2 / 442.4 |
| `perno-http` | 267,084 | 244,635 | 7.47 | 237.6 / 393.2 / 442.4 |
| `axum` | 217,809 | 216,092 | 6.59 | 229.4 / 409.6 / 442.4 |
| `actix` | 245,082 | 249,450 | 7.61 | 229.4 / 393.2 / 442.4 |
| `fiber` | 241,675 | 222,389 | 6.79 | 245.8 / 393.2 / 409.6 |
| `nethttp` | 247,332 | 224,789 | 6.86 | 245.8 / 393.2 / 409.6 |
| `fastapi` | 159,036 | 123,784 | 3.78 | 245.8 / 409.6 / 442.4 |

## 7. Honest Protocol & Architectural Notes

- **Go `fiber` (`fasthttp`) HTTP/1.1-only scope:** `fiber` is built on `fasthttp` which only supports HTTP/1.1 (no HTTP/2 framing or ALPN `h2`) and reuses mutable non-owning slices invalidated after handler return. Therefore `fiber` is transparently marked `N/A (H1.1-only)` on W4 H2 TLS 1.3.
- **macOS vs. Linux `SO_REUSEPORT`:** On macOS Apple Silicon (no kernel `SO_REUSEPORT` round-robin load balancing), `perno-http`/`perno-web` Shard 0 accepts connections and hands off FDs across P-core shards via lock-free SPSC rings, whereas on Linux each shard binds independently with `SO_REUSEPORT` and `taskset` isolates server cores from load-generator cores.
- **`perno-web` vs. `perno-http` baseline:** `perno-http` represents the raw zero-overhead HTTP/1.1 + HTTP/2 server baseline without radix tree dispatch, typed extractors, or middleware layers, allowing direct measurement of `perno-web` abstraction cost.
