# Perno-Web Examples

Runnable programs demonstrating servers, routing, extractors, middleware, JSON, OpenAPI 3.1, JWT auth, rate limiting, WebSockets, SSE, static files, live TLS reload, and optional `mojn` integration.

## Running Examples

From the repository root:

```bash
# Core examples (mojn-free)
pixi run mojo run --Werror -I . examples/<file>.mojo

# Optional mojn companion example
pixi run -e mojn test-mojn-examples
```

## Example Catalog

| Example | Demonstrates | Environment |
| :--- | :--- | :--- |
| [`serve_http_and_tls.mojo`](serve_http_and_tls.mojo) | Standalone Tier-1 `serve()` & `serve_tls()` multi-shard HTTP/HTTPS server with JSON, `|` middleware & loopback demo certs | default |
| [`hello_web.mojo`](hello_web.mojo) | Radix routing, `Path`, `|` middleware, per-route `Router.layer`, `TestClient` & `serve_listener` | default |
| [`rest_json_api.mojo`](rest_json_api.mojo) | Non-`Defaultable` JSON DTOs, `StateRef`, `!Send` `ShardState`, `Query`, `Form`, `CookieJar` & typed errors | default |
| [`production_api_v02.mojo`](production_api_v02.mojo) | OpenAPI 3.1, `HS256` JWT, `TrustedProxyLayer`, `RateLimitLayer`, `CsrfLayer`, `SessionLayer`, `/metrics` & `Ndjson` | default |
| [`ws_sse_realtime.mojo`](ws_sse_realtime.mojo) | HTTP/1.1 & RFC 8441 HTTP/2 WebSockets (`permessage-deflate`, `WsHeartbeat`, `into_split`) & `BodyChannel` SSE | default |
| [`static_and_compression.mojo`](static_and_compression.mojo) | Async TOCTOU-free `ServeDir` (`ETag`, `If-Range`, `Range`) + streaming `zstd`, `br` & `gzip` compression/decompression | default |
| [`tls_mtls_reload.mojo`](tls_mtls_reload.mojo) | Live HTTPS mTLS (`serve_tls_listener`), `TlsReloadHandle` cert/ticket rotation & `ConnInfo` | default |
| [`mojn_companion.mojo`](mojn_companion.mojo) | Optional `-e mojn`: `Mojn[T]`, `json_attr`, tagged `union`/`OneOf`, `MojnDoc`, OpenAPI 3.1, `MojnNdjson` & `MojnJwtClaims` | `-e mojn` |

## See Also

- [Perno-Web README](../README.md) · [Getting Started](../docs/getting-started.md) · [Agent Guide](../AGENTS.md)
