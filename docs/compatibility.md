# Compatibility, Stability Tiers & Packaging Policy

`perno-web` (`0.2.0`) targets Unix platforms natively on exact Mojo nightly **`==1.3.0.dev2026120805`**, pinned [`perno`](https://github.com/IbarraSamuel/perno) (`f5f8a81c06da0c534202d2e49bf2502c3ac63f48`), pinned [`perno-tls`](https://github.com/IbarraSamuel/perno-tls) (`f2f3fe24c94242913fb7079f05be439078c155a5`), and pinned [`perno-http`](https://github.com/IbarraSamuel/perno-http) (`e06f7f60a8f7686701b723b983879ed337c7c00b`, including sibling `perno-compress` and `perno-ws`).

The optional sibling companion package [`perno_web_mojn`](../perno_web_mojn/README.md) (`perno-web-mojn 0.2.0`) pins [`mojn`](https://github.com/IbarraSamuel/mojn) (`afed27b06f63aa4f8197700cea24ffd653f18a70`, `>=0.3.1,<0.4`) **exclusively** inside `[feature.mojn]` and `perno_web_mojn/pixi.toml`.

> **Related Guides:** [README](../README.md) · [Getting Started](getting-started.md) · [Architecture](architecture.md) · [Security](security.md) · [Optional `perno_web_mojn`](../perno_web_mojn/README.md) · [Root Compatibility Policy](../COMPATIBILITY.md)

---

## 1. Platform & Toolchain Matrix

| Platform | Architecture | Default Proactor | TLS Dependency | CI Coverage |
| :--- | :--- | :--- | :--- | :--- |
| **macOS** | Apple Silicon (`osx-arm64`) | `KqueueProactor` | `openssl >=3.0,<4` (transitive) | `macos-15` native + Sanitizers + Optional Mojn + Package + Consumer |
| **Linux** | `x86_64` (`linux-64`) | `IoUringProactor` *(fallback `EpollProactor`)* | `openssl >=3.0,<4` (transitive) | `ubuntu-24.04` native + Docker seccomp `epoll` + Sanitizers + Optional Mojn + Package + Consumer |
| **Linux** | `aarch64` (`linux-aarch64`) | `IoUringProactor` *(fallback `EpollProactor`)* | `openssl >=3.0,<4` (transitive) | `ubuntu-24.04-arm` native + Optional Mojn + Package + Consumer |

- **Exact Mojo Pin (`==1.3.0.dev2026120805`):** Precompiled `.mojoc` archives require an exact `mojo-compiler` match (`pin_compatible('mojo-compiler', exact=true)` in both `conda.recipe/recipe.yaml` and `perno_web_mojn/conda.recipe/recipe.yaml`).
- **Pure-Mojo Crypto & Shared Upstream Codecs:** All v0.2 cryptography (`SHA-256`/`SHA-512`/`HMAC-SHA256`/`HKDF-SHA256`/`XChaCha20-Poly1305`/`Ed25519`), OpenAPI 3.1, sessions, CSRF, rate limiting, upgraded JSON, cookies, and multipart spooling run in pure Mojo (zero `libcrypto` FFI); `openssl >=3.0,<4`, `ca-certificates`, `libzstd`, and `libbrotli` propagate cleanly from `perno-tls`/`perno-compress`.
- **Zero Private Upstream Imports:** All core modules import exclusively public Tier-1/Tier-2 upstream facades (`perno`, `perno.{spi,bytes,io,resilience,introspect,service}`, `perno_tls`, `perno_http`, `perno_http.spi`, `perno_compress`, `perno_ws`) — statically enforced by `pixi run test-prelude`.
- **Optional `mojn` & Benchmark Isolation:** Core `perno_web/`, default `[dependencies]`, `conda.recipe/recipe.yaml`, `test-docs`, and `test-examples` remain **100% `mojn`-free** and benchmark-toolchain-free (CI-enforced).

---

## 2. Three-Tier Stability Summary

| Tier | Import Path | Scope |
| :---: | :--- | :--- |
| **Tier 1** | `perno_web` | Curated application prelude (**55** symbols, `+0` growth in `0.2.0`, `<= 55` gated by `pixi run test-prelude`; zero Tier-2 SPI leaks). |
| **Tier 1 Feature Facades** | `perno_web.{openapi, security, auth, session, metrics, stream}` | Allowlist-gated `0.2.0` facades (OpenAPI 3.1, TrustedProxy/RateLimit/CSRF, Bearer/ApiKey/JWT, signed/encrypted cookies & sessions, all-shard Prometheus metrics, streaming NDJSON). |
| **Tier 2** | `perno_web.spi` | Sans-I/O parsers/encoders, OpenAPI/NDJSON/spool seams, server & testing utilities (`RadixTree`, `PathParams`, `WebLimitsConfig`, `PathSecurity`, `MimeType`, `ResponseScratchPool`, `LocalRc`, `WebUpgradeHandler`, `WebUpgradeSlot`, `TlsReloadHandle`, `TestClient`, `TestResponse`, `StackLayer`, `LayeredMakeService`, `WsFrameCodec`, `WsHeartbeat`, `MultipartParser`, `SpoolFile`, `DeflateEncoder`, `GzipDecoder`, `NoCompression`, `OpenApiSchema`, `SchemaRegistry`, `NdjsonLineReader`, `JsonWriter`, `JsonReader`, `TraceLayer`, etc.). |
| **Tier 3** | `perno_web.experimental` | Evolving runtime/introspection previews (`WebRuntimeStats`, `OpenApiRouteCatalog`, `OpenApiRouteEntry`). |
| **Optional Companion** | `perno_web_mojn` | Opt-in `mojn >=0.3.1,<0.4` integration (`Mojn[T]`, `MojnPretty[T]`, `MojnDoc`/`MojnView`, `MojnNdjson[T]`, `MojnJwtClaims[T]`, OpenAPI 3.1 schemas, `JsonBytes`, `JsonInlineStr`, `JsonRaw`). |
| **Internal** | `perno_web._compat` | Private Mojo nightly compiler shims (`TESTED_MOJO_MIN_VERSION = "1.3.0.dev2026120805"`). |

---

## 3. Verifying Toolchain Version in Code

```mojo
from std.testing import assert_equal

from perno_web.spi import (
    PERNO_WEB_VERSION,
    TESTED_MOJO_MIN_VERSION,
    TESTED_MOJO_SNAPSHOT,
)


def main() raises:
    assert_equal(PERNO_WEB_VERSION, "0.2.0")
    assert_equal(TESTED_MOJO_MIN_VERSION, "1.3.0.dev2026120805")
    assert_equal(TESTED_MOJO_SNAPSHOT, "1.3.0.dev2026120805")
```
