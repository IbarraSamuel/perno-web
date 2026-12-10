# Compatibility, Stability Tiers & Packaging Policy

`perno-web` targets Unix platforms natively on exact Mojo nightly **`==1.3.0.dev2026120805`**, pinned [`perno`](https://github.com/IbarraSamuel/perno) (`6a7602876f91839944de0cf213e66b7d03b66d2f`), pinned [`perno-tls`](https://github.com/IbarraSamuel/perno-tls) (`120513f343a4ad521a07f4e10907510b23179f83`), and pinned [`perno-http`](https://github.com/IbarraSamuel/perno-http) (`41347af2ba6754e33bddb348e4842d3b9912bd85`).

The optional sibling companion package [`perno_web_mojn`](../perno_web_mojn/README.md) (`perno-web-mojn`) pins [`mojn`](https://github.com/IbarraSamuel/mojn) (`b9a3fe647d0677ddf455a9ab76d43bced5428f0a`) **exclusively** inside `[feature.mojn]` and `perno_web_mojn/pixi.toml`.

> **Related Guides:** [README](../README.md) · [Getting Started](getting-started.md) · [Architecture](architecture.md) · [Security](security.md) · [Optional `perno_web_mojn`](../perno_web_mojn/README.md) · [Root Compatibility Policy](../COMPATIBILITY.md)

---

## 1. Platform & Toolchain Matrix

| Platform | Architecture | Default Proactor | TLS Dependency | CI Coverage |
| :--- | :--- | :--- | :--- | :--- |
| **macOS** | Apple Silicon (`osx-arm64`) | `KqueueProactor` | `openssl >=3.0,<4` (transitive) | `macos-15` native + Sanitizers + Optional Mojn + Package + Consumer |
| **Linux** | `x86_64` (`linux-64`) | `IoUringProactor` *(fallback `EpollProactor`)* | `openssl >=3.0,<4` (transitive) | `ubuntu-24.04` native + Docker seccomp `epoll` + Sanitizers + Optional Mojn + Package + Consumer |
| **Linux** | `aarch64` (`linux-aarch64`) | `IoUringProactor` *(fallback `EpollProactor`)* | `openssl >=3.0,<4` (transitive) | `ubuntu-24.04-arm` native + Optional Mojn + Package + Consumer |

- **Exact Mojo Pin (`==1.3.0.dev2026120805`):** Precompiled `.mojoc` archives require an exact `mojo-compiler` match (`pin_compatible('mojo-compiler', exact=true)` in both `conda.recipe/recipe.yaml` and `perno_web_mojn/conda.recipe/recipe.yaml`).
- **Zero Extra C Dependencies:** Compression (RFC 1951/1952/1950 DEFLATE/gzip/zlib), WebSockets (SHA-1, Base64, SIMD masking, framing, UTF-8), upgraded JSON, cookies, and multipart run in pure Mojo; `openssl >=3.0,<4` and `ca-certificates` propagate transitively from `perno-tls`/`perno-http`.
- **Zero Private Upstream Imports:** All core modules import exclusively public Tier-1/Tier-2 upstream facades (`perno`, `perno.{spi,bytes,service}`, `perno_tls`, `perno_http`, `perno_http.spi`).
- **Optional `mojn` & Benchmark Isolation:** Core `perno_web/`, default `[dependencies]`, `conda.recipe/recipe.yaml`, `test-docs`, and `test-examples` remain **100% `mojn`-free** and benchmark-toolchain-free (CI-enforced).

---

## 2. Three-Tier Stability Summary

| Tier | Import Path | Scope |
| :---: | :--- | :--- |
| **Tier 1** | `perno_web` | Curated application prelude (**55** symbols, `<= 55` gated by `pixi run test-prelude`; zero Tier-2 SPI leaks). |
| **Tier 2** | `perno_web.spi` | Sans-I/O parsers/encoders, server & testing utilities (`RadixTree`, `PathParams`, `WebLimitsConfig`, `PathSecurity`, `MimeType`, `ResponseScratchPool`, `LocalRc`, `WebUpgradeHandler`, `WebUpgradeSlot`, `TlsReloadHandle`, `TestClient`, `TestResponse`, `StackLayer`, `LayeredMakeService`, `WsFrameCodec`, `MultipartParser`, `DeflateEncoder`, `GzipDecoder`, `JsonWriter`, `JsonReader`, `check_content_length_and_collect`, `is_json_content_type`, `TraceLayer`, etc.). |
| **Tier 3** | `perno_web.experimental` | Evolving runtime/introspection previews (`WebRuntimeStats`, `OpenApiRouteCatalog`, `OpenApiRouteEntry`). |
| **Optional Companion** | `perno_web_mojn` | Opt-in `mojn` v0.3 integration (`Mojn[T]`, `MojnPretty[T]`, safe `MojnDoc`/`MojnView` + RFC 6901 `query_pointer`, `JsonBytes`, `JsonInlineStr`, `JsonRaw`). |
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
    assert_equal(PERNO_WEB_VERSION, "0.1.0")
    assert_equal(TESTED_MOJO_MIN_VERSION, "1.3.0.dev2026120805")
    assert_equal(TESTED_MOJO_SNAPSHOT, "1.3.0.dev2026120805")
```
