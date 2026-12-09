# Compatibility, Stability Tiers & Packaging Policy

`perno-web` targets Unix platforms natively on exact Mojo nightly **`==1.3.0.dev2026120805`**, pinned [`perno`](https://github.com/IbarraSamuel/perno) (`ac7cc50178a51e2e0470addec370e7dcdba6c921`), pinned [`perno-tls`](https://github.com/IbarraSamuel/perno-tls) (`c1c1f154381430b67554dbcd243e71c448c65790`), and pinned [`perno-http`](https://github.com/IbarraSamuel/perno-http) (`ad352f3ef4ac40c31d4e17fd26368065dc6c12ea`).

> **Related Guides:** [README](../README.md) · [Getting Started](getting-started.md) · [Architecture](architecture.md) · [Security](security.md) · [Root Compatibility Policy](../COMPATIBILITY.md)

---

## 1. Platform & Toolchain Matrix

| Platform | Architecture | Default Proactor | TLS Dependency | CI Coverage |
| :--- | :--- | :--- | :--- | :--- |
| **macOS** | Apple Silicon (`osx-arm64`) | `KqueueProactor` | `openssl >=3.0,<4` (transitive) | `macos-15` native + Sanitizers + Package + Consumer |
| **Linux** | `x86_64` (`linux-64`) | `IoUringProactor` *(fallback `EpollProactor`)* | `openssl >=3.0,<4` (transitive) | `ubuntu-24.04` native + Docker seccomp `epoll` + Sanitizers + Package + Consumer |
| **Linux** | `aarch64` (`linux-aarch64`) | `IoUringProactor` *(fallback `EpollProactor`)* | `openssl >=3.0,<4` (transitive) | `ubuntu-24.04-arm` native + Package + Consumer |

- **Exact Mojo Pin (`==1.3.0.dev2026120805`):** Precompiled `.mojoc` archives require an exact `mojo-compiler` match (`pin_compatible('mojo-compiler', exact=true)` in `conda.recipe/recipe.yaml`).
- **Zero Extra C Dependencies:** Compression (RFC 1951/1952 DEFLATE/gzip/zlib), WebSockets (SHA-1, Base64, framing, UTF-8), JSON, cookies, and multipart run in pure Mojo; `openssl >=3.0,<4` and `ca-certificates` propagate transitively from `perno-tls`/`perno-http`.
- **Isolated Bench Environment:** All external comparison toolchains (`go`, `rust`, `fastapi`, `granian`, `wrk`) live exclusively in `pixi.toml`'s `[feature.bench]` environment and never appear in default dependencies or `conda.recipe`.

---

## 2. Three-Tier Stability Summary

| Tier | Import Path | Scope |
| :---: | :--- | :--- |
| **Tier 1** | `perno_web` | Curated application prelude (`54` symbols, `<= 55` gated by `pixi run test-prelude`; zero Tier-2 SPI leaks). |
| **Tier 2** | `perno_web.spi` | Sans-I/O parsers/encoders (`RadixTree`, `PathParams`, `WebLimitsConfig`, `PathSecurity`, `MimeType`, `ResponseScratchPool`, `LocalRc`, `WebUpgradeHandler`, `WsFrameCodec`, `MultipartParser`, `DeflateEncoder`, `GzipDecoder`, `JsonWriter`, `JsonReader`, `TraceLayer`, etc.). |
| **Tier 3** | `perno_web.experimental` | Evolving runtime/introspection previews (`WebRuntimeStats`, `OpenApiRouteCatalog`, `OpenApiRouteEntry`). |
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
