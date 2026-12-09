# Security Caps, Protocol Hardening & Tier-1 Isolation

`perno-web` enforces strict security caps across every parser and transport boundary at runtime, alongside compile-time `Send` and Tier-1 prelude isolation guarantees.

> **Related Guides:** [Getting Started](getting-started.md) · [Architecture](architecture.md) · [Compatibility](compatibility.md)

---

## 1. Request Body & Decompression-Bomb Caps

| Subsystem | Default Limits (`WebLimitsConfig` / `DecompressionLimits`) | Rejection Status |
| :--- | :--- | :---: |
| **`RawBytes` / `Text`** | `max_body_bytes = 4 MiB` (pre-checked via `Content-Length` before `collect()`) | `413` / `400` |
| **`Json[T]`** | `json_max_bytes = 2 MiB`, `json_max_depth = 64`, strict `application/json` / `+json` | `413` / `415` / `400` |
| **`Form[T]`** | `form_max_bytes = 2 MiB`, `form_max_fields = 1024`, strict UTF-8 & `%XX` | `413` / `415` / `400` |
| **`Multipart`** | `32 MiB` total, `128` parts, `32` headers/part, `8 KiB` header bytes, `1 MiB` non-file field | `413` / `415` / `400` |
| **`DecompressionLayer`** | `16 MiB` compressed, `16 MiB` decompressed, `100x` expansion ratio (`> 4 KiB`), max `2` encoding layers | `413` / `415` / `400` |

```mojo
from std.testing import assert_equal

from perno_web.spi import DecompressionLimits, WebLimitsConfig


def main() raises:
    var w = WebLimitsConfig()
    assert_equal(w.json_max_bytes, 2 * 1024 * 1024)
    assert_equal(w.json_max_depth, 64)

    var d = DecompressionLimits()
    assert_equal(d.max_decompressed_bytes, 16 * 1024 * 1024)
    assert_equal(d.max_expansion_ratio, 100)
```

---

## 2. Static File Serving (`ServeDir`, `ServeFile`) & Safe Cookies

- **Path Traversal & Symlink Escape Defense (`PathSecurity`):**
  - Percent-decodes once, rejecting malformed `%XX`, double-encoded `%25`, encoded `/` (`%2f`), `\`, `:`, NUL bytes, `.` / `..`, and dotfiles (unless `allow_dotfiles=True`).
  - Walks components via `perno.io.fs.symlink_metadata` (`lstat`), rejecting symlinks by default (`403` or `404` when `hide_symlinks=True`), and enforces `realpath` root containment when `follow_symlinks=True` (skipping host `realpath` under `SimProactor`).
  - Preserves POSIX case sensitivity and supports `strict_case=True` directory-entry verification.
- **Safe Cookies (`Cookie`, `CookieJar`):**
  - Defaults to `http_only=True`, `secure=True`, `same_site=SameSite.Lax`, `path="/"`.
  - Validates RFC 6265 `tchar` names / `cookie-octet` values, `__Host-` (`secure=True`, `path="/"`, `domain=None`), `__Secure-` (`secure=True`), and `SameSite.None_` (`secure=True`).
  - Appends individual `Set-Cookie` headers without comma-folding.

---

## 3. RFC 6455 WebSocket Security (`WsFrameCodec`, `WebSocketUpgrade`)

- **Handshake:** Requires `GET` + `HTTP/1.1` (rejects HTTP/2 with `426 Upgrade Required`), `Upgrade: websocket`, `Connection: upgrade`, `Sec-WebSocket-Version: 13`, and valid 16-byte Base64 `Sec-WebSocket-Key`.
- **Framing:** Rejects unmasked client frames (`1002`), non-zero `RSV1..3` (`1002`), fragmented/oversized control frames (`1002`), invalid close codes, oversized frames (`max_frame_bytes = 1 MiB`) / messages (`max_message_bytes = 16 MiB` -> `1009`), and invalid UTF-8 on `TEXT` / `CLOSE` (`1007`).

---

## 4. Tier-1 Prelude Isolation (`<= 55` Symbols, Zero SPI Leaks)

Tier-2 Sans-I/O internals live in `perno_web.spi` and are **not** re-exported from Tier-1 `perno_web`.

### Importing `RadixTree` from Tier-1 `perno_web`

**Broken:**
<!-- doc-test: compile-fail -->
```mojo
from perno_web import RadixTree


def main():
    _ = RadixTree()
```

### Importing `WsFrameCodec` from Tier-1 `perno_web`

**Broken:**
<!-- doc-test: compile-fail -->
```mojo
from perno_web import WsFrameCodec


def main():
    _ = WsFrameCodec()
```

### Importing `DeflateEncoder` from Tier-1 `perno_web`

**Broken:**
<!-- doc-test: compile-fail -->
```mojo
from perno_web import DeflateEncoder


def main():
    _ = DeflateEncoder()
```

### Importing `GzipDecoder` from Tier-1 `perno_web`

**Broken:**
<!-- doc-test: compile-fail -->
```mojo
from perno_web import GzipDecoder


def main():
    _ = GzipDecoder()
```

### Importing `MultipartParser` from Tier-1 `perno_web`

**Broken:**
<!-- doc-test: compile-fail -->
```mojo
from perno_web import MultipartParser


def main():
    _ = MultipartParser()
```

### Importing `PathSecurity` from Tier-1 `perno_web`

**Broken:**
<!-- doc-test: compile-fail -->
```mojo
from perno_web import PathSecurity


def main():
    _ = PathSecurity()
```

**Fixed:** Import Tier-2 Sans-I/O internals from `perno_web.spi`:

```mojo
from std.testing import assert_true

from perno_web.spi import (
    DeflateEncoder,
    GzipDecoder,
    GzipEncoder,
    MultipartConfig,
    MultipartParser,
    PathSecurity,
    RadixTree,
    WsFrameCodec,
)


def main() raises:
    var tree = RadixTree()
    var ws_codec = WsFrameCodec()
    var raw_deflate = DeflateEncoder.encode("hello".as_bytes())
    var gz = GzipEncoder.encode("hello".as_bytes())
    var dec = GzipDecoder.decode(gz.as_span())
    var mp = MultipartParser("bound", MultipartConfig())
    _ = tree^
    _ = ws_codec^
    _ = raw_deflate^
    _ = dec^
    _ = mp^
    assert_true(True)
```
