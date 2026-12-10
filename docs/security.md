# Security Caps, Protocol Hardening & Tier-1 Isolation

`perno-web` enforces strict security caps across every parser and transport boundary at runtime, alongside compile-time origin lifetimes, `Send`/`Sync` guarantees, and Tier-1 prelude isolation.

> **Related Guides:** [Getting Started](getting-started.md) · [Architecture](architecture.md) · [Compatibility](compatibility.md) · [Optional `perno_web_mojn`](../perno_web_mojn/README.md)

---

## 1. Request Body Limits, `WebLimitsConfig` Propagation & Decompression-Bomb Caps

`App.with_limits(WebLimitsConfig(...))` / `Router.with_limits(...)` propagates configured caps through `RequestParts` without a hardcoded 2 MiB clamp (`parts.effective_json_limit()` respects `WebLimitsConfig.json_max_bytes` bounded by `BodyLimitLayer`). All body extractors share `perno_web.spi.check_content_length_and_collect`, pre-checking `Content-Length` and aborting unread streams before buffering.

| Subsystem | Default Limits (`WebLimitsConfig` / `DecompressionLimits`) | Rejection Status |
| :--- | :--- | :---: |
| **`RawBytes` / `Text`** | `max_body_bytes = 4 MiB` (pre-checked via `Content-Length` before `collect()`) | `413` / `400` |
| **`Json[T]`** | `json_max_bytes = 2 MiB`, `json_max_depth = 64`, strict `application/json` / `+json`, `line:col` + field-path errors | `413` / `415` / `400` |
| **`Form[T]`** | `form_max_bytes = 2 MiB`, `form_max_fields = 1024`, strict UTF-8 & `%XX` | `413` / `415` / `400` |
| **`Multipart`** | `32 MiB` total, `128` parts, `32` headers/part, `8 KiB` header bytes, `1 MiB` non-file field; origin-bound `MultipartField[origin: MutOrigin]` prevents dangling parser borrows | `413` / `415` / `400` |
| **`DecompressionLayer`** | Pre-checks `Content-Length` against `max_compressed_bytes = 16 MiB` before reading; `max_decompressed_bytes = 16 MiB`, `100x` expansion ratio (`> 4 KiB`), max `2` encoding layers; sets `Vary: Accept-Encoding` | `413` / `415` / `400` |
| **`CompressionLayer`** | Weakens strong `ETag` (`W/"..."`) via `perno_http.spi.weaken_etag`, emits `Vary: Accept-Encoding`, bypasses `text/event-stream` and pre-compressed MIME types | — |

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

## 2. Async TOCTOU-Free Static File Serving (`ServeDir`, `ServeFile`) & Safe Cookies

- **Path Traversal & TOCTOU-Free Symlink Escape Defense (`PathSecurity`):**
  - Percent-decodes once, rejecting malformed `%XX`, double-encoded `%25`, encoded `/` (`%2f`), `\`, `:`, NUL bytes, `.` / `..`, and dotfiles (unless `allow_dotfiles=True`).
  - Resolves root off-reactor via `perno.spi.canonicalize(io, ...)`.
  - When `follow_symlinks=False` (default), walks validated path segments strictly via dirfd handles (`File.open_dir`, `File.open_dir_at`, `File.open_at` with `O_DIRECTORY`/`O_NOFOLLOW`) and reads metadata from the already-opened descriptor (`File.metadata(io)` -> `io_fstat`), eliminating symlink-swap TOCTOU races and rejecting symlinks with `403` (or `404` when `hide_symlinks=True`) — verified deterministically with `SimProactor.create_virtual_symlink`.
  - When `follow_symlinks=True`, uses async `canonicalize(io, ...)` off-reactor to enforce strict canonical root containment before opening.
  - Supports `strict_case=True` directory-entry verification and full RFC 9110 `ETag`, `If-None-Match`, `If-Range`, and `Range` handling via `perno_http.spi`.
- **Safe Cookies (`Cookie`, `CookieJar`):**
  - Defaults to `http_only=True`, `secure=True`, `same_site=SameSite.Lax`, `path="/"`.
  - Validates RFC 6265 `tchar` names / `cookie-octet` values, `__Host-` (`secure=True`, `path="/"`, `domain=None`), `__Secure-` (`secure=True`), and `SameSite.None_` (`secure=True`).
  - Appends individual `Set-Cookie` headers without comma-folding.

---

## 3. RFC 6455 WebSocket Hardening (`WsFrameCodec`, `WebSocketUpgrade`, `WebSocket`)

- **Handshake & Handoff:** Requires `GET` + `HTTP/1.1` (rejects HTTP/2 with `426 Upgrade Required`), `Upgrade: websocket`, `Connection: upgrade`, `Sec-WebSocket-Version: 13`, and valid 16-byte Base64 `Sec-WebSocket-Key`. Upgrade callbacks attach to `WebUpgradeSlot` in preserved `req.extensions` (zero `resp.extensions` smuggling) with deterministic drop cleanup if the response is rejected.
- **Framing & Masking:** SIMD XOR unmasking with reusable buffers; rejects unmasked client frames (`1002`), non-zero `RSV1..3` (`1002`), fragmented/oversized control frames (`1002`), invalid close codes, oversized frames (`max_frame_bytes = 1 MiB`) / messages (`max_message_bytes = 16 MiB` -> `1009`), and invalid UTF-8 on `TEXT` / `CLOSE` (`1007`).
- **Silent-Peer & Slow-Loris Bounds:** `WebSocket.close()` bounds peer close-ack waiting by `WsConfig.close_timeout` (default `Duration.secs(5)`) via `UpgradedIo.read_with`, and `WebSocket.recv_with(io, timeout=...)` enforces per-message read deadlines without leaking connections.

---

## 4. Optional `perno_web_mojn` Safety Guarantees

When opting into [`perno_web_mojn`](../perno_web_mojn/README.md):
- Always parses in `Mode.strict` with `ParseLimits.web(max_depth=parts.limits.json_max_depth, max_bytes=parts.effective_json_limit(), hash_seed=fill_hash_seed(io))`.
- Seeds HashDoS protection from `io.io_fill_random(...)` (OS CSPRNG in production, deterministic under `SimProactor` DST).
- `MojnDoc` / `MojnView` strictly omit every process-aborting cast (`Kind` subscript casts and trapping `.as_str()`), returning `Optional` / `Result` on every missing, escaped, or type-mismatched access.
- CI statically enforces zero `mmap_file`, `parse_json_file`, `Mode.trusted`, trapping casts, or `mojn` leakage into core `perno_web/`.

---

## 5. Tier-1 Prelude Isolation (`<= 55` Symbols, Zero SPI Leaks)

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
