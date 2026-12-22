# Security Caps, Protocol Hardening & Tier-1 Isolation

`perno-web` enforces strict security caps across every parser and transport boundary at runtime, alongside compile-time origin lifetimes, `Send`/`Sync` guarantees, and Tier-1 prelude isolation.

> **Related Guides:** [README](../README.md) · [Getting Started](getting-started.md) · [Architecture](architecture.md) · [Benchmarks](benchmarks.md) · [Compatibility](compatibility.md) · [Security Policy](../SECURITY.md) · [Optional `perno_web_mojn`](../perno_web_mojn/README.md)

---

## 1. Request Body Limits, `WebLimitsConfig` Propagation & Decompression-Bomb Caps

`App.with_limits(WebLimitsConfig(...))` / `Router.with_limits(...)` propagates configured caps through `RequestParts` without a hardcoded 2 MiB clamp (`parts.effective_json_limit()` respects `WebLimitsConfig.json_max_bytes` bounded by `BodyLimitLayer`). All body extractors share `perno_web.spi.check_content_length_and_collect`, pre-checking `Content-Length` and aborting unread streams before buffering.

| Subsystem | Default Limits (`WebLimitsConfig` / `DecompressionLimits`) | Rejection Status |
| :--- | :--- | :---: |
| **`RawBytes` / `Text`** | `max_body_bytes = 4 MiB` (pre-checked via `Content-Length` before `collect()`) | `413` / `400` |
| **`Json[T]`** | `json_max_bytes = 2 MiB`, `json_max_depth = 64`, strict `application/json` / `+json`, `line:col` + field-path errors | `413` / `415` / `400` |
| **`Form[T]`** | `form_max_bytes = 2 MiB`, `form_max_fields = 1024`, strict UTF-8 & `%XX` | `413` / `415` / `400` |
| **`Multipart`** | `32 MiB` total, `128` parts, `32` headers/part, `8 KiB` header bytes, `1 MiB` non-file field; optional async disk spooling (`File.create_unique_at(dirfd, mode=0o600)` + `O_EXCL`/`O_NOFOLLOW`, `max_disk_bytes = 64 MiB`, `max_open_spool_files = 16`, explicit `SpoolFile.async_cleanup(io)` on every error/disconnect path); origin-bound `MultipartField[origin: MutOrigin]` | `413` / `415` / `400` |
| **`Ndjson` / `NdjsonStream`** | `ndjson_max_line_bytes = 1 MiB` (enforced **before `\n` arrives**), `ndjson_max_items = 10_000`, `ndjson_max_total_bytes = 16 MiB` | `413` / `415` / `400` |
| **`DecompressionLayer`** | Supports `zstd`, `br`, `gzip`, `deflate` via `perno_compress`; pre-checks `Content-Length` against `max_compressed_bytes = 16 MiB` before reading; `max_decompressed_bytes = 16 MiB`, `100x` expansion ratio (`> 4 KiB`), max `2` encoding layers; sets `Vary: Accept-Encoding` | `413` / `415` / `400` |
| **`CompressionLayer`** | Defaults to `zstd` level 3 / Brotli `br` quality 4 / `gzip` / `deflate`; weakens strong `ETag` (`W/"..."`), emits `Vary: Accept-Encoding`, bypasses `text/event-stream`, `Cache-Control: no-transform`, and per-route `NoCompression` (BREACH defense) | — |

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

- **Handshake & Handoff:** Supports both HTTP/1.1 `101` (validating `GET`, `Upgrade: websocket`, `Connection: upgrade`, `Sec-WebSocket-Version: 13`, and 16-byte Base64 `Sec-WebSocket-Key` via `WebUpgradeSlot` in preserved `req.extensions`) and RFC 8441 HTTP/2 Extended CONNECT (`CONNECT` + `:protocol=websocket` + `Sec-WebSocket-Version: 13` without requiring `Sec-WebSocket-Key`; non-extended HTTP/2 requests still receive `426 Upgrade Required`), plus optional RFC 7692 `permessage-deflate` and virtual-clock `WsHeartbeat`.
- **Framing & Masking:** SIMD XOR unmasking with reusable buffers; rejects unmasked client frames (`1002`), non-zero `RSV1..3` (`1002`), fragmented/oversized control frames (`1002`), invalid close codes, oversized frames (`max_frame_bytes = 1 MiB`) / messages (`max_message_bytes = 16 MiB` -> `1009`), and invalid UTF-8 on `TEXT` / `CLOSE` (`1007`).
- **Silent-Peer & Slow-Loris Bounds:** `WebSocket.close()` bounds peer close-ack waiting by `WsConfig.close_timeout` (default `Duration.secs(5)`) via `UpgradedIo.read_with`, and `WebSocket.recv_with(io, timeout=...)` enforces per-message read deadlines without leaking connections.

---

## 4. v0.2 Cryptographic, Proxy, Rate-Limit, CSRF & Session Hardening

- **Pure-Mojo Constant-Time Cryptography (`perno_web._crypto`, Zero `libcrypto` FFI):**
  - Implements `SHA-256`, `SHA-512` (FIPS 180-4), `HMAC-SHA256` (RFC 4231), `HKDF-SHA256` (RFC 5869), `ChaCha20-Poly1305` (RFC 8439), `XChaCha20-Poly1305` (192-bit `io_fill_random` nonces), strict unpadded `base64url` (rejecting padding and non-canonical trailing bits), and `Ed25519` over `SHA-512` (constant-time scalar-mul signing barriers + strict RFC 8032 / Wycheproof malleability rejection for $S \ge L$, small-order points, non-canonical field elements $y \ge 2^{255}-19$, and negative zero).
  - Secret comparisons and key-material zeroization use `perno.spi.constant_time_eq` and `perno.spi.secure_zero`.
- **Authentication & JWT (`perno_web.auth`):**
  - `JwtKeyRing` enforces a mandatory algorithm allowlist (`HS256` / `EdDSA`), explicitly forbids `alg=none`, rejects algorithm-confusion tokens, caps token size (`max_token_bytes = 16 KiB`), validates `exp`/`nbf`/`iat` + bounded `leeway_secs` against `io.io_wall_now_ns()`, checks `iss` and string/array `aud`, supports `kid` rotation, and exposes zero-copy `VerifiedJwt.claims_bytes()` for `perno_web_mojn`.
  - `ApiKeyAuth` compares keys in constant time; `BearerAuth` validates RFC 6750 `b64token` grammar and emits `WWW-Authenticate: Bearer`.
- **Signed/Encrypted Cookies & Sessions (`perno_web.session`):**
  - `CookieKeyRing` derives domain-separated signing/encryption subkeys via HKDF-SHA256, supports zero-downtime key rotation, and zeroizes key slots on `__deinit__`.
  - `SignedCookieJar` authenticates `name || 0x00 || value` (preventing cross-cookie transplants) and enforces `<= 4096 B`; `EncryptedCookieJar` seals with `XChaCha20-Poly1305` (fresh 192-bit nonces) binding AAD = `name || 0x00 || scope` (`<= 4096 B`).
  - `SessionLayer` defaults to `__Host-sid` + `Secure=True` + `HttpOnly=True` + `SameSite=Lax` (configurable for non-TLS dev/tests), generates 128-bit `io_fill_random` IDs, supports `.regenerate_id()` (session-fixation defense) and `.destroy()`, and `InMemorySessionStore` enforces DST `io_now_ns()` TTL expiry and exact LRU caps.
- **Trusted Proxies, Rate Limiting & CSRF (`perno_web.security`):**
  - `TrustedProxyLayer` is **default-deny** (an empty CIDR allowlist ignores all proxy headers), iterates **all** `Forwarded` / `X-Forwarded-For` / `X-Forwarded-Proto` header lines in wire order (preventing multi-header spoofing and >16-hop overflow), unmaps `::ffff:` IPv4-mapped IPv6 addresses before CIDR checks, and peels right-to-left up to `max_hops = 8`. By default (`trust_forwarded=True, trust_x_forwarded=True`), RFC 7239 `Forwarded` takes precedence over `X-Forwarded-For`/`X-Forwarded-Proto` whenever `Forwarded` yields at least one valid `for=` IP hop (never mixing header families on fallback); behind an `X-Forwarded-For`-only proxy that does not strip client-supplied `Forwarded`, configure `TrustedProxyConfig(trust_forwarded=False)` (or `trust_x_forwarded=False` for `Forwarded`-only proxies).
  - `RateLimitLayer` bounds memory via a pre-allocated open-addressed LRU table (`max_entries = 65_536`, `alloc_spy == 0`) over `GcraRateLimiter` / `TokenBucket` driven by `io.io_now_ns()`, emitting `429` + `Retry-After` + `X-RateLimit-*`.
  - `CsrfLayer` performs **zero body buffering** on streaming/multipart requests, validates `Sec-Fetch-Site` Fetch Metadata + BREACH-hardened XOR-masked HMAC double-submit cookies (`X-CSRF-Token` header or explicit `verify_csrf_form_token` helper), and defaults to `__Host-csrf` + `Secure=True` (configurable for non-TLS dev/tests).
- **Opt-In CSP-Hardened Docs (`perno_web.openapi`):** `OpenApiDocsRouter` is disabled by default (`enabled=False`) and when enabled emits `Content-Security-Policy: default-src 'none'; ...; frame-ancestors 'none'` and `X-Content-Type-Options: nosniff`.

---

## 5. Optional `perno_web_mojn` Safety Guarantees

When opting into [`perno_web_mojn`](../perno_web_mojn/README.md):
- Always parses in `Mode.strict` with `ParseLimits.web(max_depth=parts.limits.json_max_depth, max_bytes=parts.effective_json_limit(), hash_seed=fill_hash_seed(io))`.
- Seeds HashDoS protection from `io.io_fill_random(...)` (OS CSPRNG in production, deterministic under `SimProactor` DST).
- `MojnDoc` / `MojnView` strictly omit every process-aborting cast (`Kind` subscript casts and trapping `.as_str()`), returning `Optional` / `Result` on every missing, escaped, or type-mismatched access.
- CI statically enforces zero `mmap_file`, `parse_json_file`, `Mode.trusted`, trapping casts, or `mojn` leakage into core `perno_web/`.

---

## 6. Tier-1 Prelude Isolation (`<= 55` Symbols, Zero SPI / Private Import Leaks)

Tier-2 Sans-I/O internals live in `perno_web.spi` and are **not** re-exported from Tier-1 `perno_web` (strictly `55/55` symbols, `+0` growth in `0.2.0`). `pixi run test-prelude` also verifies allowlists on all 6 feature facades (`openapi`, `security`, `auth`, `session`, `metrics`, `stream`), zero `mojn` imports in core `perno_web/`, and zero private `perno.(core|sys|proactor|sched).*` imports.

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
