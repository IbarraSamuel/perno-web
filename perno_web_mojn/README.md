# `perno_web_mojn` — Optional `mojn` v0.3.1 Companion for Perno-Web (`0.2.0`)

`perno_web_mojn` (`perno-web-mojn`) is the **opt-in** sibling package that bridges [**Perno-Web**](../README.md) with [**`mojn`**](https://github.com/IbarraSamuel/mojn) (`d14d7cd36edd3cdab972a5ca002e53f2d5be2c87`, `v0.3.1`) on exact Mojo **`==1.3.0`**.

> **Related Guides:** [Root README](../README.md) · [Design Specification](../DESIGN.md) · [Security Policy](../docs/security.md) · [Compatibility](../COMPATIBILITY.md) · [Runnable Example](../examples/mojn_companion.mojo)

---

## Why Core `perno-web` Stays 100% `mojn`-Free

Core `perno-web` ships an upgraded, zero-dependency, pure-Mojo JSON engine (`perno_web.Json[T]`) with `MaybeUninit[T]` non-`Defaultable` structs, borrowed `Span` key matching, Eisel-Lemire/Dragonbox numbers, 16-byte SIMD escaping, `Dict`/`Array`/`Tuple`/fieldless `enum`, `line:col` diagnostics, and `alloc_spy == 0`.

Keeping `mojn` strictly out of core `perno_web` (and out of default `[dependencies]` and `conda.recipe/recipe.yaml`) ensures:
- Zero extra transitive dependencies or precompilation cost for apps using built-in `perno_web.Json[T]`.
- Strict CI enforcement: both `pixi run test-pixi-build` and `conda.recipe/recipe.yaml` verify `mojn.mojoc` and `perno_web_mojn.mojoc` never leak into default core installs.

Opt into `perno_web_mojn` whenever you want:
- Schema annotations (`@__annotation(json_attr.camel_case, json_attr.rename(...), json_attr.alias(...), json_attr.default(...), json_attr.skip_if_none, json_attr.flatten, json_attr.deny_unknown_fields, json_attr.tag(...), json_attr.content(...))`).
- Tagged `union` and `OneOf[...]` sum types.
- Pretty-printed pooled JSON responses (`MojnPretty[T, indent]`).
- Safe, non-trapping dynamic JSON documents (`MojnDoc`, `MojnView`, `MojnArray`, `MojnObject`) with RFC 6901 `query_pointer`.
- Wire-accurate OpenAPI 3.1 / JSON Schema Draft 2020-12 emission (`OpenApiSchema`/`OpenApiInput`/`OpenApiOutput` via `mojn.write_json_schema[T]` + `SchemaRegistry.register_raw_schema` and `JsonSchemaOverride` on `JsonBytes`/`JsonInlineStr[N]`/`JsonRaw`).
- Streaming NDJSON (`MojnNdjson[T]`, `MojnNdjsonReader[T]`, `MojnNdjsonStream`, `MojnNdjsonSender[T]`, `MojnNdjsonResponse`) sharing `perno_web.spi.NdjsonLineReader` (pre-`\n` `413`, per-stream `fill_hash_seed(io)`, `TimeoutLayer`-safe `BodyChannel`, `alloc_spy == 0`).
- Zero-crypto-duplication JWT claims decoding (`MojnJwtClaims[T]`, `decode_jwt_claims[T]`) over `perno_web.auth.VerifiedJwt.claims_bytes()` supporting `json_attr.*` and RFC 7519 `aud: OneOf[String, List[String]]`.
- Custom `JsonSerializable` / `JsonDeserializable` / `JsonSchemaOverride` codecs (`JsonBytes`, `JsonInlineStr[MAX_LEN]`, `JsonRaw`).

---

## Opting In & Installation

### Inside the `perno-web` Repository

Activate the isolated `[feature.mojn]` Pixi environment:

```bash
pixi run -e mojn test-mojn            # Unit, DST, static lint guard & alloc_spy == 0
pixi run -e mojn test-mojn-examples   # Run & compile examples/mojn_companion.mojo (--Werror)
pixi run -e mojn test-mojn-bench-build # Compile-check bench/bench_perno_web_mojn.mojo (--Werror)
pixi run -e mojn test-mojoc-mojn      # Isolated precompiled perno_web_mojn.mojoc consumer + alloc_spy == 0
pixi run -e mojn test-mojn-pixi-build # Fresh temp perno-web-mojn pixi-build-mojo consumer
pixi run -e mojn test-mojn-asan       # ASan + LSan
pixi run -e mojn test-mojn-tsan       # TSan multi-shard concurrency
```

### Downstream Consumer (`pixi-build-mojo`)

```toml
[workspace]
name = "my-mojn-web-app"
version = "0.1.0"
channels = ["https://conda.modular.com/max/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0"
perno-web-mojn = { git = "https://github.com/IbarraSamuel/perno-web", rev = "<commit-sha>", subdirectory = "perno_web_mojn" }
```

---

## API Overview

### 1. `Mojn[T]` & `MojnPretty[T, indent]`

- Implement `FromRequest`, `IntoResponse`, `PooledIntoResponse`, and `OpenApiSchema` / `OpenApiInput` / `OpenApiOutput`.
- Serialize directly into `perno_web`'s shard-local `ResponseScratchPool` (`perno.bytes.BytesMut`) via `_BytesMutSink` (`mojn.ByteBufferSink` over `BytesMut.{writable_spare_span, commit_written}`), achieving **`alloc_spy == 0`** in steady state (both direct pooled round-trips and live HTTP/1.1 keep-alive routed requests).
- Support all `mojn` v0.3.1 schema attributes (`json_attr.*`), fieldless `enum`, tagged `union`, and `OneOf[...]`.

```mojo
from perno_web import App
from perno_web_mojn import Mojn, MojnPretty, OneOf, json_attr


@fieldwise_init
struct RegionMeta(Copyable, Deinitable, Movable):
    var region: String
    var tier: Int


@__annotation(json_attr.camel_case, json_attr.deny_unknown_fields)
@fieldwise_init
struct UserRecord(Copyable, Deinitable, Movable):
    @__annotation(json_attr.alias("uid"))
    var user_id: Int
    var display_name: String

    @__annotation(json_attr.default(True))
    var is_active: Bool

    @__annotation(json_attr.skip_if_none)
    var note: Optional[String]

    @__annotation(json_attr.flatten)
    var meta: RegionMeta


def _upsert_user(var body: Mojn[UserRecord]) -> MojnPretty[UserRecord, 2]:
    return MojnPretty[UserRecord, 2](body^.into_value())
```

### 2. Safe, Non-Trapping `MojnDoc` / `MojnView` & RFC 6901 `query_pointer`

`MojnDoc` implements `FromRequest`, `IntoResponse`, and `PooledIntoResponse`. It **always** parses in `Mode.strict` with `ParseLimits.web(...)` and strictly **omits** every process-aborting unchecked cast (`Kind` subscript casts and trapping `.as_str()`).

- **Safe typed accessors on `MojnView` / `MojnDoc`:** `kind()`, `is_missing()`, `is_null()`, `as_bool()` / `try_as_bool()`, `as_int64()` / `try_as_int64()`, `as_uint64()` / `try_as_uint64()`, `as_float64()` / `try_as_float64()`, `as_string()` / `try_as_string()`, `string_span()` / `try_as_str()` (safely returns `None`/`Err` on escaped strings rather than trapping), `as_array()` / `try_as_array()`, `as_object()` / `try_as_object()`, `take[T]()` / `try_take[T]()`.
- **Safe iteration:** `keys()`, `items()`, `items_span()`, and `MojnArray` element iteration.
- **RFC 6901 JSON Pointer:** `query_pointer(ptr)`, `try_query_pointer(ptr)`, and `query_pointer_as[T](ptr)` with strict RFC 6901 `~1` -> `/` and `~0` -> `~` ordering and strict array-index validation (`"0"` or `[1-9][0-9]*`).

### 3. Custom Codecs (`JsonBytes`, `JsonInlineStr[MAX_LEN]`, `JsonRaw`)

All three implement `mojn.JsonSerializable`, `mojn.JsonDeserializable`, `mojn.JsonSchemaOverride`, and `perno_web.spi.OpenApiSchema`:

| Type | Wire Representation | OpenAPI 3.1 Leaf Schema | Zero-Alloc Behavior |
| :--- | :--- | :--- | :--- |
| **`JsonBytes`** | RFC 4648 Base64 JSON string wrapping `perno.bytes.Bytes` | `{"type":"string","contentEncoding":"base64"}` | Stack-buffered zero-alloc Base64 encoding up to 384 raw bytes (512 Base64 chars); heap fallback for larger binary blobs; strict Base64 decode validation. |
| **`JsonInlineStr[MAX_LEN]`** | Fixed-capacity UTF-8 JSON string | `{"type":"string","maxLength":MAX_LEN}` | Zero-alloc decode directly into inline stack storage via `JsonDecoder.read_string_into`; rejects payloads exceeding `MAX_LEN` with `400 Bad Request`. |
| **`JsonRaw`** | Validated verbatim raw JSON (`Bytes`) | `{}` | Emits verbatim via `JsonSerializer.write_raw_json` without re-escaping; `JsonRaw.from_str(...)` validates syntax & depth before construction. |

### 4. OpenAPI 3.1 / JSON Schema Draft 2020-12 (`register_mojn_schema`)

`Mojn[T]`, `MojnPretty[T, indent]`, `MojnDoc`, `MojnNdjson[T]`, `MojnNdjsonReader[T]`, `MojnNdjsonStream`, `MojnNdjsonResponse`, and `MojnJwtClaims[T]` automatically participate in `perno_web.openapi.OpenApiBuilder.from_app(app, ...)`:

- Emits wire-accurate schemas via `mojn.write_json_schema[T]` directly into `BytesMut` (`_BytesMutSink`) and registers deduplicated components via `SchemaRegistry.register_raw_schema_str` with `ref_prefix = "#/components/schemas/<Key>/$defs/"` so recursive types and generic wrappers (`OneOf[...]`, `List[...]`) resolve cleanly.
- Honors `@__annotation(json_attr.*)` (`camel_case`, `rename`, `alias` -> `x-aliases`, `default`, `skip`, `deny_unknown_fields`, `flatten`), fieldless `enum`, tagged `union` (`oneOf` + `discriminator`), `OneOf[*Ts]`, and `JsonSchemaOverride` codecs with zero `mojn` dependency in core `perno_web`.

### 5. Streaming NDJSON (`MojnNdjson*`)

Shares `perno_web.spi.{NdjsonLineReader, is_ndjson_content_type, WebLimitsConfig.ndjson_*}` with core `perno_web.stream`:

- **`MojnNdjsonStream`** & **`MojnNdjsonReader[T]`**: lazy `FromRequest` streaming extractors decoding line-by-line via `mojn` (`Mode.strict`, `ParseLimits.web`, per-stream `fill_hash_seed(io)`, 1-based `ndjson line N:` diagnostics in `Rejection.detail`).
- **`MojnNdjson[T]`**: materialized `FromRequest` + `PooledIntoResponse` (`alloc_spy == 0` steady state) + `OpenApiSchema`/`OpenApiInput`/`OpenApiOutput`.
- **`MojnNdjsonSender[T]`** & **`MojnNdjsonResponse.{channel, spawn, spawn_ctx}`**: backpressured `BodyChannel` responders reclaiming `BytesMut` slabs (`alloc_spy == 0`) while following `Sse`'s rule against binding stack-pinned `TimeoutLayer` `StopToken`s into detached producer fibers (always use owned `{var ...}` captures in spawned producer closures).

### 6. Zero-Crypto-Duplication JWT Claims (`MojnJwtClaims[T]` & `decode_jwt_claims[T]`)

Delegates 100% of JWT cryptographic verification (`HS256`/`EdDSA`, `alg` allowlist, `exp`/`nbf`/`iat`, `iss`/`aud`, `kid` rotation) to `perno_web.auth.VerifiedJwt`, then decodes `verified.claims_bytes()` directly with `mojn.from_json[T, validate_utf8=True]`:

```mojo
from perno_web_mojn import MojnJwtClaims, OneOf, json_attr


@__annotation(json_attr.camel_case)
@fieldwise_init
struct OidcClaims(Movable):
    var sub: String
    var tenant_id: String
    var aud: OneOf[String, List[String]]


def _me(var auth: MojnJwtClaims[OidcClaims]) -> String:
    var c = auth^.into_claims()
    return String(c.sub, "@", c.tenant_id)
```

Invalid claim payloads raise `401 Unauthorized` (`WebErrorCode.INVALID_TOKEN`) with `WWW-Authenticate: Bearer`, and `MojnJwtClaims[T]` automatically registers Bearer security metadata on OpenAPI 3.1 operations.

---

## Security Limits, Determinism & Error Mapping

1. **Strict `WebLimitsConfig` Propagation:** `Mojn[T]` and `MojnDoc` enforce `is_json_content_type` (`application/json` or `+json`), `check_content_length_and_collect(..., parts.effective_json_limit())`, and `parts.limits.json_max_depth` via `ParseLimits.web(...)`. `MojnNdjson*` enforces `is_ndjson_content_type` (`application/x-ndjson`, `application/ndjson`, `application/jsonl`), `ndjson_max_line_bytes` **before `\n` arrives** (`413`), `ndjson_max_items` (`413`), and `ndjson_max_total_bytes` (`413`).
2. **Deterministic HashDoS Seeding (`LD-5`):** `fill_hash_seed(io)` reads 8 bytes from `io.io_fill_random(...)` (never OS wall-clock or ambient globals), providing real CSPRNG seeding in production and bit-identical repeatability under `SimProactor` DST.
3. **Deterministic HTTP Status Mapping (`map_json_error_to_rejection`):**

| Condition | `JsonErrorKind` | HTTP Status | `WebErrorCode` |
| :--- | :--- | :---: | :--- |
| Missing or non-JSON `Content-Type` | *(pre-check)* | `415 Unsupported Media Type` | `UNSUPPORTED_MEDIA_TYPE` |
| Missing required DTO field | `missing_field` | `422 Unprocessable Content` | `INVALID_JSON` |
| Payload / container limit exceeded | `limit_exceeded` | `413 Payload Too Large` | `PAYLOAD_TOO_LARGE` |
| Malformed JSON, bad UTF-8, depth limit, type mismatch, range overflow, unknown field (`deny_unknown_fields`), invalid Base64/pointer | `syntax`, `invalid_utf8`, `max_depth`, `type_mismatch`, `range_overflow`, `unknown_field`, etc. | `400 Bad Request` | `INVALID_JSON` |

4. **Static Safety Lint Guard (CI-Enforced):** `tests/test_perno_web_mojn.mojo` statically verifies that `perno_web_mojn/` never calls `mmap_file`, `parse_json_file`, `Mode.trusted`, trapping `Kind` casts, or `.as_str()`, and that core `perno_web/` never imports `mojn`.

---

## W3 JSON Round-Trip Benchmarks (`Mojo 1.3.0 (421b1046)`)

Measured on `2026-12-18` on an Apple M1 (`4` P-cores, macOS 27.2.1 ARM64, `Mojo 1.3.0 (421b1046)` `--Werror -O3`, `mojn@d14d7cd3`, `3s` warmup + `10s` window, `0` errors; `pixi run -e bench bench-w3`, `POST /api/v1/echo`):

| Framework | 1-Core RPS | 4-Core RPS | Open-Loop p50 / p99 / p99.9 (µs) |
| :--- | :---: | :---: | :---: |
| **`perno-web-mojn` (`Mojn[T]`)** | **223,782** | **207,379** | 221.2 / 393.2 / 426.0 |
| `perno-web` (`Json[T]`) | 219,070 | 206,769 | 221.2 / 393.2 / 409.6 |
| `perno-http` *(raw baseline)* | 251,917 | 208,994 | 221.2 / 376.8 / 409.6 |
| `actix` *(Rust `rustc 1.100.1`)* | 166,044 | 203,010 | 221.2 / 393.2 / 426.0 |
| `fiber` *(Go `1.27.5`)* | 146,692 | 195,164 | 229.4 / 376.8 / 409.6 |
| `axum` *(Rust `rustc 1.100.1`)* | 147,362 | 191,746 | 221.2 / 393.2 / 426.0 |
| `nethttp` *(Go `1.27.5`)* | 89,719 | 165,266 | 229.4 / 393.2 / 442.4 |
| `fastapi` *(`granian 2.8.10`)* | 4,385 | 12,680 | 48234.5 / 82778.0 / 82778.0 |

See **[`../bench/BENCHMARK_REPORT.md`](../bench/BENCHMARK_REPORT.md)** for full W1–W5 results and methodology.

---

## Runnable Example

Run the complete end-to-end companion example ([`examples/mojn_companion.mojo`](../examples/mojn_companion.mojo)):

```bash
pixi run -e mojn test-mojn-examples
```
