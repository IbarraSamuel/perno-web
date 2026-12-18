# `perno_web_mojn` — Optional `mojn` v0.3.1 Companion for Perno-Web

`perno_web_mojn` (`perno-web-mojn`, **`0.2.0`**) is the opt-in sibling package bridging [**Perno-Web**](../README.md) with [**`mojn`**](https://github.com/IbarraSamuel/mojn) (`>=0.3.1,<0.4`) on exact Mojo **`==1.3.0`**.

> **Related Guides:** [Root README](../README.md) · [Compatibility](../docs/compatibility.md) · [Security](../docs/security.md) · [Benchmarks](../docs/benchmarks.md) · [Contributing](../CONTRIBUTING.md) · [Runnable Example](../examples/mojn_companion.mojo)

## Why Core `perno-web` Stays `mojn`-Free

Core `perno-web` ships its own zero-dependency `Json[T]` engine and is CI-gated to remain **100% `mojn`-free** (both default `pixi-build-mojo` installs and `.conda` `info/index.json` verify zero `mojn` leakage). Opt into `perno_web_mojn` when you want:

- Schema attributes (`@__annotation(json_attr.camel_case, json_attr.alias(...), json_attr.default(...), json_attr.skip_if_none, json_attr.flatten, json_attr.deny_unknown_fields, ...)`).
- Tagged `union` and `OneOf[...]` sum types plus wire-accurate OpenAPI 3.1 / JSON Schema Draft 2020-12 emission.
- Safe, non-trapping dynamic JSON documents (`MojnDoc` / `MojnView`) with RFC 6901 `query_pointer`.
- Streaming `MojnNdjson*`, zero-crypto-duplication `MojnJwtClaims[T]`, and custom codecs (`JsonBytes`, `JsonInlineStr`, `JsonRaw`).

## Installation

Add `perno-web-mojn` to your `pixi.toml` (pulls `perno-web` and `mojn` automatically):

```toml
[workspace]
name = "my-mojn-web-app"
version = "0.1.0"
channels = ["https://conda.modular.com/max/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0"
perno-web-mojn = { git = "https://github.com/IbarraSamuel/perno-web", tag = "v1.3.0", subdirectory = "perno_web_mojn" }
```

## Quickstart

```mojo
from std.testing import assert_equal

from perno_web import App, StatusCode
from perno_web.spi import TestClient
from perno_web_mojn import Mojn, MojnDoc, json_attr


@__annotation(json_attr.camel_case, json_attr.deny_unknown_fields)
@fieldwise_init
struct UserDto(Copyable, Deinitable, Movable):
    @__annotation(json_attr.alias("uid"))
    var user_id: Int
    var display_name: String


def echo_user(var body: Mojn[UserDto]) -> Mojn[UserDto]:
    return Mojn(body^.into_value())


def extract_label(var doc: MojnDoc) -> String:
    var res = doc.try_query_pointer("/items/0/label")
    if res.is_err():
        res^.forget()
        return "missing"
    var view = res^.unsafe_take_value()
    return view.as_string().or_else("non-string")


def main() raises:
    var app = App()
    app.post("/users", echo_user)
    app.post("/label", extract_label)

    var client = TestClient.from_app(app^)
    var r1 = client.post_json_raw("/users", '{"uid":7,"displayName":"Ada"}')
    assert_equal(r1.status, StatusCode.OK)
    assert_equal(r1.text(), '{"userId":7,"displayName":"Ada"}')

    var r2 = client.post_json_raw("/label", '{"items":[{"label":"ok"}]}')
    assert_equal(r2.status, StatusCode.OK)
    assert_equal(r2.text(), "ok")
```

## API Overview

| Surface | Key Types | Highlights |
| :--- | :--- | :--- |
| **Typed JSON** | `Mojn[T]`, `MojnPretty[T, indent]` | `FromRequest` + `PooledIntoResponse` (`alloc_spy == 0` via `ResponseScratchPool`), `json_attr.*`, tagged `union`, `OneOf[...]` |
| **Dynamic JSON** | `MojnDoc`, `MojnView`, `MojnArray`, `MojnObject` | Always `Mode.strict` + `ParseLimits.web`; omits all trapping casts; RFC 6901 `query_pointer` / `try_query_pointer` / `query_pointer_as[T]` |
| **Custom Codecs** | `JsonBytes`, `JsonInlineStr[MAX_LEN]`, `JsonRaw` | Base64 `Bytes`, inline zero-alloc fixed strings, validated verbatim JSON; all implement `JsonSchemaOverride` & `OpenApiSchema` |
| **OpenAPI 3.1** | `register_mojn_schema` | Automatic `OpenApiBuilder.from_app` integration via `mojn.write_json_schema[T]` + `SchemaRegistry.register_raw_schema_str` |
| **Streaming NDJSON** | `MojnNdjson[T]`, `MojnNdjsonReader[T]`, `MojnNdjsonStream`, `MojnNdjsonSender[T]`, `MojnNdjsonResponse` | Shares `perno_web.spi.NdjsonLineReader` (pre-`\n` `413` caps, `TimeoutLayer`-safe `BodyChannel`, `alloc_spy == 0`) |
| **JWT Claims** | `MojnJwtClaims[T]`, `decode_jwt_claims[T]` | Delegates crypto/time validation to `perno_web.auth.VerifiedJwt`, decodes claims with `mojn` (`aud: OneOf[String, List[String]]`) |

## Security & Error Mapping

- Propagates `WebLimitsConfig` (`effective_json_limit()`, `json_max_depth`, `ndjson_*`) into `ParseLimits.web` and seeds HashDoS protection deterministically via `io.io_fill_random(...)` (`fill_hash_seed`).
- Maps errors deterministically (`map_json_error_to_rejection`): non-JSON `Content-Type` -> `415`, `missing_field` -> `422`, `limit_exceeded` -> `413`, malformed JSON / UTF-8 / depth / type / unknown field -> `400`.
- CI lint guards ban `mmap_file`, `parse_json_file`, `Mode.trusted`, and trapping casts in `perno_web_mojn/` (see [docs/security.md](../docs/security.md#5-optional-perno_web_mojn-safety-guarantees)).

## Local Verification & Example

```bash
pixi run -e mojn test-mojn           # Unit, DST, lint guard & alloc_spy == 0
pixi run -e mojn test-mojn-docs      # Compile fenced snippets in this README
pixi run -e mojn test-mojn-examples  # Run & compile examples/mojn_companion.mojo
```

See [CONTRIBUTING.md](../CONTRIBUTING.md) for the full `-e mojn` sanitizer and packaging tasks, and [docs/benchmarks.md](../docs/benchmarks.md) for W3 `Mojn[T]` vs. `Json[T]` numbers.
