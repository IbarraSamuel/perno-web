# `perno_web_mojn`

**Optional [`mojn`](https://github.com/IbarraSamuel/mojn) JSON integration for [Perno-Web](../README.md).**

Core `perno-web` ships its own lightweight JSON engine with no `mojn` dependency. Opt into `perno_web_mojn` when you want richer JSON features without adding weight to core apps.

## Why Use `perno_web_mojn`

- **Schema annotations:** Rename fields, alias keys, set defaults, skip `None`, flatten nested structs, and reject unknown fields with `@__annotation(json_attr.*)`.
- **Tagged unions & OpenAPI 3.1:** Serialize sum types cleanly and emit matching JSON Schema / OpenAPI 3.1 definitions automatically.
- **Safe dynamic JSON:** Inspect untrusted JSON documents using RFC 6901 pointers without crashing on missing keys or wrong types.
- **Streaming & JWT helpers:** Stream NDJSON payloads, decode JWT claims directly into `mojn`-annotated structs, and use built-in Base64, inline-string, and raw JSON codecs.

## Installation

Add `perno-web-mojn` to your `pixi.toml` (Pixi installs `perno-web` and `mojn` automatically):

```toml
[workspace]
name = "my-mojn-web-app"
version = "0.1.0"
channels = ["https://conda.modular.com/max/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0"
perno-web-mojn = { git = "https://github.com/IbarraSamuel/perno-web", tag = "v1.3.3", subdirectory = "perno_web_mojn" }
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

## Verification

```bash
pixi run -e mojn test-mojn
pixi run -e mojn test-mojn-docs
pixi run -e mojn test-mojn-examples
```

## Learn More

- [Technical Reference (`REFERENCE.md`)](REFERENCE.md) — Full API table, security limits, error-status mapping, and lint rules.
- [Agent Guide (`AGENTS.md`)](AGENTS.md) — Quick reference for AI coding agents working with `perno_web_mojn`.
- [Runnable Example](../examples/mojn_companion.mojo) · [Security Details](../docs/security.md#5-optional-perno_web_mojn-safety-guarantees) · [Benchmarks](../docs/benchmarks.md) · [Perno-Web README](../README.md) · [Contributing](../CONTRIBUTING.md)
