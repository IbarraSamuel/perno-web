# AGENTS.md — `perno_web_mojn`

Concise guide for AI coding agents using or editing `perno_web_mojn/`. See [`../AGENTS.md`](../AGENTS.md) for core `perno-web` conventions and CI invariants.

## Purpose & Packaging

Opt-in companion package bridging `perno-web` with `mojn` (`>=1.3.0,<1.4`) on exact Mojo `==1.3.0`. Strictly isolated in `[feature.mojn]` so core `perno-web` stays 100% `mojn`-free.

```toml
[workspace]
channels = ["https://prefix.dev/max", "https://prefix.dev/mojo-forge", "https://prefix.dev/conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]

[dependencies]
mojo = "==1.3.0"
perno-web-mojn = ">=1.3.3,<1.4"
```

## Public Imports (`perno_web_mojn`)

- **Typed JSON:** `Mojn[T]`, `MojnPretty[T, indent]`.
- **Dynamic JSON (non-trapping):** `MojnDoc`, `MojnView`, `MojnArray`, `MojnObject`, `MojnItemIter`, `MojnKeyIter`, `MojnSpanItemIter`, `MojnValueIter` (use `try_query_pointer` / `query_pointer` / `query_pointer_as[T]`).
- **Custom codecs:** `JsonBytes`, `JsonInlineStr[MAX_LEN]`, `JsonRaw`.
- **OpenAPI 3.1:** `register_mojn_schema`.
- **Streaming NDJSON:** `MojnNdjson[T]`, `MojnNdjsonReader[T]`, `MojnNdjsonStream`, `MojnNdjsonSender[T]`, `MojnNdjsonResponse`.
- **JWT claims:** `MojnJwtClaims[T]`, `decode_jwt_claims[T]` (delegates crypto validation to `perno_web.auth.VerifiedJwt`).
- **Safe re-exports & helpers:** `json_attr`, `OneOf`, `KindTag`, `CaseStyle`, `ParseLimits`, `JsonError`, `JsonErrorKind`, `JsonSerializable`, `JsonDeserializable`, `JsonSchemaOverride`, `json_schema`, `write_json_schema`, `fill_hash_seed`, `map_json_error_to_rejection`.

## Static Safety Lint Guard (CI-Enforced!)

`tests/test_perno_web_mojn.mojo` scans all `.mojo` files under `perno_web_mojn/perno_web_mojn/` and **fails CI** if any of these forbidden substrings appear:
- `mmap_file`, `parse_json_file`, `JsonFile`, `MappedFile`
- `Json[Kind.`, `[Kind.`, `.as_str(`, `def as_str(`
- `Mode.trusted`, `_dynamic_shuffle`, `_libc_errno`

Always parse with `Mode.strict` + `ParseLimits.web` + `fill_hash_seed(io)`, and return `Optional`/`Result` instead of trapping casts.

## Other Rules & Verification Commands (from repo root)

- **Never leak `mojn` into core `perno_web/`** or default `pixi.toml` dependencies.
- **Doc tests:** `pixi run -e mojn test-mojn-docs` compiles `perno_web_mojn/README.md` with `-I . -I perno_web_mojn` (`compiled >= 1`).

```bash
pixi run -e mojn test-mojn             # Unit, DST, lint guard & alloc_spy == 0
pixi run -e mojn test-mojn-docs        # Compile perno_web_mojn/README.md (--Werror)
pixi run -e mojn test-mojn-examples    # Run & compile examples/mojn_companion.mojo
pixi run -e mojn test-mojoc-mojn       # Isolated .mojoc consumer check
pixi run -e mojn test-mojn-asan        # ASan + LSan
pixi run -e mojn test-mojn-tsan        # TSan multi-shard
```

Reference: [`REFERENCE.md`](REFERENCE.md) · Example: [`../examples/mojn_companion.mojo`](../examples/mojn_companion.mojo).
