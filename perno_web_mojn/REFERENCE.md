# `perno_web_mojn` Technical Reference

Detailed API surface, `WebLimitsConfig` propagation, HTTP error mappings, and static safety guardrails moved out of [`README.md`](README.md).

Tracks `mojn` (`>=0.3.1,<0.4`) on exact Mojo `==1.3.0`. Core `perno-web` stays CI-gated to remain **100% `mojn`-free** (both default `pixi-build-mojo` installs and `.conda` `info/index.json` verify zero `mojn` leakage).

## API Overview

| Surface | Key Types | Highlights |
| :--- | :--- | :--- |
| **Typed JSON** | `Mojn[T]`, `MojnPretty[T, indent]` | `FromRequest` + `PooledIntoResponse` (`alloc_spy == 0` via `ResponseScratchPool`), `json_attr.*` (`camel_case`, `alias(...)`, `default(...)`, `skip_if_none`, `flatten`, `deny_unknown_fields`, ...), tagged `union`, `OneOf[...]` |
| **Dynamic JSON** | `MojnDoc`, `MojnView`, `MojnArray`, `MojnObject` | Always `Mode.strict` + `ParseLimits.web`; omits all trapping casts; RFC 6901 `query_pointer` / `try_query_pointer` / `query_pointer_as[T]` |
| **Custom Codecs** | `JsonBytes`, `JsonInlineStr[MAX_LEN]`, `JsonRaw` | Base64 `Bytes`, inline zero-alloc fixed strings, validated verbatim JSON; all implement `JsonSchemaOverride` & `OpenApiSchema` |
| **OpenAPI 3.1** | `register_mojn_schema` | Automatic `OpenApiBuilder.from_app` integration via `mojn.write_json_schema[T]` + `SchemaRegistry.register_raw_schema_str` |
| **Streaming NDJSON** | `MojnNdjson[T]`, `MojnNdjsonReader[T]`, `MojnNdjsonStream`, `MojnNdjsonSender[T]`, `MojnNdjsonResponse` | Shares `perno_web.spi.NdjsonLineReader` (pre-`\n` `413` caps, `TimeoutLayer`-safe `BodyChannel`, `alloc_spy == 0`) |
| **JWT Claims** | `MojnJwtClaims[T]`, `decode_jwt_claims[T]` | Delegates crypto/time validation to `perno_web.auth.VerifiedJwt`, decodes claims with `mojn` (`aud: OneOf[String, List[String]]`) |

## Security & Error Mapping

- **Limits & HashDoS seeding:** Propagates `WebLimitsConfig` (`effective_json_limit()`, `json_max_depth`, `ndjson_*`) into `ParseLimits.web` and seeds HashDoS protection deterministically via `io.io_fill_random(...)` (`fill_hash_seed`).
- **Deterministic HTTP status mapping (`map_json_error_to_rejection`):**
  - Non-JSON `Content-Type` -> `415 Unsupported Media Type`
  - `missing_field` -> `422 Unprocessable Entity`
  - `limit_exceeded` -> `413 Payload Too Large`
  - Malformed JSON / UTF-8 / depth / type / unknown field -> `400 Bad Request`
- **CI static safety lint guard:** Bans `mmap_file`, `parse_json_file`, `JsonFile`, `MappedFile`, `Mode.trusted`, trapping casts (`Json[Kind.`, `[Kind.`, `.as_str(`, `def as_str(`), `_dynamic_shuffle`, and `_libc_errno` inside `perno_web_mojn/perno_web_mojn/` (see [docs/security.md](../docs/security.md#5-optional-perno_web_mojn-safety-guarantees)).

## See Also

- [`perno_web_mojn` README](README.md) · [Agent Guide](AGENTS.md) · [Compatibility](../docs/compatibility.md) · [Benchmarks](../docs/benchmarks.md) · [Contributing](../CONTRIBUTING.md)
