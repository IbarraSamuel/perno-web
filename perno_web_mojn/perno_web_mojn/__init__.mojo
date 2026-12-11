"""Optional `mojn` v0.3.1 companion package for `perno-web` (`perno_web_mojn`).

Provides:
- `Mojn[T]` and `MojnPretty[T]`: `FromRequest` + `IntoResponse` +
  `PooledIntoResponse` + `OpenApiSchema`/`OpenApiInput`/`OpenApiOutput`
  extractors/responses backed by `mojn`'s zero-tape SIMD parser/serializer,
  `mojn.write_json_schema[T]`, and `perno.bytes.BytesMut` (`ByteBufferSink`),
  hitting `alloc_spy == 0` in steady state with deterministic
  `io.io_fill_random(...)` HashDoS seeding.
- `MojnDoc`, `MojnView`, `MojnArray`, `MojnObject`: safe, non-trapping
  `Mode.strict` dynamic JSON document extractor & response with RFC 6901
  `query_pointer` and OpenAPI 3.1 `{}` open schema (strictly omitting all
  process-aborting casts).
- `MojnNdjsonStream`, `MojnNdjsonReader[T]`, `MojnNdjson[T]`,
  `MojnNdjsonSender[T]`, `MojnNdjsonResponse`: streaming NDJSON extractors and
  backpressured `BodyChannel` responders sharing `perno_web.spi.NdjsonLineReader`
  with pre-`\\n` `413` protection, per-stream HashDoS seeding, `TimeoutLayer`
  safety, and `alloc_spy == 0` steady state.
- `MojnJwtClaims[T]` & `decode_jwt_claims[T]`: zero-crypto-duplication JWT
  claims decoding over `perno_web.auth.VerifiedJwt.claims_bytes()`, supporting
  `@__annotation(json_attr.*)` and `OneOf[String, List[String]]` (`aud`).
- `JsonBytes`, `JsonInlineStr`, `JsonRaw`: custom `JsonSerializable` /
  `JsonDeserializable` / `JsonSchemaOverride` / `OpenApiSchema` codecs.
- Safe schema & codec re-exports (`DEFAULT_SCHEMA_MAX_DEPTH`, `CaseStyle`,
  `json_attr`, `OneOf`, `KindTag`, `ParseLimits`, `JsonError`, `JsonErrorKind`,
  `JsonSerializer`, `JsonSerializable`, `JsonDecoder`, `JsonDeserializable`,
  `JsonSchemaOverride`, `json_schema`, `write_json_schema`, `write_raw_to_sink`).
"""

from mojn import (
    DEFAULT_SCHEMA_MAX_DEPTH,
    CaseStyle,
    JsonDecoder,
    JsonDeserializable,
    JsonError,
    JsonErrorKind,
    JsonSchemaOverride,
    JsonSerializable,
    JsonSerializer,
    KindTag,
    OneOf,
    ParseLimits,
    Result,
    json_attr,
    json_schema,
    write_json_schema,
    write_raw_to_sink,
)

from .codecs import JsonBytes, JsonInlineStr, JsonRaw
from .doc import (
    MojnArray,
    MojnDoc,
    MojnItemIter,
    MojnKeyIter,
    MojnObject,
    MojnSpanItemIter,
    MojnValueIter,
    MojnView,
)
from .error import fill_hash_seed, map_json_error_to_rejection
from .extractor import Mojn, MojnPretty
from .jwt import MojnJwtClaims, decode_jwt_claims
from .ndjson import (
    MojnNdjson,
    MojnNdjsonReader,
    MojnNdjsonResponse,
    MojnNdjsonSender,
    MojnNdjsonStream,
)
from .schema import register_mojn_schema
from .sink import (
    write_mojn_pretty_to_bytes_mut,
    write_mojn_schema_to_bytes_mut,
    write_mojn_to_bytes_mut,
)
