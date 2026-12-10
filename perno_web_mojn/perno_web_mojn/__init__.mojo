"""Optional `mojn` v0.3 companion package for `perno-web` (`perno_web_mojn`).

Provides:
- `Mojn[T]` and `MojnPretty[T]`: `FromRequest` + `IntoResponse` +
  `PooledIntoResponse` extractors/responses backed by `mojn`'s zero-tape SIMD
  parser/serializer and `perno.bytes.BytesMut` (`ByteBufferSink`), hitting
  `alloc_spy == 0` in steady state with deterministic `io.io_fill_random(...)`
  HashDoS seeding.
- `MojnDoc`, `MojnView`, `MojnArray`, `MojnObject`: safe, non-trapping
  `Mode.strict` dynamic JSON document extractor & response with RFC 6901
  `query_pointer` (strictly omitting all process-aborting casts).
- `JsonBytes`, `JsonInlineStr`, `JsonRaw`: custom `JsonSerializable` /
  `JsonDeserializable` codecs demonstrating zero-alloc `read_string_into` and
  verbatim `write_raw_json`.
- Safe schema & codec re-exports (`CaseStyle`, `json_attr`, `OneOf`, `KindTag`,
  `ParseLimits`, `JsonError`, `JsonErrorKind`, `JsonSerializer`,
  `JsonSerializable`, `JsonDecoder`, `JsonDeserializable`).
"""

from mojn import (
    CaseStyle,
    JsonDecoder,
    JsonDeserializable,
    JsonError,
    JsonErrorKind,
    JsonSerializable,
    JsonSerializer,
    KindTag,
    OneOf,
    ParseLimits,
    Result,
    json_attr,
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
from .sink import write_mojn_pretty_to_bytes_mut, write_mojn_to_bytes_mut
