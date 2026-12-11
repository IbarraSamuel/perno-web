"""Custom `mojn` codec helpers (`JsonBytes`, `JsonInlineStr`, `JsonRaw`) using `JsonSerializable`/`JsonDeserializable`."""

from std.collections import Array, Span
from std.memory import Pointer, unsafe_memcpy

from mojn import (
    ByteBufferSink,
    JsonDecoder,
    JsonDeserializable,
    JsonError,
    JsonErrorKind,
    JsonSchemaOverride,
    JsonSerializable,
    JsonSerializer,
    KindTag,
    Mode,
    ParseLimits,
    parse_json,
    write_json_to_sink,
    write_raw_to_sink,
)
from perno.bytes import Bytes, BytesMut
from perno.spi import Send
from perno_web.spi import (
    OpenApiSchema,
    SchemaRegistry,
    base64_decode,
    base64_encode,
)

from .sink import _BytesMutSink, write_mojn_to_bytes_mut

comptime _B64_ALPHA: StaticString = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)
comptime _B64_STACK_CAP: Int = 512
comptime _B64_STACK_MAX_RAW: Int = 384
comptime _MAX_RAW_JSON_DEPTH: Int = 64


@inline(.always)
def _encode_b64_into_stack(
    data: Span[UInt8, _], mut dst: Array[UInt8, _B64_STACK_CAP]
) -> Int:
    """Zero-alloc RFC 4648 Base64 encoding for `len(data) <= 384`."""
    var n = len(data)
    var alpha = _B64_ALPHA.as_bytes()
    var i = 0
    var o = 0
    while i + 3 <= n:
        var triple = (
            (UInt32(data[i]) << 16)
            | (UInt32(data[i + 1]) << 8)
            | UInt32(data[i + 2])
        )
        dst[o] = alpha[Int((triple >> 18) & 0x3F)]
        dst[o + 1] = alpha[Int((triple >> 12) & 0x3F)]
        dst[o + 2] = alpha[Int((triple >> 6) & 0x3F)]
        dst[o + 3] = alpha[Int(triple & 0x3F)]
        i += 3
        o += 4
    var rem = n - i
    if rem == 1:
        var triple = UInt32(data[i]) << 16
        dst[o] = alpha[Int((triple >> 18) & 0x3F)]
        dst[o + 1] = alpha[Int((triple >> 12) & 0x3F)]
        dst[o + 2] = UInt8(ord("="))
        dst[o + 3] = UInt8(ord("="))
        o += 4
    elif rem == 2:
        var triple = (UInt32(data[i]) << 16) | (UInt32(data[i + 1]) << 8)
        dst[o] = alpha[Int((triple >> 18) & 0x3F)]
        dst[o + 1] = alpha[Int((triple >> 12) & 0x3F)]
        dst[o + 2] = alpha[Int((triple >> 6) & 0x3F)]
        dst[o + 3] = UInt8(ord("="))
        o += 4
    return o


def _decode_b64_to_bytes(b64: Span[UInt8, _]) raises JsonError -> Bytes:
    if len(b64) == 0:
        return Bytes()
    try:
        var decoded = base64_decode(b64)
        return Bytes.copy_from(Span(decoded))
    except err:
        raise JsonError.syntax(
            String(t"Invalid Base64 JSON string: {err.message}")
        )


# ===-----------------------------------------------------------------------===#
# JsonBytes (perno.bytes.Bytes <-> RFC 4648 Base64 JSON String)
# ===-----------------------------------------------------------------------===#


struct JsonBytes(
    Copyable,
    Defaultable,
    Deinitable,
    Equatable,
    JsonDeserializable,
    JsonSchemaOverride,
    JsonSerializable,
    Movable,
    OpenApiSchema,
    Send,
    Sized,
):
    """`perno.bytes.Bytes` newtype serialized as a standard RFC 4648 Base64 JSON string.

    Uses stack-buffered zero-alloc Base64 encoding for payloads up to 384 raw
    bytes (512 Base64 characters), falling back cleanly to heap encoding for
    larger binary payloads, and decodes arbitrary lengths via
    `JsonDecoder.read_string()` + strict RFC 4648 validation.
    """

    var data: Bytes

    @inline(.always)
    def __init__(out self):
        self.data = Bytes()

    @inline(.always)
    def __init__(out self, var data: Bytes):
        self.data = data^

    @inline(.always)
    def __init__(out self, *, copy: Self):
        self.data = copy.data.copy()

    @staticmethod
    @inline(.always)
    def from_static(s: StaticString) -> Self:
        return Self(Bytes.from_static(s))

    @staticmethod
    @inline(.always)
    def copy_from(sp: Span[UInt8, _]) -> Self:
        return Self(Bytes.copy_from(sp))

    @inline(.always)
    def as_span(self) -> Span[UInt8, origin_of(self.data)]:
        return self.data.as_span()

    @inline(.always)
    def into_bytes(deinit self) -> Bytes:
        return self.data^

    @inline(.always)
    def __len__(self) -> Int:
        return len(self.data)

    @inline(.always)
    def __eq__(self, other: Self) -> Bool:
        return self.data == other.data

    def write_json(self, mut out: Some[JsonSerializer]):
        var sp = self.data.as_span()
        var n = len(sp)
        if n == 0:
            out.write_str("")
            return
        if n <= _B64_STACK_MAX_RAW:
            var stack_buf = Array[UInt8, _B64_STACK_CAP](uninitialized=True)
            var written = _encode_b64_into_stack(sp, stack_buf)
            out.write_str(
                StringSpan(
                    unsafe_from_utf8=Span(stack_buf).unsafe_subspan(
                        offset=0, length=written
                    )
                )
            )
            return
        var encoded = base64_encode(sp)
        out.write_str(StringSpan(encoded))

    @staticmethod
    def from_json_decoder(mut dec: Some[JsonDecoder]) raises JsonError -> Self:
        var s = dec.read_string()
        var decoded = _decode_b64_to_bytes(s.as_bytes())
        return Self(decoded^)

    @staticmethod
    def write_json_schema[S: ByteBufferSink](mut sink: S) raises JsonError:
        write_raw_to_sink(sink, '{"type":"string","contentEncoding":"base64"}')

    @staticmethod
    def openapi_schema(mut reg: SchemaRegistry) -> String:
        _ = reg
        return String('{"type":"string","contentEncoding":"base64"}')


# ===-----------------------------------------------------------------------===#
# JsonInlineStr[MAX_LEN] (100% Zero-Alloc Bounded UTF-8 String Codec)
# ===-----------------------------------------------------------------------===#


struct JsonInlineStr[MAX_LEN: Int = 64](
    Copyable,
    Defaultable,
    Deinitable,
    Equatable,
    JsonDeserializable,
    JsonSchemaOverride,
    JsonSerializable,
    Movable,
    OpenApiSchema,
    Send,
    Sized,
    Writable,
):
    """Fixed-capacity stack-inline UTF-8 string decoded directly via `JsonDecoder.read_string_into`.

    Ideal for UUIDs, trace IDs, API keys, and bounded identifiers where even
    strings exceeding `String` SSO (>23 bytes) must deserialize and serialize
    with `alloc_spy == 0`. Rejects decoded UTF-8 strings longer than `MAX_LEN`
    with `JsonErrorKind.range_overflow` (`400 Bad Request`).
    """

    var _buf: Array[UInt8, Self.MAX_LEN]
    var _len: Int

    @inline(.always)
    def __init__(out self):
        comptime assert Self.MAX_LEN > 0, "JsonInlineStr MAX_LEN must be > 0"
        self._buf = Array[UInt8, Self.MAX_LEN](fill=UInt8(0))
        self._len = 0

    @inline(.always)
    def __init__(out self, *, copy: Self):
        self._buf = copy._buf.copy()
        self._len = copy._len

    @staticmethod
    def from_str(s: StringSpan) raises JsonError -> Self:
        var b = s.as_bytes()
        var n = len(b)
        if n > Self.MAX_LEN:
            raise JsonError.range_overflow(
                t"String length {n} exceeds JsonInlineStr capacity"
                t" {Self.MAX_LEN}."
            )
        var out = Self()
        if n > 0:
            unsafe_memcpy(
                dest=out._buf.unsafe_ptr(), src=b.unsafe_ptr(), count=n
            )
        out._len = n
        return out^

    @inline(.always)
    def __len__(self) -> Int:
        return self._len

    @inline(.always)
    def string_span(ref self) -> StringSpan[ImmOrigin(origin_of(self))]:
        """Borrows the validated UTF-8 bytes inline with zero allocations."""
        return StringSpan[ImmOrigin(origin_of(self))](
            unsafe_from_utf8=Span[UInt8, ImmOrigin(origin_of(self))](
                unsafe_ptr=self._buf.unsafe_ptr()
                .unsafe_mut_cast[False]()
                .unsafe_origin_cast[ImmOrigin(origin_of(self))](),
                length=self._len,
            )
        )

    @inline(.always)
    def __eq__(self, other: Self) -> Bool:
        return self.string_span() == other.string_span()

    @inline(.always)
    def __eq__(self, other: StringSpan) -> Bool:
        return self.string_span() == other

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.string_span())

    def write_json(self, mut out: Some[JsonSerializer]):
        out.write_str(self.string_span())

    @staticmethod
    def from_json_decoder(mut dec: Some[JsonDecoder]) raises JsonError -> Self:
        var out = Self()
        var written = dec.read_string_into(Span(out._buf))
        out._len = written
        return out^

    @staticmethod
    def write_json_schema[S: ByteBufferSink](mut sink: S) raises JsonError:
        write_raw_to_sink(sink, '{"type":"string","maxLength":')
        write_json_to_sink(Self.MAX_LEN, sink)
        write_raw_to_sink(sink, "}")

    @staticmethod
    def openapi_schema(mut reg: SchemaRegistry) -> String:
        _ = reg
        return String('{"type":"string","maxLength":', Self.MAX_LEN, "}")


# ===-----------------------------------------------------------------------===#
# JsonRaw (Pre-Validated RFC 8259 Raw JSON Bytes Passthrough)
# ===-----------------------------------------------------------------------===#


def _capture_decoder_to_bytes_mut(
    mut dec: Some[JsonDecoder], mut out: BytesMut, depth: Int
) raises JsonError:
    if depth > _MAX_RAW_JSON_DEPTH:
        raise JsonError.max_depth(
            t"JsonRaw exceeded maximum nesting depth of {_MAX_RAW_JSON_DEPTH}."
        )
    var k = dec.peek_kind()
    match k:
        case .null:
            dec.read_null()
            out.extend("null".as_bytes())
        case .boolean:
            var b = dec.read_bool()
            out.extend("true".as_bytes() if b else "false".as_bytes())
        case .integer:
            try:
                var iv = dec.read_int64()
                write_mojn_to_bytes_mut(iv, out)
            except err:
                if err.kind != JsonErrorKind.range_overflow:
                    raise err^
                var uv = dec.read_uint64()
                write_mojn_to_bytes_mut(uv, out)
        case .float:
            var fv = dec.read_float64()
            write_mojn_to_bytes_mut(fv, out)
        case .string:
            var s = dec.read_string()
            write_mojn_to_bytes_mut(s, out)
        case .array:
            out.push(UInt8(ord("[")))
            if dec.enter_array():
                var first = True
                while True:
                    if not first:
                        out.push(UInt8(ord(",")))
                    first = False
                    _capture_decoder_to_bytes_mut(dec, out, depth + 1)
                    if not dec.next_array_element():
                        break
            out.push(UInt8(ord("]")))
        case .object:
            out.push(UInt8(ord("{")))
            if dec.enter_object():
                var first = True
                while True:
                    if not first:
                        out.push(UInt8(ord(",")))
                    first = False
                    var key = dec.read_key()
                    write_mojn_to_bytes_mut(key, out)
                    out.push(UInt8(ord(":")))
                    _capture_decoder_to_bytes_mut(dec, out, depth + 1)
                    if not dec.next_object_field():
                        break
            out.push(UInt8(ord("}")))
        case _:
            raise JsonError.syntax(
                "Unexpected JSON token while decoding JsonRaw."
            )


struct JsonRaw(
    Copyable,
    Defaultable,
    Deinitable,
    Equatable,
    JsonDeserializable,
    JsonSchemaOverride,
    JsonSerializable,
    Movable,
    OpenApiSchema,
    Send,
    Sized,
):
    """Pre-validated RFC 8259 raw JSON payload embedded verbatim via `write_raw_json`.

    - Serialization emits `self.raw` directly with zero re-parsing or re-escaping
      (`alloc_spy == 0`).
    - Deserialization captures any JSON value from `JsonDecoder` into compact
      canonical `Bytes` (bounded to depth 64).
    """

    var raw: Bytes

    @inline(.always)
    def __init__(out self):
        self.raw = Bytes.from_static("null")

    @doc_hidden
    @inline(.always)
    def __init__(out self, *, var unsafe_validated: Bytes):
        self.raw = unsafe_validated^

    @inline(.always)
    def __init__(out self, *, copy: Self):
        self.raw = copy.raw.copy()

    @staticmethod
    def from_bytes(
        var data: Bytes,
        *,
        limits: ParseLimits = ParseLimits.web(),
    ) raises JsonError -> Self:
        """Validates `data` as strict RFC 8259 JSON and wraps it without re-encoding.
        """
        if len(data) == 0:
            raise JsonError.syntax("Empty JsonRaw payload.")
        var doc = parse_json[Mode.strict, index_keys=False](
            data.as_span(), limits=limits
        )
        _ = doc^
        return Self(unsafe_validated=data^)

    @staticmethod
    def from_str(
        s: StringSpan,
        *,
        limits: ParseLimits = ParseLimits.web(),
    ) raises JsonError -> Self:
        return Self.from_bytes(Bytes.copy_from(s.as_bytes()), limits=limits)

    @inline(.always)
    def as_span(self) -> Span[UInt8, origin_of(self.raw)]:
        return self.raw.as_span()

    @inline(.always)
    def into_bytes(deinit self) -> Bytes:
        return self.raw^

    @inline(.always)
    def __len__(self) -> Int:
        return len(self.raw)

    @inline(.always)
    def __eq__(self, other: Self) -> Bool:
        return self.raw == other.raw

    def write_json(self, mut out: Some[JsonSerializer]):
        out.write_raw_json(StringSpan(unsafe_from_utf8=self.raw.as_span()))

    @staticmethod
    def from_json_decoder(mut dec: Some[JsonDecoder]) raises JsonError -> Self:
        var k = dec.peek_kind()
        if k == KindTag.null:
            dec.read_null()
            return Self(unsafe_validated=Bytes.from_static("null"))
        if k == KindTag.boolean:
            var b = dec.read_bool()
            var lit: StaticString = "true" if b else "false"
            return Self(unsafe_validated=Bytes.from_static(lit))
        var buf = BytesMut(capacity=128)
        _capture_decoder_to_bytes_mut(dec, buf, 0)
        return Self(unsafe_validated=buf^.freeze())

    @staticmethod
    def write_json_schema[S: ByteBufferSink](mut sink: S) raises JsonError:
        write_raw_to_sink(sink, "{}")

    @staticmethod
    def openapi_schema(mut reg: SchemaRegistry) -> String:
        _ = reg
        return String("{}")
