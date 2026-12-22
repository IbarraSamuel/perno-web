"""Safe, non-trapping dynamic JSON document wrapper (`MojnDoc`, `MojnView`, `MojnArray`, `MojnObject`).

Always parses in `Mode.strict` with `ParseLimits.web(...)` and `Io`-seeded
HashDoS protection (`fill_hash_seed`). Strictly omits all process-aborting
unchecked casts (`Kind` subscript casts and legacy eager unchecked string
casts), exposing only non-trapping `as_*`, `try_as_*`, `string_span`,
`try_as_str`, `take[T]`, `try_take[T]`, and RFC 6901 `query_pointer`.
"""

from std.collections import ImmSpan, Span
from std.memory import Pointer

from mojn import (
    ByteBufferSink,
    Json,
    JsonDocument,
    JsonError,
    JsonItemIter,
    JsonIter,
    JsonKeyIter,
    JsonSpanItemIter,
    KindTag,
    Mode,
    ParseLimits,
    Result,
    parse_json,
)
from perno.bytes import Bytes, BytesMut
from perno.spi import Io
from perno_http import Body, HeaderId, HeaderMap, Response, StatusCode
from perno_web import (
    FromRequest,
    IntoResponse,
    Rejection,
    RequestParts,
    WebErrorCode,
)
from perno_web.spi import (
    OpenApiInput,
    OpenApiOutput,
    OpenApiSchema,
    PooledIntoResponse,
    ResponseScratchPool,
    RouteSchema,
    SchemaRegistry,
    check_content_length_and_collect,
    is_json_content_type,
)

from .error import fill_hash_seed, map_json_error_to_rejection
from .sink import _BytesMutSink


# ===-----------------------------------------------------------------------===#
# RFC 6901 JSON Pointer Resolution Over Safe Mode.strict Tape Views
# ===-----------------------------------------------------------------------===#


def _parse_rfc6901_array_index(tok: Span[UInt8, _]) -> Optional[Int]:
    """Parses a strict RFC 6901 array index (`"0"` or `[1-9][0-9]*`)."""
    var n = len(tok)
    if n == 0:
        return None
    if n == 1 and tok[0] == UInt8(ord("0")):
        return Optional(0)
    if tok[0] < UInt8(ord("1")) or tok[0] > UInt8(ord("9")):
        return None
    var acc = 0
    for i in range(n):
        var b = tok[i]
        if b < UInt8(ord("0")) or b > UInt8(ord("9")):
            return None
        var d = Int(b - UInt8(ord("0")))
        if acc > (Int.max - d) // 10:
            return None
        acc = acc * 10 + d
    return Optional(acc)


def _unescape_rfc6901_token(raw: Span[UInt8, _]) raises JsonError -> String:
    """Decodes RFC 6901 `~1` -> `/` and `~0` -> `~`, rejecting invalid `~` escapes.
    """
    var n = len(raw)
    var out = String(capacity_bytes=n)
    var i = 0
    while i < n:
        var b = raw[i]
        if b == UInt8(ord("~")):
            if i + 1 >= n:
                raise JsonError.invalid_pointer(
                    "Invalid JSON Pointer: trailing '~' escape."
                )
            var nxt = raw[i + 1]
            if nxt == UInt8(ord("0")):
                out.write("~")
            elif nxt == UInt8(ord("1")):
                out.write("/")
            else:
                raise JsonError.invalid_pointer(
                    "Invalid JSON Pointer: expected '~0' or '~1'."
                )
            i += 2
        else:
            var chunk_start = i
            while i < n and raw[i] != UInt8(ord("~")):
                i += 1
            out.write(
                StringSpan(
                    unsafe_from_utf8=raw.unsafe_subspan(
                        offset=chunk_start, length=i - chunk_start
                    )
                )
            )
    return out^


def _resolve_rfc6901[
    origin: ImmOrigin
](start: MojnView[origin], pointer: StringSpan) raises JsonError -> MojnView[
    origin
]:
    """Resolves an RFC 6901 JSON Pointer directly against a `Mode.strict` tape view.
    """
    var pb = pointer.as_bytes()
    var n = len(pb)
    if n == 0:
        return start
    if pb[0] != UInt8(ord("/")):
        raise JsonError.invalid_pointer(
            "Invalid JSON Pointer: non-empty pointer must start with '/'."
        )

    var cur = start
    var pos = 1
    while True:
        var seg_start = pos
        var has_tilde = False
        while pos < n and pb[pos] != UInt8(ord("/")):
            if pb[pos] == UInt8(ord("~")):
                has_tilde = True
            pos += 1
        var seg_len = pos - seg_start
        var seg_bytes = pb.unsafe_subspan(offset=seg_start, length=seg_len)

        var k = cur.kind()
        if k == KindTag.object:
            if not has_tilde:
                var key_span = StringSpan(unsafe_from_utf8=seg_bytes)
                if case .some(next_v) = cur.get(key_span):
                    cur = next_v
                else:
                    raise JsonError.pointer_not_found(
                        t"JSON Pointer '{pointer}' not found."
                    )
            else:
                var decoded = _unescape_rfc6901_token(seg_bytes)
                if case .some(next_v) = cur.get(StringSpan(decoded)):
                    cur = next_v
                else:
                    raise JsonError.pointer_not_found(
                        t"JSON Pointer '{pointer}' not found."
                    )
        elif k == KindTag.array:
            if has_tilde:
                _ = _unescape_rfc6901_token(seg_bytes)
                raise JsonError.pointer_not_found(
                    t"JSON Pointer '{pointer}' array index invalid."
                )
            guard case .some(idx) = _parse_rfc6901_array_index(seg_bytes) else:
                raise JsonError.pointer_not_found(
                    t"JSON Pointer '{pointer}' array index invalid."
                )
            if case .some(next_v) = cur.get(idx):
                cur = next_v
            else:
                raise JsonError.pointer_not_found(
                    t"JSON Pointer '{pointer}' index out of bounds."
                )
        else:
            if has_tilde:
                _ = _unescape_rfc6901_token(seg_bytes)
            raise JsonError.pointer_not_found(
                t"JSON Pointer '{pointer}' traverses non-container."
            )

        if pos >= n:
            break
        pos += 1  # consume '/'

    return cur


# ===-----------------------------------------------------------------------===#
# Safe Non-Trapping Iterators (Yielding `MojnView`, Never Raw `mojn.Json`)
# ===-----------------------------------------------------------------------===#


struct MojnValueIter[origin: ImmOrigin](
    Iterable,
    Iterator,
    Sized,
    TrivialRegisterPassable,
):
    """O(1)-step iterator yielding non-trapping `MojnView` children."""

    comptime Element = MojnView[Self.origin]
    comptime IteratorType[
        iterable_mut: Bool, //, iterable_origin: Origin[mut=iterable_mut]
    ]: Iterator = Self

    var _inner: JsonIter[Self.origin, Mode.strict]

    @inline(.always)
    def __init__(
        out self, inner: JsonIter[Self.origin, Mode.strict]
    ) __accesses(none Self.origin):
        self._inner = inner

    @inline(.always)
    def __iter__(self) -> Self __accesses(none Self.origin):
        return self

    @inline(.always)
    def __len__(self) -> Int __accesses(none Self.origin):
        return self._inner.__len__()

    @inline(.always)
    def __has_next__(self) -> Bool __accesses(none Self.origin):
        return self._inner.__has_next__()

    @inline(.always)
    def __next__(mut self) raises StopIteration -> Self.Element:
        return MojnView[Self.origin](self._inner.__next__())


struct MojnItemIter[origin: ImmOrigin](
    Iterable,
    Iterator,
    Sized,
    TrivialRegisterPassable,
):
    """Iterator yielding `(String, MojnView)` entries of a JSON object."""

    comptime Element = Tuple[String, MojnView[Self.origin]]
    comptime IteratorType[
        iterable_mut: Bool, //, iterable_origin: Origin[mut=iterable_mut]
    ]: Iterator = Self

    var _inner: JsonItemIter[Self.origin, Mode.strict]

    @inline(.always)
    def __init__(
        out self, inner: JsonItemIter[Self.origin, Mode.strict]
    ) __accesses(none Self.origin):
        self._inner = inner

    @inline(.always)
    def __iter__(self) -> Self __accesses(none Self.origin):
        return self

    @inline(.always)
    def __len__(self) -> Int __accesses(none Self.origin):
        return self._inner.__len__()

    @inline(.always)
    def __has_next__(self) -> Bool __accesses(none Self.origin):
        return self._inner.__has_next__()

    @inline(.always)
    def __next__(mut self) raises StopIteration -> Self.Element:
        var k, v = self._inner.__next__()
        return (k^, MojnView[Self.origin](v))


struct MojnKeyIter[origin: ImmOrigin](
    Iterable,
    Iterator,
    Sized,
    TrivialRegisterPassable,
):
    """Iterator yielding decoded object keys as `String`."""

    comptime Element = String
    comptime IteratorType[
        iterable_mut: Bool, //, iterable_origin: Origin[mut=iterable_mut]
    ]: Iterator = Self

    var _inner: JsonKeyIter[Self.origin, Mode.strict]

    @inline(.always)
    def __init__(
        out self, inner: JsonKeyIter[Self.origin, Mode.strict]
    ) __accesses(none Self.origin):
        self._inner = inner

    @inline(.always)
    def __iter__(self) -> Self __accesses(none Self.origin):
        return self

    @inline(.always)
    def __len__(self) -> Int __accesses(none Self.origin):
        return self._inner.__len__()

    @inline(.always)
    def __has_next__(self) -> Bool __accesses(none Self.origin):
        return self._inner.__has_next__()

    @inline(.always)
    def __next__(mut self) raises StopIteration -> String:
        return self._inner.__next__()


struct MojnSpanItemIter[origin: ImmOrigin](
    Iterable,
    Iterator,
    Sized,
    TrivialRegisterPassable,
):
    """Zero-allocation iterator yielding `(Optional[StringSpan], MojnView)` entries.
    """

    comptime Element = Tuple[
        Optional[StringSpan[Self.origin]], MojnView[Self.origin]
    ]
    comptime IteratorType[
        iterable_mut: Bool, //, iterable_origin: Origin[mut=iterable_mut]
    ]: Iterator = Self

    var _inner: JsonSpanItemIter[Self.origin, Mode.strict]

    @inline(.always)
    def __init__(
        out self, inner: JsonSpanItemIter[Self.origin, Mode.strict]
    ) __accesses(none Self.origin):
        self._inner = inner

    @inline(.always)
    def __iter__(self) -> Self __accesses(none Self.origin):
        return self

    @inline(.always)
    def __len__(self) -> Int __accesses(none Self.origin):
        return self._inner.__len__()

    @inline(.always)
    def __has_next__(self) -> Bool __accesses(none Self.origin):
        return self._inner.__has_next__()

    @inline(.always)
    def __next__(mut self) raises StopIteration -> Self.Element:
        var k, v = self._inner.__next__()
        return (k, MojnView[Self.origin](v))


# ===-----------------------------------------------------------------------===#
# MojnView, MojnObject, MojnArray (Zero Trapping Casts)
# ===-----------------------------------------------------------------------===#


struct MojnView[origin: ImmOrigin](
    Boolable,
    Iterable,
    Sized,
    TrivialRegisterPassable,
    Writable,
):
    """Safe 32-byte non-trapping view over a `Mode.strict` `MojnDoc` node.

    Exposes only non-trapping accessors (`as_*` -> `Optional`, `try_as_*` ->
    `Result`, `string_span`, `try_as_str`, `take[T]`, `try_take[T]`, and RFC
    6901 `query_pointer`), omitting all process-aborting casts.
    """

    comptime Element = Self
    comptime IteratorType[
        iterable_mut: Bool, //, iterable_origin: Origin[mut=iterable_mut]
    ]: Iterator = MojnValueIter[Self.origin]

    var _view: Json[Self.origin, Mode.strict]

    @doc_hidden
    @inline(.always)
    def __init__(
        out self, view: Json[Self.origin, Mode.strict]
    ) __accesses(none Self.origin):
        self._view = view

    @inline(.always)
    def is_missing(self) -> Bool __accesses(none Self.origin):
        return self._view.is_missing()

    @inline(.always)
    def is_null(self) -> Bool:
        return self._view.is_null()

    @inline(.always)
    def __bool__(self) -> Bool __accesses(none Self.origin):
        return self._view.__bool__()

    @inline(.always)
    def kind(self) -> KindTag:
        return self._view.kind()

    @inline(.always)
    def __len__(self) -> Int:
        return len(self._view)

    @inline(.always)
    def __getitem__(self, key: StringSpan) -> Self:
        return Self(self._view[key])

    @inline(.always)
    def __getitem__(self, index: Int) -> Self:
        return Self(self._view[index])

    @inline(.always)
    def get(self, key: StringSpan) -> Optional[Self]:
        if case .some(v) = self._view.get(key):
            return Optional(Self(v))
        return None

    @inline(.always)
    def get(self, index: Int) -> Optional[Self]:
        if case .some(v) = self._view.get(index):
            return Optional(Self(v))
        return None

    @inline(.always)
    def __contains__(self, key: StringSpan) -> Bool:
        return key in self._view

    @inline(.always)
    def string_span(self) -> Optional[StringSpan[Self.origin]]:
        """Zero-copy borrowed UTF-8 span if this node is an unescaped JSON string.
        """
        return self._view.string_span()

    @inline(.always)
    def as_bool(self) -> Optional[Bool]:
        return self._view.as_bool()

    @inline(.always)
    def as_int64(self) -> Optional[Int64]:
        return self._view.as_int64()

    @inline(.always)
    def as_uint64(self) -> Optional[UInt64]:
        return self._view.as_uint64()

    @inline(.always)
    def as_float64(self) -> Optional[Float64]:
        return self._view.as_float64()

    @inline(.always)
    def as_string(self) -> Optional[String]:
        return self._view.as_string()

    @inline(.always)
    def as_array(self) -> Optional[MojnArray[Self.origin]]:
        if self.kind() != KindTag.array:
            return None
        return Optional(MojnArray[Self.origin](self))

    @inline(.always)
    def as_object(self) -> Optional[MojnObject[Self.origin]]:
        if self.kind() != KindTag.object:
            return None
        return Optional(MojnObject[Self.origin](self))

    @inline(.always)
    def try_as_bool(self) -> Result[Bool]:
        return self._view.try_as_bool()

    @inline(.always)
    def try_as_int64(self) -> Result[Int64]:
        return self._view.try_as_int64()

    @inline(.always)
    def try_as_uint64(self) -> Result[UInt64]:
        return self._view.try_as_uint64()

    @inline(.always)
    def try_as_float64(self) -> Result[Float64]:
        return self._view.try_as_float64()

    @inline(.always)
    def try_as_string(self) -> Result[String]:
        return self._view.try_as_string()

    @inline(.always)
    def try_as_str(self) -> Result[StringSpan[Self.origin]]:
        return self._view.try_as_str()

    @inline(.always)
    def try_as_array(self) -> Result[MojnArray[Self.origin]]:
        if self.kind() != KindTag.array:
            return .err(JsonError.type_mismatch("Expected JSON array."))
        return .ok(MojnArray[Self.origin](self))

    @inline(.always)
    def try_as_object(self) -> Result[MojnObject[Self.origin]]:
        if self.kind() != KindTag.object:
            return .err(JsonError.type_mismatch("Expected JSON object."))
        return .ok(MojnObject[Self.origin](self))

    @inline(.always)
    def write_string_to(self, mut w: Some[Writer]) raises JsonError:
        self._view.write_string_to(w)

    @inline(.always)
    def key(self) -> String:
        return self._view.key()

    @inline(.always)
    def key_span(self) -> Optional[StringSpan[Self.origin]]:
        return self._view.key_span()

    @inline(.always)
    def __iter__(self) -> MojnValueIter[Self.origin]:
        return MojnValueIter[Self.origin](self._view.__iter__())

    @inline(.always)
    def items(self) -> MojnItemIter[Self.origin]:
        return MojnItemIter[Self.origin](self._view.items())

    @inline(.always)
    def keys(self) -> MojnKeyIter[Self.origin]:
        return MojnKeyIter[Self.origin](self._view.keys())

    @inline(.always)
    def items_span(self) -> MojnSpanItemIter[Self.origin]:
        return MojnSpanItemIter[Self.origin](self._view.items_span())

    @inline(.always)
    def take[T: Movable & Deinitable](self) raises JsonError -> T:
        return self._view.take[T]()

    @inline(.always)
    def try_take[T: Movable & Deinitable](self) -> Result[T]:
        return self._view.try_take[T]()

    @inline(.always)
    def query_pointer(self, pointer: StringSpan) raises JsonError -> Self:
        """Resolves an RFC 6901 JSON Pointer (`"/a/b/0"`) against this view."""
        return _resolve_rfc6901(self, pointer)

    @inline(.always)
    def try_query_pointer(self, pointer: StringSpan) -> Result[Self]:
        """Non-raising RFC 6901 JSON Pointer lookup returning `Result[MojnView]`.
        """
        try:
            return .ok(_resolve_rfc6901(self, pointer))
        except err:
            return .err(err^)

    @inline(.always)
    def query_pointer_as[
        T: Movable & Deinitable
    ](self, pointer: StringSpan) raises JsonError -> T:
        """Resolves an RFC 6901 JSON Pointer and extracts the target into `T`.
        """
        return _resolve_rfc6901(self, pointer).take[T]()

    def write_to(self, mut w: Some[Writer]):
        self._view.write_to(w)

    def write_to_sink[S: ByteBufferSink](self, mut sink: S):
        self._view.write_to_sink(sink)

    def to_json(self) -> String:
        var out = String(capacity_bytes=128)
        self._view.write_to(out)
        return out^


struct MojnObject[origin: ImmOrigin](
    Iterable,
    Sized,
    TrivialRegisterPassable,
    Writable,
):
    """Typed non-trapping view over a JSON object node."""

    comptime Element = MojnView[Self.origin]
    comptime IteratorType[
        iterable_mut: Bool, //, iterable_origin: Origin[mut=iterable_mut]
    ]: Iterator = MojnValueIter[Self.origin]

    var view: MojnView[Self.origin]

    @inline(.always)
    def __init__(
        out self, view: MojnView[Self.origin]
    ) __accesses(none Self.origin):
        self.view = view

    @inline(.always)
    def __getitem__(self, key: StringSpan) -> MojnView[Self.origin]:
        return self.view[key]

    @inline(.always)
    def get(self, key: StringSpan) -> Optional[MojnView[Self.origin]]:
        return self.view.get(key)

    @inline(.always)
    def __contains__(self, key: StringSpan) -> Bool:
        return key in self.view

    @inline(.always)
    def __len__(self) -> Int:
        return len(self.view)

    @inline(.always)
    def __iter__(self) -> MojnValueIter[Self.origin]:
        return self.view.__iter__()

    @inline(.always)
    def items(self) -> MojnItemIter[Self.origin]:
        return self.view.items()

    @inline(.always)
    def keys(self) -> MojnKeyIter[Self.origin]:
        return self.view.keys()

    @inline(.always)
    def items_span(self) -> MojnSpanItemIter[Self.origin]:
        return self.view.items_span()

    def write_to(self, mut w: Some[Writer]):
        self.view.write_to(w)


struct MojnArray[origin: ImmOrigin](
    Iterable,
    Sized,
    TrivialRegisterPassable,
    Writable,
):
    """Typed non-trapping view over a JSON array node with O(1) indexing."""

    comptime Element = MojnView[Self.origin]
    comptime IteratorType[
        iterable_mut: Bool, //, iterable_origin: Origin[mut=iterable_mut]
    ]: Iterator = MojnValueIter[Self.origin]

    var view: MojnView[Self.origin]

    @inline(.always)
    def __init__(
        out self, view: MojnView[Self.origin]
    ) __accesses(none Self.origin):
        self.view = view

    @inline(.always)
    def __getitem__(self, index: Int) -> MojnView[Self.origin]:
        return self.view[index]

    @inline(.always)
    def get(self, index: Int) -> Optional[MojnView[Self.origin]]:
        return self.view.get(index)

    @inline(.always)
    def __len__(self) -> Int:
        return len(self.view)

    @inline(.always)
    def __iter__(self) -> MojnValueIter[Self.origin]:
        return self.view.__iter__()

    def write_to(self, mut w: Some[Writer]):
        self.view.write_to(w)


# ===-----------------------------------------------------------------------===#
# MojnDoc (Owned Dynamic JSON Extractor & Pooled Response)
# ===-----------------------------------------------------------------------===#


struct MojnDoc(
    Boolable,
    Deinitable,
    FromRequest,
    IntoResponse,
    Movable,
    OpenApiInput,
    OpenApiOutput,
    OpenApiSchema,
    PooledIntoResponse,
    Sized,
    Writable,
):
    """Owning, non-trapping dynamic JSON document extractor & pooled response.

    Parses strictly in `Mode.strict` using `ParseLimits.web(...)` and
    `io.io_fill_random(...)` hash seeding (`LD-5` deterministic). Holds the
    refcounted `Bytes` buffer alongside the parsed `JsonDocument` (declaring
    `_doc` before `_raw` so the tape drops before the backing block is
    released; `Bytes` points to a stable refcounted block that never moves on
    struct move).
    """

    var _doc: JsonDocument[Mode.strict, ImmUnsafeUntrackedOrigin]
    var _raw: Bytes

    @doc_hidden
    def __init__(
        out self,
        var doc: JsonDocument[Mode.strict, ImmUnsafeUntrackedOrigin],
        var raw: Bytes,
    ):
        self._doc = doc^
        self._raw = raw^

    @staticmethod
    def from_bytes(
        var raw: Bytes,
        *,
        limits: ParseLimits = ParseLimits.web(),
    ) raises Rejection -> Self:
        """Parses an owned `Bytes` buffer strictly into `MojnDoc` (zero copy of source bytes).
        """
        if len(raw) == 0:
            raise Rejection.bad_request(
                "empty json body", WebErrorCode.INVALID_JSON
            )
        var span = ImmSpan[Byte, ImmUnsafeUntrackedOrigin](
            unsafe_ptr=raw.unsafe_ptr().unsafe_origin_cast[
                ImmUnsafeUntrackedOrigin
            ](),
            length=len(raw),
        )
        var doc: JsonDocument[Mode.strict, ImmUnsafeUntrackedOrigin]
        try:
            doc = parse_json[Mode.strict](span, limits=limits)
        except err:
            raise map_json_error_to_rejection(err)
        return Self(doc^, raw^)

    @staticmethod
    def from_bytes(
        data: Span[UInt8, _],
        *,
        limits: ParseLimits = ParseLimits.web(),
    ) raises Rejection -> Self:
        """Copies `data` into a refcounted `Bytes` block and parses strictly into `MojnDoc`.
        """
        if len(data) == 0:
            raise Rejection.bad_request(
                "empty json body", WebErrorCode.INVALID_JSON
            )
        var max_bytes = limits.effective_max_bytes()
        if len(data) > max_bytes:
            raise Rejection(
                status=StatusCode.PAYLOAD_TOO_LARGE,
                code=WebErrorCode.PAYLOAD_TOO_LARGE,
                message="json payload exceeds limit",
            )
        return Self.from_bytes(Bytes.copy_from(data), limits=limits)

    @staticmethod
    def from_request[
        I: Io
    ](
        mut io: I, mut parts: RequestParts, var body: Body
    ) raises Rejection -> Self:
        var valid_ct = False
        if case .some(ct_sp) = parts.headers.get_span(HeaderId.CONTENT_TYPE):
            valid_ct = is_json_content_type(ct_sp)
        if not valid_ct:
            body^.abort()
            raise Rejection.unsupported_media_type(
                "expected Content-Type: application/json"
            )
        var limit = parts.effective_json_limit()
        var raw = check_content_length_and_collect(io, parts, body^, limit)
        var seed = fill_hash_seed(io)
        var limits = ParseLimits.web(
            max_depth=parts.limits.json_max_depth,
            max_bytes=limit,
            hash_seed=seed,
        )
        return Self.from_bytes(raw^, limits=limits)

    @inline(.always)
    def root(ref self) -> MojnView[ImmOrigin(origin_of(self))]:
        """Returns the non-trapping root `MojnView`."""
        var r = self._doc.root()
        var v = Json[ImmOrigin(origin_of(self)), Mode.strict](
            r.doc_ptr.unsafe_origin_cast[ImmOrigin(origin_of(self))](),
            r.nodes_ptr.unsafe_origin_cast[ImmOrigin(origin_of(self))](),
            r.store_ptr.unsafe_origin_cast[ImmOrigin(origin_of(self))](),
            r.node_idx,
        )
        return MojnView[ImmOrigin(origin_of(self))](v)

    @inline(.always)
    def raw_bytes(ref self) -> ref[self] Bytes:
        """Borrows the validated backing JSON `Bytes` zero-copy."""
        return self._raw

    @inline(.always)
    def kind(ref self) -> KindTag:
        return self.root().kind()

    @inline(.always)
    def is_null(ref self) -> Bool:
        return self.root().is_null()

    @inline(.always)
    def __bool__(self) -> Bool:
        return Bool(self._doc)

    @inline(.always)
    def __len__(self) -> Int:
        return len(self._doc)

    @inline(.always)
    def __getitem__(
        ref self, key: StringSpan
    ) -> MojnView[ImmOrigin(origin_of(self))]:
        return self.root()[key]

    @inline(.always)
    def __getitem__(
        ref self, index: Int
    ) -> MojnView[ImmOrigin(origin_of(self))]:
        return self.root()[index]

    @inline(.always)
    def get(
        ref self, key: StringSpan
    ) -> Optional[MojnView[ImmOrigin(origin_of(self))]]:
        return self.root().get(key)

    @inline(.always)
    def get(
        ref self, index: Int
    ) -> Optional[MojnView[ImmOrigin(origin_of(self))]]:
        return self.root().get(index)

    @inline(.always)
    def __contains__(ref self, key: StringSpan) -> Bool:
        return key in self.root()

    @inline(.always)
    def string_span(
        ref self,
    ) -> Optional[StringSpan[ImmOrigin(origin_of(self))]]:
        return self.root().string_span()

    @inline(.always)
    def as_bool(ref self) -> Optional[Bool]:
        return self.root().as_bool()

    @inline(.always)
    def as_int64(ref self) -> Optional[Int64]:
        return self.root().as_int64()

    @inline(.always)
    def as_uint64(ref self) -> Optional[UInt64]:
        return self.root().as_uint64()

    @inline(.always)
    def as_float64(ref self) -> Optional[Float64]:
        return self.root().as_float64()

    @inline(.always)
    def as_string(ref self) -> Optional[String]:
        return self.root().as_string()

    @inline(.always)
    def as_array(
        ref self,
    ) -> Optional[MojnArray[ImmOrigin(origin_of(self))]]:
        return self.root().as_array()

    @inline(.always)
    def as_object(
        ref self,
    ) -> Optional[MojnObject[ImmOrigin(origin_of(self))]]:
        return self.root().as_object()

    @inline(.always)
    def try_as_bool(ref self) -> Result[Bool]:
        return self.root().try_as_bool()

    @inline(.always)
    def try_as_int64(ref self) -> Result[Int64]:
        return self.root().try_as_int64()

    @inline(.always)
    def try_as_uint64(ref self) -> Result[UInt64]:
        return self.root().try_as_uint64()

    @inline(.always)
    def try_as_float64(ref self) -> Result[Float64]:
        return self.root().try_as_float64()

    @inline(.always)
    def try_as_string(ref self) -> Result[String]:
        return self.root().try_as_string()

    @inline(.always)
    def try_as_str(
        ref self,
    ) -> Result[StringSpan[ImmOrigin(origin_of(self))]]:
        return self.root().try_as_str()

    @inline(.always)
    def try_as_array(
        ref self,
    ) -> Result[MojnArray[ImmOrigin(origin_of(self))]]:
        return self.root().try_as_array()

    @inline(.always)
    def try_as_object(
        ref self,
    ) -> Result[MojnObject[ImmOrigin(origin_of(self))]]:
        return self.root().try_as_object()

    @inline(.always)
    def __iter__(ref self) -> MojnValueIter[ImmOrigin(origin_of(self))]:
        return self.root().__iter__()

    @inline(.always)
    def items(ref self) -> MojnItemIter[ImmOrigin(origin_of(self))]:
        return self.root().items()

    @inline(.always)
    def keys(ref self) -> MojnKeyIter[ImmOrigin(origin_of(self))]:
        return self.root().keys()

    @inline(.always)
    def items_span(ref self) -> MojnSpanItemIter[ImmOrigin(origin_of(self))]:
        return self.root().items_span()

    @inline(.always)
    def take[T: Movable & Deinitable](ref self) raises JsonError -> T:
        return self.root().take[T]()

    @inline(.always)
    def try_take[T: Movable & Deinitable](ref self) -> Result[T]:
        return self.root().try_take[T]()

    @inline(.always)
    def query_pointer(
        ref self, pointer: StringSpan
    ) raises JsonError -> MojnView[ImmOrigin(origin_of(self))]:
        """Resolves an RFC 6901 JSON Pointer (`"/a/b/0"`) against the parsed document.
        """
        return self.root().query_pointer(pointer)

    @inline(.always)
    def try_query_pointer(
        ref self, pointer: StringSpan
    ) -> Result[MojnView[ImmOrigin(origin_of(self))]]:
        return self.root().try_query_pointer(pointer)

    @inline(.always)
    def query_pointer_as[
        T: Movable & Deinitable
    ](ref self, pointer: StringSpan) raises JsonError -> T:
        return self.root().query_pointer_as[T](pointer)

    def write_to(self, mut w: Some[Writer]):
        self._doc.write_to(w)

    def write_to_sink[S: ByteBufferSink](self, mut sink: S):
        self._doc.write_to_sink(sink)

    @inline(.always)
    def write_into_buf(self, mut buf: BytesMut):
        var sink = _BytesMutSink(
            Pointer(to=buf).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        )
        self._doc.write_to_sink(sink)

    def to_json(self) -> String:
        return self._doc.to_json()

    def into_response_pooled(
        deinit self, mut pool: ResponseScratchPool
    ) -> Response:
        var slab = pool.acquire_slab(4096)
        self.write_into_buf(slab[])
        var n = len(slab[])
        var body_bytes = slab[].split_to(n).freeze()
        var hdrs = HeaderMap()
        hdrs.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/json; charset=utf-8"),
        )
        return Response(
            status=StatusCode.OK,
            headers=hdrs^,
            body=Body.full(body_bytes^),
        )

    def into_response(deinit self) -> Response:
        var buf = BytesMut(capacity=max(256, len(self._raw)))
        self.write_into_buf(buf)
        var body_bytes = buf^.freeze()
        var hdrs = HeaderMap()
        hdrs.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/json; charset=utf-8"),
        )
        return Response(
            status=StatusCode.OK,
            headers=hdrs^,
            body=Body.full(body_bytes^),
        )

    @staticmethod
    def openapi_schema(mut reg: SchemaRegistry) -> String:
        _ = reg
        return String("{}")

    @staticmethod
    def openapi_input(mut reg: SchemaRegistry, mut route: RouteSchema):
        _ = reg
        route.set_request_body("application/json", "{}", True)

    @staticmethod
    def openapi_output(mut reg: SchemaRegistry, mut route: RouteSchema):
        _ = reg
        route.set_response("application/json; charset=utf-8", "{}", status=200)
