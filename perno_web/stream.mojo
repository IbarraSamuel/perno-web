"""NDJSON streaming (`NdjsonLineReader`, `is_ndjson_content_type`, `Ndjson[T]`, `NdjsonStream`, `NdjsonSender[T]`, `NdjsonResponse`).

Shares the Sans-I/O `NdjsonLineReader` and `is_ndjson_content_type` seam via
`perno_web.spi` for both core `perno_web.stream` and `perno_web_mojn`. Enforces
`ndjson_max_line_bytes` (`413`) while accumulating chunks *before* `\\n` arrives
and follows `Sse`'s `BodyChannel` rule against binding stack-pinned `TimeoutLayer`
`StopToken`s into long-lived response streams.
"""

from std.collections import List, Span
from std.memory import (
    Allocation,
    Layout,
    MaybeUninit,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
    forget_deinit,
)

from perno import StopToken
from perno.bytes import Bytes, BytesMut, memchr
from perno.spi import Io, Send, WaitNode, WorkerHandle
from perno_http import (
    Body,
    BodyChannel,
    BodyStream,
    HeaderId,
    HeaderMap,
    HttpError,
    Response,
    StatusCode,
)
from perno_http.spi import BodySender, ascii_eq_ignore_case, trim_ows
from perno_web._openapi_schema import (
    OpenApiInput,
    OpenApiOutput,
    RouteSchema,
    SchemaRegistry,
)
from perno_web.error import IntoResponse, Rejection, WebError, WebErrorCode
from perno_web.extract import (
    FromRequest,
    RequestParts,
    ShardStreamTracker,
    WebIo,
)
from perno_web.json import (
    JsonReader,
    JsonWriter,
    read_json_value,
    write_json_value,
)
from perno_web.router import WebContext
from perno_web.sse import _retain_tracker_ptr, _select_sse_stops


comptime NDJSON_DEFAULT_MAX_LINE_BYTES: Int = 1024 * 1024
comptime NDJSON_DEFAULT_MAX_ITEMS: Int = 100_000
comptime NDJSON_DEFAULT_MAX_TOTAL_BYTES: Int = 32 * 1024 * 1024


# ===-----------------------------------------------------------------------===#
# Shared NDJSON Media-Type & Sans-I/O Framing Seam (Exported in `perno_web.spi`)
# ===-----------------------------------------------------------------------===#


def is_ndjson_content_type(ct: Span[UInt8, _]) -> Bool:
    """Returns `True` for `application/x-ndjson`, `application/ndjson`, or `application/jsonl`.
    """
    var semi = len(ct)
    for i in range(len(ct)):
        if ct[i] == UInt8(ord(";")):
            semi = i
            break
    var media = trim_ows(ct.unsafe_subspan(offset=0, length=semi))
    return (
        ascii_eq_ignore_case(media, "application/x-ndjson")
        or ascii_eq_ignore_case(media, "application/ndjson")
        or ascii_eq_ignore_case(media, "application/jsonl")
    )


struct NdjsonLineReader(Deinitable, Movable):
    """Sans-I/O incremental NDJSON line splitter (`perno.bytes.memchr(..., 0x0A)`).

    Enforces `max_line_bytes` (`413 PAYLOAD_TOO_LARGE`) **while accumulating
    chunks before `\\n` arrives**, plus `max_total_bytes` and `max_items`.
    """

    var max_line_bytes: Int
    var max_items: Int
    var max_total_bytes: Int
    var _buf: BytesMut
    var _eof: Bool
    var _total_bytes: Int
    var _line_number: Int
    var _items_emitted: Int

    def __init__(
        out self,
        max_line_bytes: Int = NDJSON_DEFAULT_MAX_LINE_BYTES,
        max_items: Int = NDJSON_DEFAULT_MAX_ITEMS,
        max_total_bytes: Int = NDJSON_DEFAULT_MAX_TOTAL_BYTES,
    ):
        self.max_line_bytes = max_line_bytes
        self.max_items = max_items
        self.max_total_bytes = max_total_bytes
        self._buf = BytesMut(capacity=4096)
        self._eof = False
        self._total_bytes = 0
        self._line_number = 0
        self._items_emitted = 0

    def __init__(out self, *, deinit move: Self):
        self.max_line_bytes = move.max_line_bytes
        self.max_items = move.max_items
        self.max_total_bytes = move.max_total_bytes
        self._buf = move._buf^
        self._eof = move._eof
        self._total_bytes = move._total_bytes
        self._line_number = move._line_number
        self._items_emitted = move._items_emitted

    @inline(.always)
    def line_number(self) -> Int:
        return self._line_number

    @inline(.always)
    def items_emitted(self) -> Int:
        return self._items_emitted

    @inline(.always)
    def total_bytes(self) -> Int:
        return self._total_bytes

    @inline(.always)
    def eof_seen(self) -> Bool:
        return self._eof

    def feed(mut self, chunk: Span[UInt8, _]) raises Rejection:
        """Appends a raw body chunk, enforcing `max_total_bytes` and pre-`\\n` `max_line_bytes`.
        """
        var n = len(chunk)
        if n == 0:
            return
        if (
            self.max_total_bytes > 0
            and self._total_bytes + n > self.max_total_bytes
        ):
            raise Rejection.payload_too_large(
                "NDJSON body exceeds ndjson_max_total_bytes"
            )
        self._total_bytes += n

        # Enforce max_line_bytes BEFORE buffering an unbounded chunk lacking '\n'.
        if self.max_line_bytes > 0:
            var nl_in_chunk = memchr(chunk, UInt8(0x0A))
            if nl_in_chunk < 0:
                if len(self._buf) + n > self.max_line_bytes:
                    raise Rejection.payload_too_large(
                        "NDJSON line exceeds ndjson_max_line_bytes"
                    )
            else:
                if len(self._buf) + nl_in_chunk > self.max_line_bytes:
                    raise Rejection.payload_too_large(
                        "NDJSON line exceeds ndjson_max_line_bytes"
                    )

        self._buf.extend(chunk)

    @inline(.always)
    def finish_eof(mut self):
        self._eof = True

    def next_line(mut self) raises Rejection -> Optional[Bytes]:
        """Returns the next non-empty line (without `\\r\\n` / `\\n`), or `None` if more data is needed or EOF reached.
        """
        while True:
            var sp = self._buf.as_span()
            var n = len(sp)
            if n == 0:
                return None

            var nl = memchr(sp, UInt8(0x0A))
            if nl >= 0:
                if self.max_line_bytes > 0 and nl > self.max_line_bytes:
                    raise Rejection.payload_too_large(
                        "NDJSON line exceeds ndjson_max_line_bytes"
                    )
                var frozen = self._buf.split_to(nl + 1).freeze()
                self._line_number += 1
                var end = nl
                if end > 0 and frozen.as_span()[end - 1] == UInt8(0x0D):
                    end -= 1
                var trimmed = trim_ows(
                    frozen.as_span().unsafe_subspan(offset=0, length=end)
                )
                if len(trimmed) == 0:
                    continue
                self._items_emitted += 1
                if self.max_items > 0 and self._items_emitted > self.max_items:
                    raise Rejection.payload_too_large(
                        "NDJSON stream exceeds ndjson_max_items"
                    )
                if len(trimmed) == len(frozen):
                    return Optional(frozen^)
                return Optional(Bytes.copy_from(trimmed))

            if self.max_line_bytes > 0 and n > self.max_line_bytes:
                raise Rejection.payload_too_large(
                    "NDJSON line exceeds ndjson_max_line_bytes"
                )

            if not self._eof:
                return None

            # EOF with trailing final line lacking '\n'
            var frozen = self._buf.split_to(n).freeze()
            self._line_number += 1
            var end = n
            if end > 0 and frozen.as_span()[end - 1] == UInt8(0x0D):
                end -= 1
            var trimmed = trim_ows(
                frozen.as_span().unsafe_subspan(offset=0, length=end)
            )
            if len(trimmed) == 0:
                return None
            self._items_emitted += 1
            if self.max_items > 0 and self._items_emitted > self.max_items:
                raise Rejection.payload_too_large(
                    "NDJSON stream exceeds ndjson_max_items"
                )
            if len(trimmed) == len(frozen):
                return Optional(frozen^)
            return Optional(Bytes.copy_from(trimmed))


# ===-----------------------------------------------------------------------===#
# NdjsonStream & Ndjson[T] Extractors / Response
# ===-----------------------------------------------------------------------===#


struct NdjsonStream(Deinitable, FromRequest, Movable, OpenApiInput):
    """Streaming `FromRequest` NDJSON reader yielding one JSON line/item at a time.
    """

    var _io: WebIo
    var _stream: BodyStream
    var _reader: NdjsonLineReader
    var _json_max_depth: Int
    var _aborted: Bool

    @doc_hidden
    def __init__(
        out self,
        io: WebIo,
        var stream: BodyStream,
        var reader: NdjsonLineReader,
        json_max_depth: Int = 64,
    ):
        self._io = io.copy()
        self._stream = stream^
        self._reader = reader^
        self._json_max_depth = json_max_depth
        self._aborted = False

    def __init__(out self, *, deinit move: Self):
        self._io = move._io.copy()
        self._stream = move._stream^
        self._reader = move._reader^
        self._json_max_depth = move._json_max_depth
        self._aborted = move._aborted

    @inline(.always)
    def line_number(self) -> Int:
        return self._reader.line_number()

    def abort(mut self):
        if not self._aborted:
            self._aborted = True
            self._stream.abort()

    def next_line(mut self) raises Rejection -> Optional[Bytes]:
        """Reads and returns the next non-empty NDJSON line lazily from the stream.
        """
        if self._aborted:
            return None
        while True:
            try:
                var line_opt = self._reader.next_line()
                if line_opt:
                    return line_opt^
            except rej:
                self.abort()
                raise rej^

            if self._reader.eof_seen():
                return None

            var chunk_opt: Optional[Bytes]
            try:
                chunk_opt = self._stream.next_chunk(self._io)
            except err:
                self.abort()
                raise Rejection.from_http_error(err)

            if not chunk_opt:
                self._reader.finish_eof()
                continue

            var chunk = chunk_opt.unsafe_take()
            try:
                self._reader.feed(chunk.as_span())
            except rej:
                self.abort()
                raise rej^

    def next_item[
        T: Deinitable & Movable
    ](mut self) raises Rejection -> Optional[T]:
        """Reads and JSON-decodes the next NDJSON item into `T`."""
        var line_opt = self.next_line()
        guard case .some(line) = line_opt else:
            return None
        try:
            var r = JsonReader(line.as_span(), max_depth=self._json_max_depth)
            var item = read_json_value[T](r, 0)
            r.expect_eof()
            return Optional(item^)
        except rej:
            self.abort()
            var out_rej = rej.copy()
            out_rej.detail = String(
                "ndjson line ",
                String(self._reader.line_number()),
                ": ",
                rej.detail,
            )
            raise out_rej^

    @staticmethod
    def openapi_input(mut reg: SchemaRegistry, mut route: RouteSchema):
        _ = reg
        route.set_request_body(
            "application/x-ndjson", '{"type":"string"}', True
        )

    @staticmethod
    def from_request[
        I: Io
    ](
        mut io: I, mut parts: RequestParts, var body: Body
    ) raises Rejection -> Self:
        var valid_ct = False
        if case .some(ct_sp) = parts.headers.get_span(HeaderId.CONTENT_TYPE):
            valid_ct = is_ndjson_content_type(ct_sp)
        if not valid_ct:
            body^.abort()
            raise Rejection.unsupported_media_type(
                "expected Content-Type: application/x-ndjson"
            )

        var max_total = parts.limits.ndjson_max_total_bytes
        if parts.body_limit_explicit and parts.body_limit < max_total:
            max_total = parts.body_limit

        var b_mut = body^
        var bstream: BodyStream
        if b_mut.is_empty():
            _ = b_mut^
            bstream = BodyStream.from_chunks(List[Bytes]())
        elif b_mut.is_stream():
            var opt_s = b_mut.take_stream()
            bstream = opt_s.unsafe_take()
        else:
            var chunks = List[Bytes]()
            var opt_b = b_mut.as_bytes()
            chunks.append(opt_b.unsafe_take())
            _ = b_mut^
            bstream = BodyStream.from_chunks(chunks^)

        var reader = NdjsonLineReader(
            max_line_bytes=parts.limits.ndjson_max_line_bytes,
            max_items=parts.limits.ndjson_max_items,
            max_total_bytes=max_total,
        )
        return Self(
            WebIo.from_io(io),
            bstream^,
            reader^,
            json_max_depth=parts.limits.json_max_depth,
        )


struct Ndjson[T: Deinitable & Movable](
    Deinitable, FromRequest, IntoResponse, Movable, OpenApiInput, OpenApiOutput
):
    """Materialized NDJSON `FromRequest` extractor and `IntoResponse` wrapper.
    """

    var items: List[Self.T]

    def __init__(out self):
        self.items = List[Self.T]()

    def __init__(out self, var items: List[Self.T]):
        self.items = items^

    def __init__(out self, *, deinit move: Self):
        self.items = move.items^

    @staticmethod
    def from_request[
        I: Io
    ](
        mut io: I, mut parts: RequestParts, var body: Body
    ) raises Rejection -> Self:
        var stream = NdjsonStream.from_request(io, parts, body^)
        var items = List[Self.T]()
        while True:
            var item_opt = stream.next_item[Self.T]()
            if not item_opt:
                break
            items.append(item_opt.unsafe_take())
        return Self(items^)

    @staticmethod
    def openapi_input(mut reg: SchemaRegistry, mut route: RouteSchema):
        var item_s = reg.schema_for[Self.T]()
        route.set_request_body(
            "application/x-ndjson",
            String('{"type":"array","items":', item_s, "}"),
            True,
        )

    @staticmethod
    def openapi_output(mut reg: SchemaRegistry, mut route: RouteSchema):
        var item_s = reg.schema_for[Self.T]()
        route.set_response(
            "application/x-ndjson; charset=utf-8",
            String('{"type":"array","items":', item_s, "}"),
            status=200,
        )

    def into_response(deinit self) -> Response:
        var bm = BytesMut(capacity=256)
        var w = JsonWriter(
            Pointer(to=bm).unsafe_origin_cast[MutUntrackedOrigin]()
        )
        for i in range(len(self.items)):
            write_json_value(self.items[i], w)
            bm.push(UInt8(0x0A))
        var hdrs = HeaderMap()
        hdrs.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/x-ndjson; charset=utf-8"),
        )
        return Response(
            status=StatusCode.OK,
            headers=hdrs^,
            body=Body.full(bm^.freeze()),
        )


# ===-----------------------------------------------------------------------===#
# NdjsonSender[T] & NdjsonResponse (Streaming Over BodyChannel, Sse Discipline)
# ===-----------------------------------------------------------------------===#


struct NdjsonSender[T: Movable](Deinitable, Movable):
    """Backpressured streaming NDJSON sender over `BodyChannel` (safe with `TimeoutLayer`).
    """

    var _tx: BodySender
    var _extra_stop: StopToken
    var _tracker: Optional[ShardStreamTracker]
    var _buf: BytesMut
    var _closed: Bool

    @doc_hidden
    def __init__(
        out self,
        var tx: BodySender,
        extra_stop: StopToken = StopToken(),
        var tracker: Optional[ShardStreamTracker] = None,
    ):
        self._tx = tx^
        self._extra_stop = extra_stop.copy()
        self._tracker = tracker^
        self._buf = BytesMut(capacity=512)
        self._closed = False

    def __init__(out self, *, deinit move: Self):
        self._tx = move._tx^
        self._extra_stop = move._extra_stop^
        self._tracker = move._tracker^
        self._buf = move._buf^
        self._closed = move._closed

    @inline(.always)
    def is_closed(mut self) -> Bool:
        return (
            self._closed
            or self._tx.is_closed()
            or self._tx.peer_stop_token().stop_requested()
            or self._extra_stop.stop_requested()
        )

    @inline(.always)
    def peer_stop_token(mut self) -> StopToken:
        return self._tx.peer_stop_token()

    def send[I: Io](mut self, mut io: I, item: Self.T) raises WebError:
        """Encodes `item` as JSON + `\\n` and sends it with full `BodyChannel` backpressure.
        """
        if self.is_closed():
            raise WebError.simple(WebErrorCode.IO, "ndjson stream closed")
        self._buf.clear()
        var w = JsonWriter(
            Pointer(to=self._buf).unsafe_origin_cast[MutUntrackedOrigin]()
        )
        write_json_value(item, w)
        self._buf.push(UInt8(0x0A))
        var frame = self._buf.split_to(len(self._buf)).freeze()
        try:
            self._tx.send_data(io, frame^, stop_token=self._extra_stop)
        except err:
            self._closed = True
            raise WebError.from_http_error(err)

    def finish[I: Io](deinit self, mut io: I):
        _ = io
        var s = self^
        if not s._closed:
            s._closed = True
            s._tx.close()


struct _NdjsonTaskBox[
    T: Movable,
    F: def(mut WebIo, mut NdjsonSender[T]) raises -> None,
](Deinitable, not Movable):
    var done_node: WaitNode
    var has_payload: Bool
    var func: MaybeUninit[Self.F]
    var sender: MaybeUninit[NdjsonSender[Self.T]]
    var tracker: Optional[ShardStreamTracker]

    def __init__(
        out self,
        var func: Self.F,
        var sender: NdjsonSender[Self.T],
        var tracker: Optional[ShardStreamTracker],
    ):
        self.done_node = WaitNode()
        self.has_payload = True
        self.func = MaybeUninit[Self.F](func^)
        self.sender = MaybeUninit[NdjsonSender[Self.T]](sender^)
        self.tracker = tracker^

    def __deinit__(deinit self):
        if self.has_payload:
            self.func.unsafe_ptr().unsafe_deinit_pointee()
            self.sender.unsafe_ptr().unsafe_deinit_pointee()
        forget_deinit(self.func^)
        forget_deinit(self.sender^)


def _ndjson_done_resume[
    T: Movable,
    F: def(mut WebIo, mut NdjsonSender[T]) raises -> None,
](
    node_ptr: MutPointer[WaitNode, MutUntrackedOrigin],
    mut worker: WorkerHandle,
):
    _ = worker
    var box_ptr = node_ptr.unsafe_bitcast[_NdjsonTaskBox[T, F]]()
    var tracker_opt = box_ptr[].tracker.copy()
    box_ptr.unsafe_deinit_pointee()
    dealloc(
        Allocation[_NdjsonTaskBox[T, F]](
            unsafe_owned_ptr=box_ptr,
            layout=Layout[_NdjsonTaskBox[T, F]].single(),
        )
    )
    if tracker_opt:
        var tr = tracker_opt.unsafe_take()
        tr.end_producer()


def _ndjson_spawn_entry[
    T: Movable,
    F: def(mut WebIo, mut NdjsonSender[T]) raises -> None,
](mut wio: WebIo, raw_arg: MutOpaquePointer[MutUntrackedOrigin]):
    var box_ptr = raw_arg.unsafe_bitcast[_NdjsonTaskBox[T, F]]()
    var func = box_ptr[].func.unsafe_ptr().unsafe_take_pointee()
    var sender = box_ptr[].sender.unsafe_ptr().unsafe_take_pointee()
    box_ptr[].has_payload = False
    try:
        func(wio, sender)
    except:
        pass
    sender^.finish(wio)


struct NdjsonResponse(Deinitable, IntoResponse, Movable):
    """Streaming NDJSON `IntoResponse` (`application/x-ndjson; charset=utf-8`).
    """

    var _body: Body
    var _headers: HeaderMap

    @doc_hidden
    def __init__(out self, var body: Body):
        self._body = body^
        self._headers = HeaderMap()
        self._headers.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/x-ndjson; charset=utf-8"),
        )
        self._headers.append_validated(
            HeaderId.CACHE_CONTROL,
            Bytes(),
            Bytes.from_static("no-cache"),
        )

    def __init__(out self, *, deinit move: Self):
        self._body = move._body^
        self._headers = move._headers^

    @staticmethod
    def channel[
        T: Movable,
        I: Io,
    ](
        mut io: I,
        capacity: Int = 16,
        parent_stop: StopToken = StopToken(),
        tracker: Optional[
            MutPointer[ShardStreamTracker, MutUntrackedOrigin]
        ] = None,
    ) -> Tuple[NdjsonResponse, NdjsonSender[T]]:
        var retained = _retain_tracker_ptr(tracker)
        var primary_stop, extra_stop = _select_sse_stops(parent_stop, retained)
        var tx, body = BodyChannel.open(
            io, capacity=capacity, stop_token=primary_stop
        )
        return (
            NdjsonResponse(body^),
            NdjsonSender[T](tx^, extra_stop, retained^),
        )

    @staticmethod
    def spawn[
        T: Movable,
        I: Io,
        F: def(mut WebIo, mut NdjsonSender[T]) raises -> None,
    ](
        mut io: I,
        var producer: F,
        capacity: Int = 16,
        parent_stop: StopToken = StopToken(),
        tracker: Optional[
            MutPointer[ShardStreamTracker, MutUntrackedOrigin]
        ] = None,
        usable_stack_bytes: Int = 0,
    ) raises WebError -> Self:
        var retained = _retain_tracker_ptr(tracker)
        var primary_stop, extra_stop = _select_sse_stops(parent_stop, retained)
        var tx, body = BodyChannel.open(
            io, capacity=capacity, stop_token=primary_stop
        )
        var resp = NdjsonResponse(body^)
        var sender = NdjsonSender[T](tx^, extra_stop, retained.copy())
        var box_alloc = alloc(Layout[_NdjsonTaskBox[T, F]].single())
        var box_ptr = box_alloc^.unsafe_leak()

        var f_h = MaybeUninit[F](producer^)
        var s_h = MaybeUninit[NdjsonSender[T]](sender^)
        var t_h = MaybeUninit[Optional[ShardStreamTracker]](retained.copy())
        var fp = f_h.unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin]()
        var sp = s_h.unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin]()
        var tp = t_h.unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin]()

        def _mk_box() {imm fp, imm sp, imm tp} -> _NdjsonTaskBox[T, F]:
            return _NdjsonTaskBox[T, F](
                fp.unsafe_take_pointee(),
                sp.unsafe_take_pointee(),
                tp.unsafe_take_pointee(),
            )

        box_ptr.unsafe_write(init_with=_mk_box)
        forget_deinit(f_h^)
        forget_deinit(s_h^)
        forget_deinit(t_h^)

        box_ptr[].done_node.reset(resume_fn=_ndjson_done_resume[T, F])
        var wn_ptr = Pointer(to=box_ptr[].done_node).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()
        if case .some(ref tr) = retained:
            Pointer(to=tr).unsafe_mut_cast[True]()[].begin_producer()

        var wio = WebIo.from_io(io)
        try:
            wio.spawn_task(
                _ndjson_spawn_entry[T, F],
                box_ptr.unsafe_bitcast[NoneType](),
                wn_ptr,
                usable_stack_bytes,
            )
        except err:
            if case .some(ref tr) = retained:
                Pointer(to=tr).unsafe_mut_cast[True]()[].end_producer()
            box_ptr.unsafe_deinit_pointee()
            dealloc(
                Allocation[_NdjsonTaskBox[T, F]](
                    unsafe_owned_ptr=box_ptr,
                    layout=Layout[_NdjsonTaskBox[T, F]].single(),
                )
            )
            _ = resp^
            raise WebError.from_io_error(err, "failed to spawn ndjson producer")
        return resp^

    @staticmethod
    def spawn_ctx[
        T: Movable,
        F: def(mut WebIo, mut NdjsonSender[T]) raises -> None,
    ](
        mut ctx: WebContext[WebIo],
        var producer: F,
        capacity: Int = 16,
        usable_stack_bytes: Int = 0,
    ) raises WebError -> Self:
        """Spawns a tracked NDJSON producer fiber without binding `TimeoutLayer` stack `StopToken`.
        """
        if ctx.stop_token.stop_requested():
            raise WebError.simple(WebErrorCode.TIMEOUT, "request cancelled")
        return Self.spawn[T, WebIo, F](
            ctx.io_ref(),
            producer^,
            capacity=capacity,
            parent_stop=StopToken(),
            tracker=ctx.stream_tracker(),
            usable_stack_bytes=usable_stack_bytes,
        )

    def into_response(deinit self) -> Response:
        return Response(
            status=StatusCode.OK,
            headers=self._headers^,
            body=self._body^,
        )
