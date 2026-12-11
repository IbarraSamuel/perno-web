"""Streaming NDJSON (`MojnNdjsonStream`, `MojnNdjsonReader[T]`, `MojnNdjson[T]`, `MojnNdjsonSender[T]`, `MojnNdjsonResponse`).

Shares `perno_web.spi.{NdjsonLineReader, is_ndjson_content_type, WebLimitsConfig}`
for pre-`\\n` `413` enforcement, seeds `ParseLimits.web` once per stream via
`fill_hash_seed(io)` (deterministic under `SimProactor` DST), follows `Sse`'s
`BodyChannel` rule against binding request-scoped `TimeoutLayer` stack
`StopToken`s into long-lived streams, and reclaims `BytesMut` slabs for
`alloc_spy == 0` steady state.
"""

from std.collections import List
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

from mojn import ParseLimits, from_json
from perno import StopToken
from perno.bytes import Bytes, BytesMut
from perno.spi import Io, WaitNode, WorkerHandle
from perno_http import (
    Body,
    BodyChannel,
    BodyStream,
    HeaderId,
    HeaderMap,
    Response,
    StatusCode,
)
from perno_http.spi import BodySender
from perno_web import (
    FromRequest,
    IntoResponse,
    Rejection,
    RequestParts,
    WebContext,
    WebError,
    WebErrorCode,
)
from perno_web.spi import (
    NdjsonLineReader,
    OpenApiInput,
    OpenApiOutput,
    OpenApiSchema,
    PooledIntoResponse,
    ResponseScratchPool,
    RouteSchema,
    SchemaRegistry,
    ShardStreamTracker,
    WebIo,
    is_ndjson_content_type,
)

from .error import fill_hash_seed, map_json_error_to_rejection
from .schema import register_mojn_schema
from .sink import write_mojn_to_bytes_mut


# ===-----------------------------------------------------------------------===#
# MojnNdjsonStream & MojnNdjsonReader[T] (Lazy Streaming Extractors)
# ===-----------------------------------------------------------------------===#


struct MojnNdjsonStream(Deinitable, FromRequest, Movable, OpenApiInput):
    """Streaming `FromRequest` NDJSON reader backed by `perno_web.spi.NdjsonLineReader` and `mojn`.
    """

    var _io: WebIo
    var _stream: BodyStream
    var _reader: NdjsonLineReader
    var _json_max_depth: Int
    var _max_line_bytes: Int
    var _hash_seed: UInt64
    var _aborted: Bool

    @doc_hidden
    def __init__(
        out self,
        io: WebIo,
        var stream: BodyStream,
        var reader: NdjsonLineReader,
        json_max_depth: Int,
        max_line_bytes: Int,
        hash_seed: UInt64,
    ):
        self._io = io.copy()
        self._stream = stream^
        self._reader = reader^
        self._json_max_depth = json_max_depth
        self._max_line_bytes = max_line_bytes
        self._hash_seed = hash_seed
        self._aborted = False

    def __init__(out self, *, deinit move: Self):
        self._io = move._io.copy()
        self._stream = move._stream^
        self._reader = move._reader^
        self._json_max_depth = move._json_max_depth
        self._max_line_bytes = move._max_line_bytes
        self._hash_seed = move._hash_seed
        self._aborted = move._aborted

    @inline(.always)
    def line_number(self) -> Int:
        return self._reader.line_number()

    @inline(.always)
    def items_emitted(self) -> Int:
        return self._reader.items_emitted()

    @inline(.always)
    def total_bytes(self) -> Int:
        return self._reader.total_bytes()

    def abort(mut self):
        if not self._aborted:
            self._aborted = True
            self._stream.abort()

    def next_line(mut self) raises Rejection -> Optional[Bytes]:
        """Reads and returns the next non-empty NDJSON line lazily from the request body.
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
        """Reads and `mojn`-decodes the next NDJSON item into `T` with strict UTF-8 and line diagnostics.
        """
        var line_opt = self.next_line()
        guard case .some(line) = line_opt else:
            return None
        var limits = ParseLimits.web(
            max_depth=self._json_max_depth,
            max_bytes=self._max_line_bytes,
            hash_seed=self._hash_seed,
        )
        try:
            var item = from_json[T, validate_utf8=True](
                line.as_span(), limits=limits
            )
            return Optional(item^)
        except err:
            self.abort()
            var rej = map_json_error_to_rejection(err)
            rej.detail = String(
                "ndjson line ",
                String(self._reader.line_number()),
                ": ",
                rej.detail,
            )
            raise rej^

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

        var seed = fill_hash_seed(io)
        var reader = NdjsonLineReader(
            max_line_bytes=parts.limits.ndjson_max_line_bytes,
            max_items=parts.limits.ndjson_max_items,
            max_total_bytes=max_total,
        )
        return Self(
            WebIo.from_io(io),
            bstream^,
            reader^,
            parts.limits.json_max_depth,
            parts.limits.ndjson_max_line_bytes,
            seed,
        )


struct MojnNdjsonReader[T: Deinitable & Movable](
    Deinitable, FromRequest, Movable, OpenApiInput
):
    """Typed streaming NDJSON `FromRequest` extractor decoding `Self.T` line-by-line via `mojn`.
    """

    var _stream: MojnNdjsonStream

    @doc_hidden
    def __init__(out self, var stream: MojnNdjsonStream):
        self._stream = stream^

    def __init__(out self, *, deinit move: Self):
        self._stream = move._stream^

    @inline(.always)
    def line_number(self) -> Int:
        return self._stream.line_number()

    @inline(.always)
    def items_emitted(self) -> Int:
        return self._stream.items_emitted()

    @inline(.always)
    def abort(mut self):
        self._stream.abort()

    @inline(.always)
    def next(mut self) raises Rejection -> Optional[Self.T]:
        """Reads and decodes the next `Self.T` item from the NDJSON stream."""
        return self._stream.next_item[Self.T]()

    @staticmethod
    def openapi_input(mut reg: SchemaRegistry, mut route: RouteSchema):
        var item_s = register_mojn_schema[Self.T](reg)
        route.set_request_body(
            "application/x-ndjson",
            String('{"type":"array","items":', item_s, "}"),
            True,
        )

    @staticmethod
    def from_request[
        I: Io
    ](
        mut io: I, mut parts: RequestParts, var body: Body
    ) raises Rejection -> Self:
        return Self(MojnNdjsonStream.from_request(io, parts, body^))


# ===-----------------------------------------------------------------------===#
# MojnNdjson[T] (Materialized Extractor + Pooled Zero-Alloc Response)
# ===-----------------------------------------------------------------------===#


struct MojnNdjson[T: Deinitable & Movable](
    Deinitable,
    FromRequest,
    IntoResponse,
    Movable,
    OpenApiInput,
    OpenApiOutput,
    OpenApiSchema,
    PooledIntoResponse,
):
    """Materialized `mojn` NDJSON extractor and pooled response (`application/x-ndjson`).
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
        var stream = MojnNdjsonStream.from_request(io, parts, body^)
        var items = List[Self.T]()
        while True:
            var item_opt = stream.next_item[Self.T]()
            if not item_opt:
                break
            items.append(item_opt.unsafe_take())
        return Self(items^)

    @inline(.always)
    def write_into_buf(self, mut buf: BytesMut):
        for i in range(len(self.items)):
            write_mojn_to_bytes_mut(self.items[i], buf)
            buf.push(UInt8(0x0A))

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
            Bytes.from_static("application/x-ndjson; charset=utf-8"),
        )
        return Response(
            status=StatusCode.OK,
            headers=hdrs^,
            body=Body.full(body_bytes^),
        )

    def into_response(deinit self) -> Response:
        var bm = BytesMut(capacity=256)
        self.write_into_buf(bm)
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

    @staticmethod
    def openapi_schema(mut reg: SchemaRegistry) -> String:
        var item_s = register_mojn_schema[Self.T](reg)
        return String('{"type":"array","items":', item_s, "}")

    @staticmethod
    def openapi_input(mut reg: SchemaRegistry, mut route: RouteSchema):
        var item_s = register_mojn_schema[Self.T](reg)
        route.set_request_body(
            "application/x-ndjson",
            String('{"type":"array","items":', item_s, "}"),
            True,
        )

    @staticmethod
    def openapi_output(mut reg: SchemaRegistry, mut route: RouteSchema):
        var item_s = register_mojn_schema[Self.T](reg)
        route.set_response(
            "application/x-ndjson; charset=utf-8",
            String('{"type":"array","items":', item_s, "}"),
            status=200,
        )


# ===-----------------------------------------------------------------------===#
# MojnNdjsonSender[T] & MojnNdjsonResponse (Streaming Over BodyChannel)
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _retain_stream_tracker(
    tracker: Optional[MutPointer[ShardStreamTracker, MutUntrackedOrigin]]
) -> Optional[ShardStreamTracker]:
    if case .some(tp) = tracker:
        return Optional(tp[].copy())
    return None


@inline(.always)
def _select_stream_stops(
    parent_stop: StopToken,
    mut tracker: Optional[ShardStreamTracker],
) -> Tuple[StopToken, StopToken]:
    """Selects `BodyChannel` primary stop + producer-scoped tracker stop (zero stack-UAF).
    """
    if case .some(ref tr) = tracker:
        var tr_tok = Pointer(to=tr).unsafe_mut_cast[True]()[].stop_token()
        if tr_tok.stop_possible():
            return (parent_stop.copy(), tr_tok^)
    return (parent_stop.copy(), StopToken())


struct MojnNdjsonSender[T: Movable](Deinitable, Movable):
    """Backpressured `mojn` streaming NDJSON sender over `BodyChannel` (`alloc_spy == 0` slab reuse).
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
        slab_capacity: Int = 4096,
    ):
        self._tx = tx^
        self._extra_stop = extra_stop.copy()
        self._tracker = tracker^
        self._buf = BytesMut(capacity=max(slab_capacity, 256))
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

    def send[I: Io](mut self, mut io: I, ref item: Self.T) raises WebError:
        """Serializes `item` via `mojn` + `\\n` into the reclaimed slab and sends with backpressure.
        """
        if self.is_closed():
            raise WebError.simple(WebErrorCode.IO, "ndjson stream closed")
        self._buf.clear()
        _ = self._buf.reclaim_if_unique()
        write_mojn_to_bytes_mut(item, self._buf)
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


struct _MojnNdjsonTaskBox[
    T: Movable,
    F: def(mut WebIo, mut MojnNdjsonSender[T]) raises -> None,
](Deinitable, not Movable):
    var done_node: WaitNode
    var has_payload: Bool
    var func: MaybeUninit[Self.F]
    var sender: MaybeUninit[MojnNdjsonSender[Self.T]]
    var tracker: Optional[ShardStreamTracker]

    def __init__(
        out self,
        var func: Self.F,
        var sender: MojnNdjsonSender[Self.T],
        var tracker: Optional[ShardStreamTracker],
    ):
        self.done_node = WaitNode()
        self.has_payload = True
        self.func = MaybeUninit[Self.F](func^)
        self.sender = MaybeUninit[MojnNdjsonSender[Self.T]](sender^)
        self.tracker = tracker^

    def __deinit__(deinit self):
        if self.has_payload:
            self.func.unsafe_ptr().unsafe_deinit_pointee()
            self.sender.unsafe_ptr().unsafe_deinit_pointee()
        forget_deinit(self.func^)
        forget_deinit(self.sender^)


def _mojn_ndjson_done_resume[
    T: Movable,
    F: def(mut WebIo, mut MojnNdjsonSender[T]) raises -> None,
](
    node_ptr: MutPointer[WaitNode, MutUntrackedOrigin],
    mut worker: WorkerHandle,
):
    _ = worker
    var box_ptr = node_ptr.unsafe_bitcast[_MojnNdjsonTaskBox[T, F]]()
    var tracker_opt = box_ptr[].tracker.copy()
    box_ptr.unsafe_deinit_pointee()
    dealloc(
        Allocation[_MojnNdjsonTaskBox[T, F]](
            unsafe_owned_ptr=box_ptr,
            layout=Layout[_MojnNdjsonTaskBox[T, F]].single(),
        )
    )
    if tracker_opt:
        var tr = tracker_opt.unsafe_take()
        tr.end_producer()


def _mojn_ndjson_spawn_entry[
    T: Movable,
    F: def(mut WebIo, mut MojnNdjsonSender[T]) raises -> None,
](mut wio: WebIo, raw_arg: MutOpaquePointer[MutUntrackedOrigin]):
    var box_ptr = raw_arg.unsafe_bitcast[_MojnNdjsonTaskBox[T, F]]()
    var func = box_ptr[].func.unsafe_ptr().unsafe_take_pointee()
    var sender = box_ptr[].sender.unsafe_ptr().unsafe_take_pointee()
    box_ptr[].has_payload = False
    try:
        func(wio, sender)
    except:
        pass
    sender^.finish(wio)


struct MojnNdjsonResponse(Deinitable, IntoResponse, Movable, OpenApiOutput):
    """Streaming `mojn` NDJSON `IntoResponse` (`application/x-ndjson; charset=utf-8`).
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
    ) -> Tuple[MojnNdjsonResponse, MojnNdjsonSender[T]]:
        var retained = _retain_stream_tracker(tracker)
        var primary_stop, extra_stop = _select_stream_stops(
            parent_stop, retained
        )
        var tx, body = BodyChannel.open(
            io, capacity=capacity, stop_token=primary_stop
        )
        return (
            MojnNdjsonResponse(body^),
            MojnNdjsonSender[T](tx^, extra_stop, retained^),
        )

    @staticmethod
    def spawn[
        T: Movable,
        I: Io,
        F: def(mut WebIo, mut MojnNdjsonSender[T]) raises -> None,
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
        var retained = _retain_stream_tracker(tracker)
        var primary_stop, extra_stop = _select_stream_stops(
            parent_stop, retained
        )
        var tx, body = BodyChannel.open(
            io, capacity=capacity, stop_token=primary_stop
        )
        var resp = MojnNdjsonResponse(body^)
        var sender = MojnNdjsonSender[T](tx^, extra_stop, retained.copy())
        var box_alloc = alloc(Layout[_MojnNdjsonTaskBox[T, F]].single())
        var box_ptr = box_alloc^.unsafe_leak()

        var f_h = MaybeUninit[F](producer^)
        var s_h = MaybeUninit[MojnNdjsonSender[T]](sender^)
        var t_h = MaybeUninit[Optional[ShardStreamTracker]](retained.copy())
        var fp = f_h.unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin]()
        var sp = s_h.unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin]()
        var tp = t_h.unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin]()

        def _mk_box() {imm fp, imm sp, imm tp} -> _MojnNdjsonTaskBox[T, F]:
            return _MojnNdjsonTaskBox[T, F](
                fp.unsafe_take_pointee(),
                sp.unsafe_take_pointee(),
                tp.unsafe_take_pointee(),
            )

        box_ptr.unsafe_write(init_with=_mk_box)
        forget_deinit(f_h^)
        forget_deinit(s_h^)
        forget_deinit(t_h^)

        box_ptr[].done_node.reset(resume_fn=_mojn_ndjson_done_resume[T, F])
        var wn_ptr = Pointer(to=box_ptr[].done_node).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()
        if case .some(ref tr) = retained:
            Pointer(to=tr).unsafe_mut_cast[True]()[].begin_producer()

        var wio = WebIo.from_io(io)
        try:
            wio.spawn_task(
                _mojn_ndjson_spawn_entry[T, F],
                box_ptr.unsafe_bitcast[NoneType](),
                wn_ptr,
                usable_stack_bytes,
            )
        except err:
            if case .some(ref tr) = retained:
                Pointer(to=tr).unsafe_mut_cast[True]()[].end_producer()
            box_ptr.unsafe_deinit_pointee()
            dealloc(
                Allocation[_MojnNdjsonTaskBox[T, F]](
                    unsafe_owned_ptr=box_ptr,
                    layout=Layout[_MojnNdjsonTaskBox[T, F]].single(),
                )
            )
            _ = resp^
            raise WebError.from_io_error(
                err, "failed to spawn mojn ndjson producer"
            )
        return resp^

    @staticmethod
    def spawn_ctx[
        T: Movable,
        F: def(mut WebIo, mut MojnNdjsonSender[T]) raises -> None,
    ](
        mut ctx: WebContext[WebIo],
        var producer: F,
        capacity: Int = 16,
        usable_stack_bytes: Int = 0,
    ) raises WebError -> Self:
        """Spawns a tracked `mojn` NDJSON producer without binding `TimeoutLayer` stack `StopToken`.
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

    @staticmethod
    def openapi_output(mut reg: SchemaRegistry, mut route: RouteSchema):
        _ = reg
        route.set_response(
            "application/x-ndjson; charset=utf-8",
            '{"type":"string"}',
            status=200,
        )

    def into_response(deinit self) -> Response:
        return Response(
            status=StatusCode.OK,
            headers=self._headers^,
            body=self._body^,
        )
