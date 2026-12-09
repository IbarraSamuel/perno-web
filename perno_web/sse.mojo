"""Server-Sent Events (`SseEvent`, `SseSender`, `Sse`) over `Body.stream` and `H2BodySlot`."""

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

from perno.bytes import Bytes, BytesMut
from perno.core.combinators import with_stop_token
from perno.core.duration import Duration
from perno.core.error import IoError
from perno.core.header import WorkerHandle
from perno.core.stop import StopCallbackNode, StopSource, StopToken
from perno.core.traits import Send
from perno.core.waker import WaitNode
from perno.io.traits import Io
from perno_http.body import Body, BodyEvent, BodyStream, H2BodySlot
from perno_http.error import HttpError
from perno_http.headers import HeaderId, HeaderMap
from perno_http.response import Response
from perno_http.status import StatusCode
from perno_web.error import IntoResponse, WebError, WebErrorCode
from perno_web.extract import ShardStreamTracker, WebIo
from perno_web.router import WebContext


# ===-----------------------------------------------------------------------===#
# SseEvent
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _contains_crlf(sp: Span[UInt8, _]) -> Bool:
    for i in range(len(sp)):
        var b = sp[i]
        if b == 0x0A or b == 0x0D:
            return True
    return False


@inline(.always)
def _contains_crlf_or_nul(sp: Span[UInt8, _]) -> Bool:
    for i in range(len(sp)):
        var b = sp[i]
        if b == 0x0A or b == 0x0D or b == 0x00:
            return True
    return False


def _append_prefixed_lines(
    mut out: BytesMut, prefix: StaticString, text: Span[UInt8, _]
):
    var pb = prefix.as_bytes()
    var n = len(text)
    if n == 0:
        out.extend(pb)
        out.push(0x0A)
        return
    var line_start = 0
    var i = 0
    while i < n:
        var b = text[i]
        if b == 0x0D or b == 0x0A:
            out.extend(pb)
            if i > line_start:
                out.extend(
                    text.unsafe_subspan(
                        offset=line_start, length=i - line_start
                    )
                )
            out.push(0x0A)
            if b == 0x0D and i + 1 < n and text[i + 1] == 0x0A:
                i += 2
            else:
                i += 1
            line_start = i
            if i == n:
                # Trailing newline produces an empty trailing line in SSE data
                out.extend(pb)
                out.push(0x0A)
                return
        else:
            i += 1
    out.extend(pb)
    if n > line_start:
        out.extend(
            text.unsafe_subspan(offset=line_start, length=n - line_start)
        )
    out.push(0x0A)


struct SseEvent(Copyable, Defaultable, Deinitable, Equatable, Movable, Send):
    """RFC/WHATWG Server-Sent Event builder escaping multiline `data:` and validating `event:`/`id:`.
    """

    var _comment: Optional[String]
    var _event: Optional[String]
    var _id: Optional[String]
    var _retry_ms: Optional[Int]
    var _data: Optional[Bytes]

    @inline(.always)
    def __init__(out self):
        self._comment = None
        self._event = None
        self._id = None
        self._retry_ms = None
        self._data = None

    def __init__(out self, *, copy: Self):
        self._comment = copy._comment.copy()
        self._event = copy._event.copy()
        self._id = copy._id.copy()
        self._retry_ms = copy._retry_ms
        self._data = copy._data.copy()

    def data(deinit self, text: StringSpan) -> Self:
        var out = self^
        out._data = Optional(Bytes.copy_from(text.as_bytes()))
        return out^

    def data(deinit self, var raw: Bytes) -> Self:
        var out = self^
        out._data = Optional(raw^)
        return out^

    def event(deinit self, name: StringSpan) raises WebError -> Self:
        if _contains_crlf(name.as_bytes()):
            raise WebError.simple(
                WebErrorCode.BAD_REQUEST,
                "SSE event name cannot contain CR or LF",
            )
        var out = self^
        out._event = Optional(String(name))
        return out^

    def id(deinit self, id_str: StringSpan) raises WebError -> Self:
        if _contains_crlf_or_nul(id_str.as_bytes()):
            raise WebError.simple(
                WebErrorCode.BAD_REQUEST,
                "SSE event id cannot contain CR, LF, or NUL",
            )
        var out = self^
        out._id = Optional(String(id_str))
        return out^

    def retry(deinit self, dur: Duration) -> Self:
        var out = self^
        out._retry_ms = Optional(Int(dur.as_ns() // UInt64(1_000_000)))
        return out^

    def retry_ms(deinit self, ms: Int) raises WebError -> Self:
        if ms < 0:
            raise WebError.simple(
                WebErrorCode.BAD_REQUEST, "SSE retry cannot be negative"
            )
        var out = self^
        out._retry_ms = Optional(ms)
        return out^

    def comment(deinit self, text: StringSpan) -> Self:
        var out = self^
        out._comment = Optional(String(text))
        return out^

    def encode_into(self, mut out: BytesMut):
        if case .some(ref c) = self._comment:
            _append_prefixed_lines(out, ": ", c.as_bytes())
        if case .some(ref ev) = self._event:
            out.extend("event: ".as_bytes())
            out.extend(ev.as_bytes())
            out.push(0x0A)
        if case .some(ref id_val) = self._id:
            out.extend("id: ".as_bytes())
            out.extend(id_val.as_bytes())
            out.push(0x0A)
        if case .some(r_ms) = self._retry_ms:
            out.extend("retry: ".as_bytes())
            out.extend(String(r_ms).as_bytes())
            out.push(0x0A)
        if case .some(ref d) = self._data:
            _append_prefixed_lines(out, "data: ", d.as_span())
        out.push(0x0A)

    def encode(self) -> Bytes:
        var buf = BytesMut(capacity=128)
        self.encode_into(buf)
        return buf^.freeze()

    def __eq__(self, other: Self) -> Bool:
        return (
            self._comment == other._comment
            and self._event == other._event
            and self._id == other._id
            and self._retry_ms == other._retry_ms
            and self._data == other._data
        )


# ===-----------------------------------------------------------------------===#
# H2BodySlot Producer-Cancellation Context & Callbacks
# ===-----------------------------------------------------------------------===#


struct _SseStreamCtx(Deinitable, not Movable):
    """Per-SSE stream cancellation & lifecycle state attached to `H2BodySlot.ctx`.
    """

    var slot: MutPointer[H2BodySlot, MutUntrackedOrigin]
    var stop_source: StopSource
    var worker: WorkerHandle
    var dummy_now: UInt64
    var tracker: Optional[ShardStreamTracker]
    var parent_stop_node: StopCallbackNode
    var parent_stop_token: StopToken
    var parent_stop_armed: Bool
    var tracker_stop_node: StopCallbackNode
    var tracker_stop_token: StopToken
    var tracker_stop_armed: Bool

    def __init__(
        out self,
        slot: MutPointer[H2BodySlot, MutUntrackedOrigin],
        worker_opt: Optional[WorkerHandle],
        var tracker: Optional[ShardStreamTracker] = None,
    ):
        self.slot = slot
        self.stop_source = StopSource()
        self.dummy_now = 0
        self.tracker = tracker^
        if case .some(w) = worker_opt:
            self.worker = w
        else:
            self.worker = WorkerHandle.standalone(
                Pointer(to=self.dummy_now)
                .unsafe_mut_cast[False]()
                .unsafe_origin_cast[ImmUntrackedOrigin]()
            )
        self.parent_stop_node = StopCallbackNode()
        self.parent_stop_token = StopToken()
        self.parent_stop_armed = False
        self.tracker_stop_node = StopCallbackNode()
        self.tracker_stop_token = StopToken()
        self.tracker_stop_armed = False

    def arm_parent_stop(mut self, tok: StopToken):
        if not tok.stop_possible():
            return
        self.parent_stop_token = tok.copy()
        var self_opaque = (
            Pointer(to=self)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUntrackedOrigin]()
        )
        self.parent_stop_node.reset(_sse_stop_cb, self_opaque)
        var node_ptr = Pointer(to=self.parent_stop_node).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()
        self.parent_stop_armed = True
        if not self.parent_stop_token.register_callback(node_ptr, self.worker):
            self.parent_stop_armed = False

    def arm_tracker_stop(mut self, tok: StopToken):
        if not tok.stop_possible():
            return
        self.tracker_stop_token = tok.copy()
        var self_opaque = (
            Pointer(to=self)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUntrackedOrigin]()
        )
        self.tracker_stop_node.reset(_sse_stop_cb, self_opaque)
        var node_ptr = Pointer(to=self.tracker_stop_node).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()
        self.tracker_stop_armed = True
        if not self.tracker_stop_token.register_callback(node_ptr, self.worker):
            self.tracker_stop_armed = False

    def unregister_stops(mut self):
        if self.parent_stop_armed:
            var np = Pointer(to=self.parent_stop_node).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
            self.parent_stop_token.unregister_callback(np)
            self.parent_stop_armed = False
        if self.tracker_stop_armed:
            var tp = Pointer(to=self.tracker_stop_node).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
            self.tracker_stop_token.unregister_callback(tp)
            self.tracker_stop_armed = False
        self.tracker = None

    def __deinit__(deinit self):
        self.unregister_stops()


def _sse_on_abort(raw_ctx: MutOpaquePointer[MutUntrackedOrigin]):
    """Mandatory `H2BodySlot.on_abort_fn`: trips per-stream `StopSource` AND closes `slot[].channel`.
    """
    var ctx = raw_ctx.unsafe_bitcast[_SseStreamCtx]()
    _ = ctx[].stop_source.request_stop(ctx[].worker)
    ctx[].slot[].channel.close()


def _sse_stop_cb(
    raw_ctx: MutOpaquePointer[MutUntrackedOrigin], mut worker: WorkerHandle
):
    var ctx = raw_ctx.unsafe_bitcast[_SseStreamCtx]()
    _ = ctx[].stop_source.request_stop(worker)
    ctx[].slot[].channel.close()


def _sse_free_slot(raw_slot: MutOpaquePointer[MutUntrackedOrigin]):
    var slot = raw_slot.unsafe_bitcast[H2BodySlot]()
    var ctx = slot[].ctx.unsafe_bitcast[_SseStreamCtx]()
    ctx.unsafe_deinit_pointee()
    dealloc(
        Allocation[_SseStreamCtx](
            unsafe_owned_ptr=ctx, layout=Layout[_SseStreamCtx].single()
        )
    )
    slot.unsafe_deinit_pointee()
    dealloc(
        Allocation[H2BodySlot](
            unsafe_owned_ptr=slot, layout=Layout[H2BodySlot].single()
        )
    )


# ===-----------------------------------------------------------------------===#
# SseSender
# ===-----------------------------------------------------------------------===#


struct SseSender(Deinitable, Movable):
    """Producer handle for an `Sse` response stream (cancels cleanly on client disconnect/abort).
    """

    var _slot: MutPointer[H2BodySlot, MutUntrackedOrigin]
    var _ctx: MutPointer[_SseStreamCtx, MutUntrackedOrigin]
    var _released: Bool
    var _closed: Bool

    @doc_hidden
    def __init__(
        out self,
        slot: MutPointer[H2BodySlot, MutUntrackedOrigin],
        ctx: MutPointer[_SseStreamCtx, MutUntrackedOrigin],
    ):
        self._slot = slot
        self._ctx = ctx
        self._released = False
        self._closed = False

    def __init__(out self, *, deinit move: Self):
        self._slot = move._slot
        self._ctx = move._ctx
        self._released = move._released
        self._closed = move._closed

    def __deinit__(deinit self):
        if not self._released:
            if not self._closed:
                if (
                    not self._slot[].aborted
                    and not self._slot[].channel.is_closed()
                ):
                    _ = self._slot[].channel.try_send(BodyEvent.end())
                    self._slot[].channel.close()
            self._ctx[].unregister_stops()
            H2BodySlot.release(self._slot)

    @inline(.always)
    def stop_token(mut self) -> StopToken:
        return self._ctx[].stop_source.token()

    @inline(.always)
    def is_closed(self) -> Bool:
        return (
            self._closed
            or self._slot[].aborted
            or self._slot[].channel.is_closed()
            or self._ctx[].stop_source.stop_requested()
        )

    def try_send(mut self, event: SseEvent) -> Bool:
        if self.is_closed():
            return False
        var payload = event.encode()
        return self._slot[].channel.try_send(BodyEvent.data(payload^))

    def send[I: Io](mut self, mut io: I, event: SseEvent) raises WebError:
        """Backpressured async send that wakes immediately with `WebError` if client aborts/disconnects.
        """
        if self.is_closed():
            raise WebError.simple(WebErrorCode.IO, "sse stream closed")
        var payload = event.encode()
        var tok = self._ctx[].stop_source.token()
        try:
            io.async_op(
                self._slot[].channel.send(BodyEvent.data(payload^))
                | with_stop_token(tok)
            )
        except err:
            self._closed = True
            raise WebError.from_io_error(err, "sse send aborted")

    def send_keepalive[I: Io](mut self, mut io: I) raises WebError:
        self.send(io, SseEvent().comment("keep-alive"))

    def send_error(mut self, var err: HttpError):
        if not self._closed and not self._slot[].aborted:
            _ = self._slot[].channel.try_send(BodyEvent.err(err^))
            self._slot[].channel.close()
        self._closed = True

    def finish[I: Io](deinit self, mut io: I):
        """Gracefully flushes end-of-stream marker and closes the SSE channel.
        """
        var s = self^
        if (
            not s._closed
            and not s._slot[].aborted
            and not s._slot[].channel.is_closed()
        ):
            var tok = s._ctx[].stop_source.token()
            try:
                io.async_op(
                    s._slot[].channel.send(BodyEvent.end())
                    | with_stop_token(tok)
                )
            except:
                pass
            s._slot[].channel.close()
        s._closed = True
        s._ctx[].unregister_stops()
        s._released = True
        H2BodySlot.release(s._slot)

    def close(deinit self):
        """Closes the SSE channel immediately and releases the producer `H2BodySlot` ref.
        """
        var s = self^
        if not s._closed:
            if not s._slot[].aborted and not s._slot[].channel.is_closed():
                _ = s._slot[].channel.try_send(BodyEvent.end())
                s._slot[].channel.close()
            s._closed = True
        s._ctx[].unregister_stops()
        s._released = True
        H2BodySlot.release(s._slot)


# ===-----------------------------------------------------------------------===#
# Spawned Producer Task Support (WebIo.spawn_web_task + ShardStreamTracker)
# ===-----------------------------------------------------------------------===#


struct _SseTaskBox[F: def(mut WebIo, mut SseSender) raises -> None](
    Deinitable, not Movable
):
    """Offset-0 `WaitNode` task box for `Sse.spawn(...)`."""

    var done_node: WaitNode
    var has_payload: Bool
    var func: MaybeUninit[Self.F]
    var sender: MaybeUninit[SseSender]
    var tracker: Optional[ShardStreamTracker]

    def __init__(
        out self,
        var func: Self.F,
        var sender: SseSender,
        var tracker: Optional[ShardStreamTracker],
    ):
        self.done_node = WaitNode()
        self.has_payload = True
        self.func = MaybeUninit[Self.F](func^)
        self.sender = MaybeUninit[SseSender](sender^)
        self.tracker = tracker^

    def __deinit__(deinit self):
        if self.has_payload:
            self.func.unsafe_ptr().unsafe_deinit_pointee()
            self.sender.unsafe_ptr().unsafe_deinit_pointee()
        forget_deinit(self.func^)
        forget_deinit(self.sender^)


def _sse_done_resume[
    F: def(mut WebIo, mut SseSender) raises -> None
](node: MutPointer[WaitNode, MutUntrackedOrigin], mut worker: WorkerHandle):
    _ = worker
    var box_ptr = node.unsafe_bitcast[_SseTaskBox[F]]()
    var tracker_opt = box_ptr[].tracker.copy()
    box_ptr.unsafe_deinit_pointee()
    dealloc(
        Allocation[_SseTaskBox[F]](
            unsafe_owned_ptr=box_ptr, layout=Layout[_SseTaskBox[F]].single()
        )
    )
    if tracker_opt:
        var tr = tracker_opt.unsafe_take()
        tr.end_producer()


def _sse_spawn_entry[
    F: def(mut WebIo, mut SseSender) raises -> None
](mut wio: WebIo, raw_arg: MutOpaquePointer[MutUntrackedOrigin]):
    var box_ptr = raw_arg.unsafe_bitcast[_SseTaskBox[F]]()
    var func = box_ptr[].func.unsafe_ptr().unsafe_take_pointee()
    var sender = box_ptr[].sender.unsafe_ptr().unsafe_take_pointee()
    box_ptr[].has_payload = False
    try:
        func(wio, sender)
    except:
        pass
    sender^.finish(wio)


# ===-----------------------------------------------------------------------===#
# Sse Response Wrapper (IntoResponse)
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _retain_tracker_ptr(
    tracker: Optional[MutPointer[ShardStreamTracker, MutUntrackedOrigin]]
) -> Optional[ShardStreamTracker]:
    if case .some(tp) = tracker:
        return Optional(tp[].copy())
    return None


def _create_sse_pair(
    capacity: Int,
    worker_opt: Optional[WorkerHandle],
    parent_stop: StopToken,
    var tracker: Optional[ShardStreamTracker],
) -> Tuple[Sse, SseSender]:
    var slot_alloc = alloc(Layout[H2BodySlot].single())
    var slot = slot_alloc^.unsafe_leak()

    var ctx_alloc = alloc(Layout[_SseStreamCtx].single())
    var ctx = ctx_alloc^.unsafe_leak()

    var t_holder = MaybeUninit[Optional[ShardStreamTracker]](tracker^)
    var tp_ptr = t_holder.unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin]()

    def _mk_ctx() {slot, worker_opt, imm tp_ptr} -> _SseStreamCtx:
        return _SseStreamCtx(slot, worker_opt, tp_ptr.unsafe_take_pointee())

    ctx.unsafe_write(init_with=_mk_ctx)
    forget_deinit(t_holder^)

    var ctx_opaque = ctx.unsafe_bitcast[NoneType]()
    var cap = capacity if capacity > 0 else 16

    def _mk_slot() {cap, ctx_opaque} -> H2BodySlot:
        return H2BodySlot(
            capacity=cap,
            ctx=ctx_opaque,
            on_consume_fn=None,
            on_abort_fn=Optional[
                def(MutOpaquePointer[MutUntrackedOrigin]) thin -> None
            ](_sse_on_abort),
            free_slot_fn=Optional[
                def(MutOpaquePointer[MutUntrackedOrigin]) thin -> None
            ](_sse_free_slot),
        )

    slot.unsafe_write(init_with=_mk_slot)
    if parent_stop.stop_possible():
        ctx[].arm_parent_stop(parent_stop)
    if case .some(ref tr) = ctx[].tracker:
        ctx[].arm_tracker_stop(
            Pointer(to=tr).unsafe_mut_cast[True]()[].stop_token()
        )

    # slot starts with refcount=1 (for SseSender); BodyStream.from_h2_slot(..., retain=True) adds 1 -> refcount=2
    var bstream = BodyStream.from_h2_slot(slot, retain=True)
    var sse = Sse(Body.stream(bstream^))
    var sender = SseSender(slot, ctx)
    return (sse^, sender^)


struct Sse(Deinitable, IntoResponse, Movable):
    """Server-Sent Events `IntoResponse` (`text/event-stream; charset=utf-8`, `Cache-Control: no-cache`, `X-Accel-Buffering: no`).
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
            Bytes.from_static("text/event-stream; charset=utf-8"),
        )
        self._headers.append_validated(
            HeaderId.CACHE_CONTROL,
            Bytes(),
            Bytes.from_static("no-cache"),
        )
        self._headers.append_validated(
            HeaderId.CUSTOM,
            Bytes.from_static("x-accel-buffering"),
            Bytes.from_static("no"),
        )

    def __init__(out self, *, deinit move: Self):
        self._body = move._body^
        self._headers = move._headers^

    @staticmethod
    def channel(
        capacity: Int = 16,
        parent_stop: StopToken = StopToken(),
        tracker: Optional[
            MutPointer[ShardStreamTracker, MutUntrackedOrigin]
        ] = None,
    ) -> Tuple[Sse, SseSender]:
        """Creates an `(Sse, SseSender)` pair backed by `H2BodySlot`."""
        return _create_sse_pair(
            capacity, None, parent_stop, _retain_tracker_ptr(tracker)
        )

    @staticmethod
    def channel[
        I: Io
    ](
        mut io: I,
        capacity: Int = 16,
        parent_stop: StopToken = StopToken(),
        tracker: Optional[
            MutPointer[ShardStreamTracker, MutUntrackedOrigin]
        ] = None,
    ) -> Tuple[Sse, SseSender]:
        """Creates an `(Sse, SseSender)` pair bound to `io.worker()`."""
        return _create_sse_pair(
            capacity,
            Optional(io.worker()),
            parent_stop,
            _retain_tracker_ptr(tracker),
        )

    @staticmethod
    def spawn[
        I: Io,
        F: def(mut WebIo, mut SseSender) raises -> None,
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
        """Spawns a tracked SSE producer fiber via `WebIo.spawn_web_task` with full `H2BodySlot` abort safety.
        """
        var retained = _retain_tracker_ptr(tracker)
        var sse, sender = _create_sse_pair(
            capacity, Optional(io.worker()), parent_stop, retained.copy()
        )
        var box_alloc = alloc(Layout[_SseTaskBox[F]].single())
        var box_ptr = box_alloc^.unsafe_leak()

        var f_holder = MaybeUninit[F](producer^)
        var s_holder = MaybeUninit[SseSender](sender^)
        var t_holder = MaybeUninit[Optional[ShardStreamTracker]](
            retained.copy()
        )
        var fp = f_holder.unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin]()
        var sp = s_holder.unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin]()
        var tp = t_holder.unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin]()

        def _mk_box() {imm fp, imm sp, imm tp} -> _SseTaskBox[F]:
            return _SseTaskBox[F](
                fp.unsafe_take_pointee(),
                sp.unsafe_take_pointee(),
                tp.unsafe_take_pointee(),
            )

        box_ptr.unsafe_write(init_with=_mk_box)
        forget_deinit(f_holder^)
        forget_deinit(s_holder^)
        forget_deinit(t_holder^)

        box_ptr[].done_node.reset(resume_fn=_sse_done_resume[F])
        var wn_ptr = Pointer(to=box_ptr[].done_node).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()
        if case .some(ref tr) = retained:
            Pointer(to=tr).unsafe_mut_cast[True]()[].begin_producer()

        var wio = WebIo.from_io(io)
        try:
            wio.spawn_web_task(
                _sse_spawn_entry[F],
                box_ptr.unsafe_bitcast[NoneType](),
                wn_ptr,
                usable_stack_bytes,
            )
        except err:
            if case .some(ref tr) = retained:
                Pointer(to=tr).unsafe_mut_cast[True]()[].end_producer()
            box_ptr.unsafe_deinit_pointee()
            dealloc(
                Allocation[_SseTaskBox[F]](
                    unsafe_owned_ptr=box_ptr,
                    layout=Layout[_SseTaskBox[F]].single(),
                )
            )
            _ = sse^
            raise WebError.from_io_error(err, "failed to spawn sse producer")
        return sse^

    @staticmethod
    def spawn_ctx[
        F: def(mut WebIo, mut SseSender) raises -> None,
    ](
        mut ctx: WebContext[WebIo],
        var producer: F,
        capacity: Int = 16,
        usable_stack_bytes: Int = 0,
    ) raises WebError -> Self:
        """Spawns an SSE producer fiber tied to `WebContext`'s `WebIo`, `StopToken`, and `ShardStreamTracker`.
        """
        return Self.spawn(
            ctx.io_ref(),
            producer^,
            capacity=capacity,
            parent_stop=ctx.stop_token,
            tracker=ctx.stream_tracker(),
            usable_stack_bytes=usable_stack_bytes,
        )

    def into_response(deinit self) -> Response:
        return Response(
            status=StatusCode.OK,
            headers=self._headers^,
            body=self._body^,
        )
