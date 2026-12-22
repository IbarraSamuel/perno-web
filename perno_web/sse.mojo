"""Server-Sent Events (`SseEvent`, `SseSender`, `Sse`) over Tier-1 `perno_http.BodyChannel`."""

from std.collections import Span
from std.memory import MutPointer, Pointer

from perno import Duration, StopToken
from perno.bytes import Bytes, BytesMut
from perno.spi import Io, Send
from perno_http import (
    Body,
    BodyChannel,
    HeaderId,
    HeaderMap,
    HttpError,
    Response,
    StatusCode,
)
from perno_http.spi import BodySender
from perno_web._task_box import spawn_tracked_task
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
# SseSender (Backed by Tier-1 `perno_http.BodyChannel` / `BodySender`)
# ===-----------------------------------------------------------------------===#


struct SseSender(Deinitable, Movable):
    """Producer handle for an `Sse` response stream (cancels cleanly on client disconnect/abort).
    """

    var _sender: BodySender
    var _extra_stop: StopToken
    var _tracker_keepalive: Optional[ShardStreamTracker]
    var _closed: Bool

    @doc_hidden
    def __init__(
        out self,
        var sender: BodySender,
        extra_stop: StopToken = StopToken(),
        var tracker_keepalive: Optional[ShardStreamTracker] = None,
    ):
        self._sender = sender^
        self._extra_stop = extra_stop.copy()
        self._tracker_keepalive = tracker_keepalive^
        self._closed = False

    def __init__(out self, *, deinit move: Self):
        self._sender = move._sender^
        self._extra_stop = move._extra_stop^
        self._tracker_keepalive = move._tracker_keepalive^
        self._closed = move._closed

    @inline(.always)
    def stop_token(mut self) -> StopToken:
        return self._sender.peer_stop_token()

    @inline(.always)
    def is_closed(self) -> Bool:
        return (
            self._closed
            or self._sender.is_closed()
            or self._extra_stop.stop_requested()
        )

    def try_send(mut self, event: SseEvent) -> Bool:
        if self.is_closed():
            return False
        var payload = event.encode()
        try:
            return self._sender.try_send_data(payload^)
        except:
            self._closed = True
            return False

    def send[I: Io](mut self, mut io: I, event: SseEvent) raises WebError:
        """Backpressured async send that wakes immediately with `WebError` if client aborts/disconnects.
        """
        if self.is_closed():
            raise WebError.simple(WebErrorCode.IO, "sse stream closed")
        var payload = event.encode()
        try:
            self._sender.send_data(io, payload^, stop_token=self._extra_stop)
        except err:
            self._closed = True
            raise WebError.from_http_error(err)

    def send_keepalive[I: Io](mut self, mut io: I) raises WebError:
        self.send(io, SseEvent().comment("keep-alive"))

    def send_error(mut self, var err: HttpError):
        if not self._closed:
            self._sender.fail(err^)
            self._closed = True

    def finish[I: Io](deinit self, mut io: I):
        """Gracefully ends the SSE stream without blocking."""
        _ = io
        var s = self^
        if not s._closed:
            s._sender.close()
            s._closed = True

    def close(deinit self):
        """Closes the SSE channel immediately."""
        var s = self^
        if not s._closed:
            s._sender.close()
            s._closed = True


# ===-----------------------------------------------------------------------===#
# Spawned Producer Task Support (`AnyIo.spawn_task` + `ShardStreamTracker`)
# ===-----------------------------------------------------------------------===#


struct _SseTaskPayload[F: def(mut WebIo, mut SseSender) raises -> None](
    Deinitable, Movable
):
    var func: Self.F
    var sender: SseSender

    def __init__(out self, var func: Self.F, var sender: SseSender):
        self.func = func^
        self.sender = sender^

    def run(deinit self, mut wio: WebIo):
        var sender = self.sender^
        try:
            self.func(wio, sender)
        except:
            pass
        sender^.finish(wio)


def _sse_spawn_entry[
    F: def(mut WebIo, mut SseSender) raises -> None
](mut wio: WebIo, var payload: _SseTaskPayload[F]):
    payload^.run(wio)


# ===-----------------------------------------------------------------------===#
# Sse Response Wrapper (IntoResponse)
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _retain_tracker_ptr(
    tracker: Optional[MutPointer[ShardStreamTracker, MutUnsafeUntrackedOrigin]]
) -> Optional[ShardStreamTracker]:
    if case .some(tp) = tracker:
        return Optional(tp[].copy())
    return None


@inline(.always)
def _select_sse_stops(
    parent_stop: StopToken,
    mut tracker: Optional[ShardStreamTracker],
) -> Tuple[StopToken, StopToken]:
    """Selects `BodyChannel` stop token (`parent_stop`) + producer-scoped tracker stop token.

    `tracker.stop_token()` borrows `ShardStreamTracker`'s `StopSource`, which
    is retained by `SseSender` and `_SseTaskBox` only while the producer is
    alive — never by `BodyChannel` (which may outlive the producer and
    `RouterService` while the consumer drains buffered chunks). Passing
    `tracker.stop_token()` as `extra_stop` to `SseSender` guarantees zero
    use-after-free while still waking blocked `send()` calls immediately on
    `RouterService.on_shard_shutdown`.
    """
    if case .some(ref tr) = tracker:
        var tr_tok = Pointer(to=tr).unsafe_mut_cast[True]()[].stop_token()
        if tr_tok.stop_possible():
            return (parent_stop.copy(), tr_tok^)
    return (parent_stop.copy(), StopToken())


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
            HeaderId.X_ACCEL_BUFFERING,
            Bytes(),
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
            MutPointer[ShardStreamTracker, MutUnsafeUntrackedOrigin]
        ] = None,
    ) -> Tuple[Sse, SseSender]:
        """Creates an `(Sse, SseSender)` pair backed by Tier-1 `BodyChannel`."""
        var retained = _retain_tracker_ptr(tracker)
        var primary_stop, extra_stop = _select_sse_stops(parent_stop, retained)
        var tx, body = BodyChannel.create(
            capacity=capacity, stop_token=primary_stop
        )
        return (Sse(body^), SseSender(tx^, extra_stop, retained^))

    @staticmethod
    def channel[
        I: Io
    ](
        mut io: I,
        capacity: Int = 16,
        parent_stop: StopToken = StopToken(),
        tracker: Optional[
            MutPointer[ShardStreamTracker, MutUnsafeUntrackedOrigin]
        ] = None,
    ) -> Tuple[Sse, SseSender]:
        """Creates an `(Sse, SseSender)` pair bound to `io`'s shard worker."""
        var retained = _retain_tracker_ptr(tracker)
        var primary_stop, extra_stop = _select_sse_stops(parent_stop, retained)
        var tx, body = BodyChannel.open(
            io, capacity=capacity, stop_token=primary_stop
        )
        return (Sse(body^), SseSender(tx^, extra_stop, retained^))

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
            MutPointer[ShardStreamTracker, MutUnsafeUntrackedOrigin]
        ] = None,
        usable_stack_bytes: Int = 0,
    ) raises WebError -> Self:
        """Spawns a tracked SSE producer fiber via `AnyIo.spawn_task` with full `BodyChannel` abort safety.
        """
        var retained = _retain_tracker_ptr(tracker)
        var primary_stop, extra_stop = _select_sse_stops(parent_stop, retained)
        var tx, body = BodyChannel.open(
            io, capacity=capacity, stop_token=primary_stop
        )
        var sse = Sse(body^)
        var sender = SseSender(tx^, extra_stop, retained.copy())
        try:
            spawn_tracked_task[_SseTaskPayload[F], _sse_spawn_entry[F]](
                io,
                _SseTaskPayload[F](producer^, sender^),
                retained^,
                usable_stack_bytes,
            )
        except err:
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
        """Spawns an SSE producer fiber tied to `WebContext`'s `WebIo` and `ShardStreamTracker`.

        Checks `ctx.stop_token` synchronously before spawning, without binding
        request-scoped middleware stop tokens (e.g. stack-pinned
        `TimeoutStopGuard`) into the long-lived `BodyChannel`. Client
        disconnect cancels via `BodyChannel`'s `peer_stop_token()`, and shard
        shutdown cancels via `ShardStreamTracker`.
        """
        if ctx.stop_token.stop_requested():
            raise WebError.simple(WebErrorCode.TIMEOUT, "request cancelled")
        return Self.spawn(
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
