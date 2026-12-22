"""Unit & `SimProactor` tests for Server-Sent Events (`sse.mojo`), including abort/disconnect wakeup & 0-FD leak checks."""

from std.atomic import Atomic, Ordering
from std.collections import List
from std.memory import MutPointer, Pointer
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import (
    Duration,
    FiberIo,
    SockAddr,
    StopSource,
    StopToken,
    sim_run,
)
from perno.bytes import Bytes
from perno import TcpListener, TcpStream
from perno.spi import Io, IoGroup
from perno.spi import SimProactor
from perno.service import Service
from perno_http import (
    DateCache,
    HeaderId,
    Request,
    Response,
    ServerConfig,
    StatusCode,
)
from perno_web.error import WebErrorCode
from perno_web.extract import ShardStreamTracker, WebIo
from perno_web.router import App, RouterService, WebContext
from perno_web.server import serve_listener
from perno_web.sse import Sse, SseEvent, SseSender


def test_sse_event_formatting_and_validation() raises:
    var ev = (
        SseEvent()
        .comment("hello")
        .event("update")
        .id("42")
        .retry(Duration.ms(1500))
        .data("line1\nline2\r\nline3")
    )
    var expected = String(
        ": hello\n"
        "event: update\n"
        "id: 42\n"
        "retry: 1500\n"
        "data: line1\n"
        "data: line2\n"
        "data: line3\n\n"
    )
    assert_equal(ev.encode(), Bytes.copy_from(expected.as_bytes()))

    # Reject CR/LF in event: and id:
    var bad_ev = False
    try:
        _ = SseEvent().event("bad\nevent")
    except err:
        bad_ev = err.code == WebErrorCode.BAD_REQUEST
    assert_true(bad_ev)

    var bad_ev_cr = False
    try:
        _ = SseEvent().event("bad\revent")
    except err:
        bad_ev_cr = err.code == WebErrorCode.BAD_REQUEST
    assert_true(bad_ev_cr)

    var bad_id = False
    try:
        _ = SseEvent().id("id\r\n1")
    except err:
        bad_id = err.code == WebErrorCode.BAD_REQUEST
    assert_true(bad_id)

    var bad_id_nul = False
    try:
        _ = SseEvent().id(String("id", String(unsafe_from_utf8=[UInt8(0)])))
    except err:
        bad_id_nul = err.code == WebErrorCode.BAD_REQUEST
    assert_true(bad_id_nul)

    # Response headers check
    var sse, sender = Sse.channel()
    var resp = sse^.into_response()
    assert_equal(resp.status, StatusCode.OK)
    assert_true(resp.body.is_stream())
    assert_equal(
        resp.header(HeaderId.CONTENT_TYPE).value(),
        Bytes.from_static("text/event-stream; charset=utf-8"),
    )
    assert_equal(
        resp.header(HeaderId.CACHE_CONTROL).value(),
        Bytes.from_static("no-cache"),
    )
    assert_equal(
        resp.header("x-accel-buffering").value(),
        Bytes.from_static("no"),
    )
    sender^.close()
    resp.take_body().abort()


struct _SseSrvArg(Deinitable, Movable):
    var listener: TcpListener
    var svc: MutPointer[RouterService, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        var listener: TcpListener,
        svc: MutPointer[RouterService, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        tok: StopToken,
    ):
        self.listener = listener^
        self.svc = svc
        self.dc = dc
        self.tok = tok.copy()

    def into_listener(deinit self) -> TcpListener:
        return self.listener^


def _sse_srv_entry(mut sio: FiberIo[SimProactor], var a: _SseSrvArg) raises:
    var svcp = a.svc
    var dcp = a.dc
    var tok = a.tok.copy()
    serve_listener(
        sio,
        a^.into_listener(),
        svcp[],
        dcp[],
        ServerConfig(),
        tok,
        usable_stack_bytes=256 * 1024,
    )


def test_sse_sim_proactor_stream_and_abort_disconnect() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        var producer_woke_on_abort = Atomic[UInt8](0)
        var woke_ptr = Pointer(to=producer_woke_on_abort).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var events_sent_before_abort = Atomic[Int](0)
        var sent_ptr = Pointer(to=events_sent_before_abort).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var tracker_holder = Optional[ShardStreamTracker](None)
        var tph_ptr = Pointer(to=tracker_holder).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        var tph1 = tph_ptr

        def _normal_sse(
            mut ctx: WebContext[WebIo],
        ) raises {var tph1} -> Response:
            if not Bool(tph1[]):
                if case .some(tp) = ctx.stream_tracker():
                    tph1[] = Optional(tp[].copy())

            def _prod(mut wio: WebIo, mut sender: SseSender) raises:
                sender.send(wio, SseEvent().event("msg").id("1").data("alpha"))
                sender.send(
                    wio, SseEvent().event("msg").id("2").data("beta\ngamma")
                )

            return Sse.spawn_ctx(ctx, _prod, capacity=4).into_response()

        var wp0 = woke_ptr
        var sp0 = sent_ptr
        var tph2 = tph_ptr

        def _blocked_sse(
            mut ctx: WebContext[WebIo],
        ) raises {var wp0, var sp0, var tph2} -> Response:
            if not Bool(tph2[]):
                if case .some(tp) = ctx.stream_tracker():
                    tph2[] = Optional(tp[].copy())

            var wp = wp0
            var sp = sp0

            def _prod(
                mut wio: WebIo, mut sender: SseSender
            ) raises {var wp, var sp}:
                # Capacity=1: send until backpressured, then wait for client disconnect abort
                var count = 0
                while count < 1000:
                    try:
                        sender.send(wio, SseEvent().data("chunk"))
                        count += 1
                        sp[].store(count)
                    except:
                        wp[].store(1)
                        break

            # Small capacity=1 forces send() to block quickly when client stops reading
            return Sse.spawn_ctx(ctx, _prod, capacity=1).into_response()

        var app = App()
        app.get_ctx("/events", _normal_sse)
        app.get_ctx("/blocked", _blocked_sse)
        var svc = app^.into_service()
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        var tok = stop_src.token()
        var sarg = _SseSrvArg(
            listener^,
            Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            tok,
        )
        grp.spawn(io, sarg^, _sse_srv_entry, usable_stack_bytes=256 * 1024)

        # 1. Normal SSE stream over HTTP/1.1
        var tcp1 = TcpStream.connect(io, addr)
        with tcp1^.closing(io) as c1:
            var req1 = String(
                "GET /events HTTP/1.1\r\nHost: localhost\r\nConnection:"
                " close\r\n\r\n"
            )
            _ = c1[].send_all(io, req1.as_bytes())
            var wire = List[UInt8]()
            var tmp = List[UInt8](capacity=4096)
            tmp.resize(4096, UInt8(0))
            while True:
                var n = c1[].read(io, Span(tmp))
                if n <= 0:
                    break
                for i in range(n):
                    wire.append(tmp[i])
            var s = String(from_utf8_lossy=Span(wire))
            assert_true(Bool(s.find("text/event-stream; charset=utf-8")))
            assert_true(Bool(s.find("event: msg\nid: 1\ndata: alpha\n\n")))
            assert_true(
                Bool(s.find("event: msg\nid: 2\ndata: beta\ndata: gamma\n\n"))
            )

        # 2. Client disconnect while producer is blocked in channel.send()
        var tcp2 = TcpStream.connect(io, addr)
        var req2 = String("GET /blocked HTTP/1.1\r\nHost: localhost\r\n\r\n")
        _ = tcp2.send_all(io, req2.as_bytes())
        # Yield/sleep briefly so server enters _prod and blocks on channel.send()
        for _ in range(10):
            io.io_yield()
        # Abruptly close client socket (disconnect)
        tcp2^.close(io)

        # Pump yields / wait for ShardStreamTracker to verify producer wakes immediately!
        if case .some(ref tr) = tracker_holder:
            var deadline_ticks = 0
            while producer_woke_on_abort.load() == 0 and deadline_ticks < 200:
                io.io_sleep_ns(UInt64(1_000_000))
                deadline_ticks += 1
            assert_equal(producer_woke_on_abort.load(), UInt8(1))
            assert_true(events_sent_before_abort.load() < 1000)
            Pointer(to=tr).unsafe_mut_cast[True]()[].wait_all(io)

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = svc^
        _ = dc^
        _ = tok^

    _ = sim_run(_entry, seed=77, strict_fds=True)


def test_sse_router_drop_before_producer_finish_asan() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        var finished = Atomic[UInt8](0)
        var fin_ptr = Pointer(to=finished).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        var fp0 = fin_ptr

        def _sse_route(
            mut ctx: WebContext[WebIo],
        ) raises {var fp0} -> Response:
            var fp = fp0

            def _prod(mut wio: WebIo, mut sender: SseSender) raises {var fp}:
                sender.send(wio, SseEvent().data("first"))
                io_sleep_wrapper(wio, Duration.ms(5))
                try:
                    sender.send(wio, SseEvent().data("second"))
                except:
                    pass
                fp[].store(1)

            return Sse.spawn_ctx(ctx, _prod, capacity=2).into_response()

        var app = App()
        app.get_ctx("/sse", _sse_route)
        var svc = app^.into_service()
        var tok = StopToken()
        var resp = svc.call(io, Request.get("/sse"), tok)
        assert_equal(resp.status, StatusCode.OK)

        # Drop RouterService / _ShardRuntime BEFORE the producer fiber finishes!
        _ = svc^

        var collected = resp.take_body().collect(io)
        assert_true(
            Bool(
                String(from_utf8_lossy=collected.as_span()).find("data: first")
            )
        )
        assert_true(
            Bool(
                String(from_utf8_lossy=collected.as_span()).find("data: second")
            )
        )
        var ticks = 0
        while finished.load() == 0 and ticks < 100:
            io.io_sleep_ns(UInt64(1_000_000))
            ticks += 1
        assert_equal(finished.load(), UInt8(1))

    _ = sim_run(_entry, seed=99, strict_fds=True)


def io_sleep_wrapper(mut wio: WebIo, d: Duration):
    try:
        wio.io_sleep_ns(d.as_ns())
    except:
        pass


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
