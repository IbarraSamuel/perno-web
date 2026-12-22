"""Regression test for `WebIo` `Io.io_spawn_raw` / `io_spawn_raw_with_stack` (`IoGroup.for_io(wio)`).

Reproduces a SIGSEGV where `WebIo` forwards `IoGroup`'s `IoSpawnEntryFn` directly
to `FiberIo[P]`, passing `MutPointer[FiberIo[P]]` instead of `MutPointer[WebIo]`
to `_group_task_entry_arg_e[WebIo, ...]`.
"""

from std.collections import Array, List
from std.memory import MutPointer, Pointer
from std.testing import TestSuite, assert_equal, assert_true

from perno import (
    FiberIo,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    TcpStream,
    sim_run,
)
from perno.bytes import BytesMut
from perno.spi import Io, IoGroup
from perno.spi import SimProactor
from perno.service import Service
from perno_http import DateCache, Response, ServerConfig
from perno_web import (
    App,
    WebSocket,
    WebSocketUpgrade,
    WsCloseCode,
    WsConfig,
    WsMessage,
)
from perno_web.extract import WebIo
from perno_web.router import RouterService
from perno_web.server import serve_listener
from perno_web.spi import WS_OPCODE_TEXT, WsFrameCodec
from perno_web.ws import WsWriteHalf


def _child_default_stack(mut wio: WebIo, val: Int) raises:
    wio.io_yield()
    assert_equal(val, 42)


def _child_custom_stack(mut wio: WebIo, val: Int) raises:
    wio.io_yield()
    assert_equal(val, 99)


def test_webio_iogroup_spawn_raw_and_custom_stack() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var wio = WebIo.from_io(io)
        var grp = IoGroup.for_io(wio)
        grp.spawn(wio, 42, _child_default_stack)
        grp.spawn(
            wio,
            99,
            _child_custom_stack,
            usable_stack_bytes=128 * 1024,
        )
        grp^.wait_all_raising(wio)
        return True

    var res = sim_run(_entry, strict_fds=True)
    assert_true(res.value)
    assert_equal(res.open_fds, 0)


@fieldwise_init
struct _WsWriteHalfArg(Deinitable, Movable):
    var whp: MutPointer[WsWriteHalf, MutUnsafeUntrackedOrigin]
    var tok: StopToken


def _ws_writer_fiber(mut wio: WebIo, var arg: _WsWriteHalfArg) raises:
    for i in range(5):
        if arg.tok.stop_requested():
            break
        arg.whp[].send_text(wio, String("srv-", i))
        wio.io_yield()


def _ws_iogroup_split_handler(var ws: WebSocketUpgrade) -> Response:
    def _on_ws(mut wio: WebIo, var sock: WebSocket) raises:
        var rh, wh = sock^.into_split(wio)
        var wh_box = List[WsWriteHalf]()
        wh_box.append(wh^)
        var wh_ptr = Pointer(to=wh_box[0]).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(wio)
        grp.spawn(
            wio,
            _WsWriteHalfArg(wh_ptr, tok.copy()),
            _ws_writer_fiber,
            usable_stack_bytes=128 * 1024,
        )
        while True:
            var m_opt = rh.recv(wio)
            if not m_opt:
                break
            if m_opt.unsafe_take().is_close():
                break
        _ = stop_src.request_stop(wio.worker())
        _ = grp^.wait_all(wio)
        wh_ptr[].close_frame(wio, WsCloseCode.NORMAL)
        rh^.close(wio)
        var wh_owned = wh_box.pop()
        wh_owned^.close(wio)

    return ws^.on_upgrade(_on_ws)


struct _RegSrvArg[S: Service & Copyable & Deinitable](Deinitable, Movable):
    var listener: TcpListener
    var svc: MutPointer[Self.S, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        var listener: TcpListener,
        svc: MutPointer[Self.S, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        tok: StopToken,
    ):
        self.listener = listener^
        self.svc = svc
        self.dc = dc
        self.tok = tok.copy()

    def into_listener(deinit self) -> TcpListener:
        return self.listener^


def _reg_srv_entry[
    S: Service & Copyable & Deinitable
](mut io: FiberIo[SimProactor], var a: _RegSrvArg[S]) raises:
    var svcp = a.svc
    var dcp = a.dc
    var tok = a.tok.copy()
    serve_listener(
        io,
        a^.into_listener(),
        svcp[],
        dcp[],
        ServerConfig(),
        tok,
        usable_stack_bytes=256 * 1024,
    )


def test_websocket_into_split_iogroup_full_duplex() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var app = App()
        app.get("/ws", _ws_iogroup_split_handler)
        var svc = app^.into_service()
        var dc = DateCache()

        var l = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = l.local_addr()
        var ss = StopSource()
        var tok = ss.token()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _RegSrvArg(
                l^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _reg_srv_entry[RouterService],
            usable_stack_bytes=256 * 1024,
        )

        try:
            var t = TcpStream.connect(io, addr)
            with t^.closing(io) as c:
                var mask: Array[UInt8, 4] = [0x11, 0x22, 0x33, 0x44]
                var wire = BytesMut()
                wire.extend(
                    String(
                        "GET /ws HTTP/1.1\r\n"
                        "Host: localhost\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        "Sec-WebSocket-Version: 13\r\n"
                        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                    ).as_bytes()
                )
                WsFrameCodec.encode_frame(
                    wire,
                    True,
                    WS_OPCODE_TEXT,
                    "hello".as_bytes(),
                    Optional(mask.copy()),
                )
                _ = c[].send_all(io, wire.as_span())

                var rbuf = List[UInt8]()
                var tmp = List[UInt8](capacity=4096)
                tmp.resize(4096, UInt8(0))
                var codec = WsFrameCodec(WsConfig(), is_server=False)
                var hs_done = False
                var got = 0
                while got < 5:
                    var n = c[].read(io, Span(tmp))
                    if n <= 0:
                        break
                    for m in range(n):
                        rbuf.append(tmp[m])
                    if not hs_done:
                        var rstr = String(from_utf8_lossy=Span(rbuf))
                        if case .some(idx) = rstr.find("\r\n\r\n"):
                            var off = idx + 4
                            hs_done = True
                            if off < len(rbuf):
                                codec.feed(
                                    Span(rbuf).unsafe_subspan(
                                        offset=off, length=len(rbuf) - off
                                    )
                                )
                    else:
                        codec.feed(Span(tmp).unsafe_subspan(offset=0, length=n))
                    if hs_done:
                        while True:
                            var mo = codec.next_message()
                            if not mo:
                                break
                            if mo.unsafe_take().is_text():
                                got += 1
                assert_equal(got, 5)
                var cb = BytesMut()
                WsFrameCodec.encode_message(
                    cb, WsMessage.close(1000, "done"), Optional(mask.copy())
                )
                _ = c[].send_all(io, cb.as_span())
                while True:
                    var n = c[].read(io, Span(tmp))
                    if n <= 0:
                        break
        except err:
            _ = ss.request_stop(io.worker())
            _ = grp^.wait_all(io)
            _ = tok^
            _ = svc^
            _ = dc^
            raise err

        _ = ss.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = tok^
        _ = svc^
        _ = dc^
        return True

    var res = sim_run(_entry, strict_fds=True)
    assert_true(res.value)
    assert_equal(res.open_fds, 0)
    assert_true(res.zero_leaks)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
