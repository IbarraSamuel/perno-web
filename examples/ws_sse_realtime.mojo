"""Example 3: Real-time WebSockets (HTTP/1.1 `101` + RFC 8441 HTTP/2 Extended CONNECT w/ `permessage-deflate` & `WsHeartbeat`, `WsConfig.close_timeout`, `recv_with`, `into_split(io)`) & `BodyChannel` SSE."""

from std.collections import Array, List
from std.memory import MutPointer, Pointer
from std.testing import assert_equal, assert_true

from perno import (
    Duration,
    FiberIo,
    IoGroup,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    TcpStream,
    run,
    sim_run,
)
from perno.bytes import Bytes, BytesMut
from perno.service import Service
from perno.spi import DefaultProactor, SimProactor
from perno_http import (
    BodyChannel,
    DateCache,
    HeaderId,
    Method,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    Uri,
    Version,
)
from perno_http.spi import H2ExtendedConnectProtocol
from perno_web import (
    App,
    MethodFilter,
    Router,
    Sse,
    SseEvent,
    SseSender,
    WebContext,
    WebSocket,
    WebSocketUpgrade,
    WsCloseCode,
    WsConfig,
    WsMessage,
)
from perno_web.spi import (
    WS_OPCODE_TEXT,
    PerMessageDeflateConfig,
    RouterService,
    WebIo,
    WsFrameCodec,
    WsHeartbeat,
    WsHeartbeatConfig,
    serve_listener,
)


def _ws_echo(var ws: WebSocketUpgrade) -> Response:
    def _on_ws(mut io: WebIo, var sock: WebSocket) raises:
        # Bounded per-message receive timeout + slab-backed full-duplex split.
        var first_opt = sock.recv_with(io, timeout=Duration.secs(2))
        if first_opt:
            var first = first_opt.unsafe_take()
            if first.is_text() or first.is_binary():
                sock.send(io, first)
        var rx, tx = sock^.into_split(io)
        while True:
            var msg_opt = rx.recv_with(io, timeout=Duration.secs(2))
            if not msg_opt:
                break
            var msg = msg_opt.unsafe_take()
            if msg.is_text() or msg.is_binary():
                tx.send(io, msg)
            elif msg.is_close():
                tx.close_frame(io, WsCloseCode.NORMAL, "bye")
                break
        rx^.close(io)
        tx^.close(io)

    var cfg = WsConfig(close_timeout=Duration.secs(2))
    return ws^.with_config(cfg).on_upgrade(_on_ws)


def _sse_stream(mut ctx: WebContext[WebIo]) raises -> Response:
    def _producer(mut wio: WebIo, mut sender: SseSender) raises:
        sender.send(wio, SseEvent().event("tick").id("1").data("hello-sse"))
        sender.send(wio, SseEvent().event("tick").id("2").data("done"))

    return Sse.spawn_ctx(ctx, _producer, capacity=4).into_response()


struct _RtSrvArg(Deinitable, Movable):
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


def _serve_rt(mut io: FiberIo[DefaultProactor], var a: _RtSrvArg) raises:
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


def main() raises:
    def _entry(mut io: FiberIo[DefaultProactor]) raises -> Bool:
        var app = App()
        app.get("/ws", _ws_echo)
        app.get_ctx("/events", _sse_stream)
        var svc = app^.into_service()
        var dc = DateCache()

        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _RtSrvArg(
                listener^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                stop_src.token(),
            ),
            _serve_rt,
            usable_stack_bytes=256 * 1024,
        )

        # 1. WebSocket upgrade + SIMD-unmasked echo (both pre-split and split) + close handshake
        var ws_tcp = TcpStream.connect(io, addr)
        with ws_tcp^.closing(io) as cli:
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
                "realtime-1".as_bytes(),
                Optional(mask.copy()),
            )
            WsFrameCodec.encode_frame(
                wire,
                True,
                WS_OPCODE_TEXT,
                "realtime-split".as_bytes(),
                Optional(mask.copy()),
            )
            WsFrameCodec.encode_message(
                wire, WsMessage.close(1000, "bye"), Optional(mask.copy())
            )
            _ = cli[].send_all(io, wire.as_span())

            var acc = List[UInt8]()
            var tmp = List[UInt8](capacity=4096)
            tmp.resize(4096, UInt8(0))
            while True:
                var n = cli[].read(io, Span(tmp))
                if n <= 0:
                    break
                for i in range(n):
                    acc.append(tmp[i])

            var raw_str = String(from_utf8_lossy=Span(acc))
            var hdr_end = raw_str.find("\r\n\r\n")
            assert_true(Bool(hdr_end))
            assert_true(Bool(raw_str.find("101 Switching Protocols")))

            var cli_codec = WsFrameCodec(WsConfig(), is_server=False)
            var off = hdr_end.value() + 4
            cli_codec.feed(
                Span(acc).unsafe_subspan(offset=off, length=len(acc) - off)
            )
            var m1_opt = cli_codec.next_message()
            var m1 = m1_opt.unsafe_take()
            assert_true(m1.is_text())
            assert_equal(m1.as_text(), "realtime-1")
            var m2_opt = cli_codec.next_message()
            var m2 = m2_opt.unsafe_take()
            assert_true(m2.is_text())
            assert_equal(m2.as_text(), "realtime-split")
            var m3_opt = cli_codec.next_message()
            var m3 = m3_opt.unsafe_take()
            assert_true(m3.is_close())
            assert_equal(m3.close_code, WsCloseCode.NORMAL)

        # 2. Tier-1 BodyChannel SSE stream
        var sse_tcp = TcpStream.connect(io, addr)
        with sse_tcp^.closing(io) as cli2:
            var sse_req = String(
                "GET /events HTTP/1.1\r\nHost: localhost\r\nConnection:"
                " close\r\n\r\n"
            )
            _ = cli2[].send_all(io, sse_req.as_bytes())
            var acc2 = List[UInt8]()
            var tmp2 = List[UInt8](capacity=4096)
            tmp2.resize(4096, UInt8(0))
            while True:
                var n = cli2[].read(io, Span(tmp2))
                if n <= 0:
                    break
                for i in range(n):
                    acc2.append(tmp2[i])
            var sse_wire = String(from_utf8_lossy=Span(acc2))
            assert_true(Bool(sse_wire.find("text/event-stream; charset=utf-8")))
            assert_true(
                Bool(sse_wire.find("event: tick\nid: 1\ndata: hello-sse"))
            )
            assert_true(Bool(sse_wire.find("event: tick\nid: 2\ndata: done")))

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        svc.on_shard_shutdown(io)
        _ = svc^
        _ = dc^
        return True

    _ = run(_entry)

    # 3. RFC 8441 HTTP/2 Extended CONNECT WebSockets + RFC 7692 permessage-deflate + WsHeartbeat
    def _h2_ws_entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        def _h2_ws_echo(mut wio: WebIo, var ws: WebSocket) raises:
            var hb = WsHeartbeat.start(
                wio,
                WsHeartbeatConfig(
                    ping_interval=Duration.secs(10),
                    pong_timeout=Duration.secs(30),
                ),
            )
            while True:
                var msg_opt = hb.next_message(ws, wio)
                if not msg_opt:
                    break
                var msg = msg_opt.unsafe_take()
                if msg.is_text():
                    ws.send_text(wio, String("h2:", msg.as_text()))
                elif msg.is_close():
                    break

        def _h2_ws_route(var up: WebSocketUpgrade) raises -> Response:
            assert_true(up.is_h2)
            var u2 = up^.permessage_deflate(
                PerMessageDeflateConfig(enabled=True)
            )
            return u2^.on_upgrade(_h2_ws_echo)

        var r = Router()
        r.route(MethodFilter.CONNECT, "/ws-h2", _h2_ws_route)
        var app = App(r^)
        var svc = app^.into_service()
        var tok = StopToken()

        # RFC 8441: H2 Extended CONNECT carries `:protocol=websocket` + `Sec-WebSocket-Version: 13`
        # without requiring `Sec-WebSocket-Key`.
        var req_tx, req_body = BodyChannel.open(io, capacity=8)
        var req = Request(
            Method.CONNECT,
            Uri.parse(Bytes.from_static("/ws-h2")),
            version=Version.HTTP_2_0,
            body=req_body^,
        )
        req.headers.append(HeaderId.SEC_WEBSOCKET_VERSION, "13")
        req.headers.append(
            HeaderId.SEC_WEBSOCKET_EXTENSIONS, "permessage-deflate"
        )
        _ = req.extensions.insert(
            H2ExtendedConnectProtocol(Bytes.from_static("websocket"))
        )

        var resp = svc.call(io, req^, tok)
        assert_equal(resp.status, StatusCode.OK)
        var ext_resp = resp.headers.get_span(HeaderId.SEC_WEBSOCKET_EXTENSIONS)
        assert_true(Bool(ext_resp))
        assert_true(
            "permessage-deflate" in String(unsafe_from_utf8=ext_resp.value())
        )

        var mask: Array[UInt8, 4] = [0x12, 0x34, 0x56, 0x78]
        var wire = BytesMut()
        WsFrameCodec.encode_frame(
            wire,
            True,
            WS_OPCODE_TEXT,
            "rfc8441-hello".as_bytes(),
            Optional(mask.copy()),
        )
        WsFrameCodec.encode_message(
            wire, WsMessage.close(1000, "done"), Optional(mask.copy())
        )
        req_tx.send_data(io, wire^.freeze())
        req_tx.close()

        var out_bytes = resp.take_body().collect(io)
        var cli_codec = WsFrameCodec(WsConfig(), is_server=False)
        cli_codec.feed(out_bytes.as_span())
        var m1_opt = cli_codec.next_message()
        assert_true(Bool(m1_opt))
        var m1 = m1_opt.unsafe_take()
        assert_true(m1.is_text())
        assert_equal(m1.as_text(), "h2:rfc8441-hello")

        svc.on_shard_shutdown(io)
        return True

    var h2_res = sim_run(_h2_ws_entry, seed=502, strict_fds=True)
    assert_true(h2_res.value)
    assert_true(h2_res.zero_leaks)
    print("ws_sse_realtime example OK")
