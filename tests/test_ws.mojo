"""Unit & `SimProactor` tests for RFC 6455 WebSockets (`ws.mojo`)."""

from std.collections import Array, List
from std.memory import MutPointer, Pointer
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import Duration, FiberIo, SockAddr, StopSource, StopToken, sim_run
from perno.bytes import Bytes, BytesMut
from perno import TcpListener, TcpStream
from perno.spi import EagerIo, Io, IoGroup
from perno.spi import SimProactor
from perno.service import Service
from perno_http import (
    ArcConnectionInfo,
    Body,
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
from perno_tls import TlsConnectionInfo, TlsVersion
from perno_http.spi import H2ExtendedConnectProtocol
from perno_ws import WsHeartbeatConfig
from perno_web.error import WebErrorCode
from perno_web.extract import WebIo
from perno_web.router import App, MethodFilter, Router, RouterService
from perno_web.server import serve_listener
from perno_web.ws import (
    WS_OPCODE_BINARY,
    WS_OPCODE_CLOSE,
    WS_OPCODE_CONTINUATION,
    WS_OPCODE_PING,
    WS_OPCODE_TEXT,
    PerMessageDeflateConfig,
    WebSocket,
    WebSocketUpgrade,
    WsCloseCode,
    WsCodecError,
    WsConfig,
    WsFrameCodec,
    WsHeartbeat,
    WsMessage,
    base64_decode,
    base64_encode,
    compute_ws_accept,
    sha1,
)


def _to_hex(data: Span[UInt8, _]) -> String:
    comptime hex = "0123456789abcdef"
    var hb = hex.as_bytes()
    var out = List[UInt8](capacity=len(data) * 2)
    for i in range(len(data)):
        out.append(hb[Int(data[i] >> 4)])
        out.append(hb[Int(data[i] & 0xF)])
    return String(unsafe_from_utf8=Span(out))


def test_sha1_base64_and_rfc6455_accept() raises:
    # FIPS 180-4 SHA-1 vectors
    var d_empty = sha1(Span[UInt8, ImmStaticOrigin]())
    assert_equal(
        _to_hex(Span(d_empty)), "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    )
    var d_abc = sha1("abc".as_bytes())
    assert_equal(
        _to_hex(Span(d_abc)), "a9993e364706816aba3e25717850c26c9cd0d89d"
    )
    var d_long = sha1(
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".as_bytes()
    )
    assert_equal(
        _to_hex(Span(d_long)), "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    )

    # RFC 4648 Base64 vectors
    assert_equal(base64_encode("foobar".as_bytes()), "Zm9vYmFy")
    assert_equal(base64_encode("foob".as_bytes()), "Zm9vYg==")
    assert_equal(base64_encode("fooba".as_bytes()), "Zm9vYmE=")
    var dec = base64_decode("Zm9vYmE=".as_bytes())
    assert_equal(String(unsafe_from_utf8=Span(dec)), "fooba")

    # Reject bad base64
    var bad_b64 = False
    try:
        _ = base64_decode("abc".as_bytes())
    except:
        bad_b64 = True
    assert_true(bad_b64)

    # RFC 6455 Section 1.3 test vector
    assert_equal(
        compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ==".as_bytes()),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
    )


def test_ws_frame_codec_security_and_fragmentation() raises:
    var mask: Array[UInt8, 4] = [0x37, 0xFA, 0x21, 0x3D]

    # 1. Valid masked text frame fed 1 byte at a time
    var codec = WsFrameCodec(WsConfig(), is_server=True)
    var wire = BytesMut()
    WsFrameCodec.encode_frame(
        wire, True, WS_OPCODE_TEXT, "hello-ws".as_bytes(), Optional(mask.copy())
    )
    var wsp = wire.as_span()
    for i in range(len(wsp) - 1):
        codec.feed(wsp.unsafe_subspan(offset=i, length=1))
        assert_false(Bool(codec.next_message()))
    codec.feed(wsp.unsafe_subspan(offset=len(wsp) - 1, length=1))
    var msg_opt = codec.next_message()
    var msg = msg_opt.unsafe_take()
    assert_true(msg.is_text())
    assert_equal(msg.as_text(), "hello-ws")

    # 2. Fragmented text + interleaved PING
    var frag = BytesMut()
    WsFrameCodec.encode_frame(
        frag, False, WS_OPCODE_TEXT, "Hel".as_bytes(), Optional(mask.copy())
    )
    WsFrameCodec.encode_frame(
        frag, True, WS_OPCODE_PING, "p!".as_bytes(), Optional(mask.copy())
    )
    WsFrameCodec.encode_frame(
        frag,
        True,
        WS_OPCODE_CONTINUATION,
        "lo".as_bytes(),
        Optional(mask.copy()),
    )
    codec.feed(frag.as_span())
    var m_ping_opt = codec.next_message()
    var m_ping = m_ping_opt.unsafe_take()
    assert_true(m_ping.is_ping())
    assert_equal(m_ping.data, Bytes.from_static("p!"))
    var m_txt_opt = codec.next_message()
    var m_txt = m_txt_opt.unsafe_take()
    assert_true(m_txt.is_text())
    assert_equal(m_txt.as_text(), "Hello")

    # 3. Unmasked client frame rejected with 1002
    var unmasked = BytesMut()
    WsFrameCodec.encode_frame(
        unmasked, True, WS_OPCODE_TEXT, "hi".as_bytes(), None
    )
    var c_unmask = WsFrameCodec(WsConfig(), is_server=True)
    c_unmask.feed(unmasked.as_span())
    var unmask_code: UInt16 = 0
    try:
        _ = c_unmask.next_message()
    except err:
        unmask_code = err.close_code
    assert_equal(unmask_code, WsCloseCode.PROTOCOL_ERROR)

    # 4. RSV1 != 0 rejected with 1002
    var rsv_codec = WsFrameCodec(WsConfig(), is_server=True)
    var rsv_buf: Array[UInt8, 6] = [0xC1, 0x80, 1, 2, 3, 4]
    rsv_codec.feed(Span(rsv_buf))
    var rsv_code: UInt16 = 0
    try:
        _ = rsv_codec.next_message()
    except err:
        rsv_code = err.close_code
    assert_equal(rsv_code, WsCloseCode.PROTOCOL_ERROR)

    # 5. Control frame fragmented (FIN=0) or len > 125 rejected with 1002
    var ctrl_codec = WsFrameCodec(WsConfig(), is_server=True)
    var ctrl_frag: Array[UInt8, 6] = [0x09, 0x80, 1, 2, 3, 4]
    ctrl_codec.feed(Span(ctrl_frag))
    var ctrl_code: UInt16 = 0
    try:
        _ = ctrl_codec.next_message()
    except err:
        ctrl_code = err.close_code
    assert_equal(ctrl_code, WsCloseCode.PROTOCOL_ERROR)

    var ctrl_big_codec = WsFrameCodec(WsConfig(), is_server=True)
    var ctrl_big: Array[UInt8, 8] = [0x89, 0xFE, 0x00, 0x7E, 1, 2, 3, 4]
    ctrl_big_codec.feed(Span(ctrl_big))
    var ctrl_big_code: UInt16 = 0
    try:
        _ = ctrl_big_codec.next_message()
    except err:
        ctrl_big_code = err.close_code
    assert_equal(ctrl_big_code, WsCloseCode.PROTOCOL_ERROR)

    # 6. Unknown opcode rejected with 1002
    var unk_codec = WsFrameCodec(WsConfig(), is_server=True)
    var unk_buf: Array[UInt8, 6] = [0x83, 0x80, 1, 2, 3, 4]
    unk_codec.feed(Span(unk_buf))
    var unk_code: UInt16 = 0
    try:
        _ = unk_codec.next_message()
    except err:
        unk_code = err.close_code
    assert_equal(unk_code, WsCloseCode.PROTOCOL_ERROR)

    # 7. Invalid UTF-8 in TEXT frame rejected with 1007
    var utf8_codec = WsFrameCodec(WsConfig(), is_server=True)
    var bad_utf8: Array[UInt8, 2] = [0xFF, 0xFE]
    var bad_wire = BytesMut()
    WsFrameCodec.encode_frame(
        bad_wire,
        True,
        WS_OPCODE_TEXT,
        Span(bad_utf8),
        Optional(mask.copy()),
    )
    utf8_codec.feed(bad_wire.as_span())
    var utf8_code: UInt16 = 0
    try:
        _ = utf8_codec.next_message()
    except err:
        utf8_code = err.close_code
    assert_equal(utf8_code, WsCloseCode.INVALID_PAYLOAD)

    # 8. Invalid close codes rejected with 1002
    assert_true(WsCloseCode.is_valid_wire_code(1000))
    assert_true(WsCloseCode.is_valid_wire_code(4000))
    for bad_cc in [0, 999, 1004, 1005, 1006, 1015, 5000]:
        assert_false(WsCloseCode.is_valid_wire_code(UInt16(bad_cc)))
        var cc_codec = WsFrameCodec(WsConfig(), is_server=True)
        var cc_payload: Array[UInt8, 2] = [
            UInt8((bad_cc >> 8) & 0xFF),
            UInt8(bad_cc & 0xFF),
        ]
        var cc_wire = BytesMut()
        WsFrameCodec.encode_frame(
            cc_wire,
            True,
            WS_OPCODE_CLOSE,
            Span(cc_payload),
            Optional(mask.copy()),
        )
        cc_codec.feed(cc_wire.as_span())
        var got_cc: UInt16 = 0
        try:
            _ = cc_codec.next_message()
        except err:
            got_cc = err.close_code
        assert_equal(got_cc, WsCloseCode.PROTOCOL_ERROR)

    # 9. max_frame_bytes & max_message_bytes -> 1009
    var small_cfg = WsConfig(max_frame_bytes=8, max_message_bytes=12)
    var cap_codec = WsFrameCodec(small_cfg, is_server=True)
    var big_wire = BytesMut()
    WsFrameCodec.encode_frame(
        big_wire,
        True,
        WS_OPCODE_BINARY,
        "123456789".as_bytes(),
        Optional(mask.copy()),
    )
    cap_codec.feed(big_wire.as_span())
    var cap_code: UInt16 = 0
    try:
        _ = cap_codec.next_message()
    except err:
        cap_code = err.close_code
    assert_equal(cap_code, WsCloseCode.MESSAGE_TOO_BIG)

    var frag_cap_codec = WsFrameCodec(small_cfg, is_server=True)
    var fc_wire = BytesMut()
    WsFrameCodec.encode_frame(
        fc_wire,
        False,
        WS_OPCODE_BINARY,
        "1234567".as_bytes(),
        Optional(mask.copy()),
    )
    WsFrameCodec.encode_frame(
        fc_wire,
        True,
        WS_OPCODE_CONTINUATION,
        "1234567".as_bytes(),
        Optional(mask.copy()),
    )
    frag_cap_codec.feed(fc_wire.as_span())
    var fcap_code: UInt16 = 0
    try:
        _ = frag_cap_codec.next_message()
    except err:
        fcap_code = err.close_code
    assert_equal(fcap_code, WsCloseCode.MESSAGE_TOO_BIG)


def test_ws_handshake_validation_and_http2_reject() raises:
    def _ws_handler(var ws_in: WebSocketUpgrade) -> Response:
        var ws = ws_in^
        var allowed: Array[StaticString, 2] = ["chat", "json"]
        _ = ws.protocols(Span(allowed))

        def _on_ws(mut io: WebIo, var sock: WebSocket) raises:
            sock^.close(io)

        return ws^.on_upgrade(_on_ws)

    var app = App()
    app.get("/ws", _ws_handler)
    var svc = app^.into_service()
    var io = EagerIo()
    var tok = StopToken()

    # HTTP/2 rejected with 426 Upgrade Required
    var h2_req = (
        Request.builder()
        .uri("/ws")
        .version(Version.HTTP_2_0)
        .header(HeaderId.UPGRADE, "websocket")
        .header(HeaderId.CONNECTION, "Upgrade")
        .header(HeaderId.SEC_WEBSOCKET_VERSION, "13")
        .header(HeaderId.SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .build()
    )
    assert_equal(svc.call(io, h2_req^, tok).status, StatusCode.UPGRADE_REQUIRED)

    # Wrong key length -> 400
    var bad_key_req = (
        Request.builder()
        .uri("/ws")
        .header(HeaderId.UPGRADE, "websocket")
        .header(HeaderId.CONNECTION, "Upgrade")
        .header(HeaderId.SEC_WEBSOCKET_VERSION, "13")
        .header(HeaderId.SEC_WEBSOCKET_KEY, "short")
        .build()
    )
    assert_equal(svc.call(io, bad_key_req^, tok).status, StatusCode.BAD_REQUEST)

    # Valid handshake -> 101 with Sec-WebSocket-Accept & negotiated protocol
    var ok_req = (
        Request.builder()
        .uri("/ws")
        .header(HeaderId.UPGRADE, "WebSocket")
        .header(HeaderId.CONNECTION, "keep-alive, Upgrade")
        .header(HeaderId.SEC_WEBSOCKET_VERSION, "13")
        .header(HeaderId.SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-protocol", "other, chat")
        .build()
    )
    var ok_resp = svc.call(io, ok_req^, tok)
    assert_equal(ok_resp.status, StatusCode.SWITCHING_PROTOCOLS)
    assert_equal(
        ok_resp.header(HeaderId.SEC_WEBSOCKET_ACCEPT).value(),
        Bytes.from_static("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
    )
    assert_equal(
        ok_resp.header("sec-websocket-protocol").value(),
        Bytes.from_static("chat"),
    )


struct _WsSrvArg(Deinitable, Movable):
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


def _ws_srv_entry(mut sio: FiberIo[SimProactor], var a: _WsSrvArg) raises:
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


def _ws_echo_route(var ws: WebSocketUpgrade) -> Response:
    def _on_ws(mut io: WebIo, var sock: WebSocket) raises:
        while True:
            var msg_opt = sock.recv(io)
            if not msg_opt:
                break
            var msg = msg_opt.unsafe_take()
            if msg.is_text() or msg.is_binary():
                sock.send(io, msg)
            elif msg.is_close():
                break
        sock^.close(io)

    return ws^.on_upgrade(_on_ws)


def _ws_split_route(var ws: WebSocketUpgrade) -> Response:
    def _on_ws(mut io: WebIo, var sock: WebSocket) raises:
        var rh, wh = sock^.into_split(io)
        while True:
            var msg_opt = rh.recv(io)
            if not msg_opt:
                break
            var msg = msg_opt.unsafe_take()
            if msg.is_text():
                wh.send_text(io, String("split:", msg.as_text()))
            elif msg.is_ping():
                wh.send_pong(io, msg.as_bytes())
            elif msg.is_close():
                wh.close_frame(io, msg.close_code)
                break
        rh^.close(io)
        wh^.close(io)

    return ws^.on_upgrade(_on_ws)


def test_ws_sim_proactor_echo_ping_close_and_split() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises:
        var app = App()
        app.get("/ws", _ws_echo_route)
        app.get("/ws-split", _ws_split_route)
        var svc = app^.into_service()
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        var tok = stop_src.token()
        var sarg = _WsSrvArg(
            listener^,
            Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            tok,
        )
        grp.spawn(io, sarg^, _ws_srv_entry, usable_stack_bytes=256 * 1024)

        var mask: Array[UInt8, 4] = [0x12, 0x34, 0x56, 0x78]

        # 1. Echo + auto-pong + close handshake over UpgradedIo
        var tcp1 = TcpStream.connect(io, addr)
        with tcp1^.closing(io) as client:
            var req_bytes = String(
                "GET /ws HTTP/1.1\r\n"
                "Host: localhost\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            )
            var frame_buf = BytesMut()
            frame_buf.extend(req_bytes.as_bytes())
            WsFrameCodec.encode_frame(
                frame_buf,
                True,
                WS_OPCODE_PING,
                "hi".as_bytes(),
                Optional(mask.copy()),
            )
            WsFrameCodec.encode_frame(
                frame_buf,
                False,
                WS_OPCODE_TEXT,
                "perno".as_bytes(),
                Optional(mask.copy()),
            )
            WsFrameCodec.encode_frame(
                frame_buf,
                True,
                WS_OPCODE_CONTINUATION,
                "-ws".as_bytes(),
                Optional(mask.copy()),
            )
            WsFrameCodec.encode_message(
                frame_buf, WsMessage.close(1000, "bye"), Optional(mask.copy())
            )
            _ = client[].send_all(io, frame_buf.as_span())

            var resp_buf = List[UInt8]()
            var tmp = List[UInt8](capacity=4096)
            tmp.resize(4096, UInt8(0))
            while True:
                var n = client[].read(io, Span(tmp))
                if n <= 0:
                    break
                for i in range(n):
                    resp_buf.append(tmp[i])

            var raw_str = String(from_utf8_lossy=Span(resp_buf))
            var hdr_end = raw_str.find("\r\n\r\n")
            assert_true(Bool(hdr_end))
            var body_off = hdr_end.value() + 4
            assert_true(Bool(raw_str.find("101 Switching Protocols")))
            assert_true(Bool(raw_str.find("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")))

            var cli_codec = WsFrameCodec(WsConfig(), is_server=False)
            cli_codec.feed(
                Span(resp_buf).unsafe_subspan(
                    offset=body_off, length=len(resp_buf) - body_off
                )
            )
            var m1_opt = cli_codec.next_message()
            var m1 = m1_opt.unsafe_take()
            assert_true(m1.is_pong())
            assert_equal(m1.data, Bytes.from_static("hi"))
            var m2_opt = cli_codec.next_message()
            var m2 = m2_opt.unsafe_take()
            assert_true(m2.is_text())
            assert_equal(m2.as_text(), "perno-ws")
            var m3_opt = cli_codec.next_message()
            var m3 = m3_opt.unsafe_take()
            assert_true(m3.is_close())
            assert_equal(m3.close_code, WsCloseCode.NORMAL)

        # 2. Split full-duplex route test
        var tcp2 = TcpStream.connect(io, addr)
        with tcp2^.closing(io) as client2:
            var req2 = String(
                "GET /ws-split HTTP/1.1\r\n"
                "Host: localhost\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            )
            var f2 = BytesMut()
            f2.extend(req2.as_bytes())
            WsFrameCodec.encode_frame(
                f2,
                True,
                WS_OPCODE_TEXT,
                "duplex".as_bytes(),
                Optional(mask.copy()),
            )
            WsFrameCodec.encode_message(
                f2, WsMessage.close(1000, ""), Optional(mask.copy())
            )
            _ = client2[].send_all(io, f2.as_span())

            var rbuf2 = List[UInt8]()
            var tmp2 = List[UInt8](capacity=4096)
            tmp2.resize(4096, UInt8(0))
            while True:
                var n = client2[].read(io, Span(tmp2))
                if n <= 0:
                    break
                for i in range(n):
                    rbuf2.append(tmp2[i])
            var rstr2 = String(from_utf8_lossy=Span(rbuf2))
            var hend2 = rstr2.find("\r\n\r\n").value() + 4
            var cli2 = WsFrameCodec(WsConfig(), is_server=False)
            cli2.feed(
                Span(rbuf2).unsafe_subspan(
                    offset=hend2, length=len(rbuf2) - hend2
                )
            )
            var sm1_opt = cli2.next_message()
            var sm1 = sm1_opt.unsafe_take()
            assert_true(sm1.is_text())
            assert_equal(sm1.as_text(), "split:duplex")
            var sm2_opt = cli2.next_message()
            var sm2 = sm2_opt.unsafe_take()
            assert_true(sm2.is_close())

        # 3. Unmasked client frame over UpgradedIo triggers 1002 PROTOCOL_ERROR close frame
        var tcp3 = TcpStream.connect(io, addr)
        with tcp3^.closing(io) as client3:
            var req3 = String(
                "GET /ws HTTP/1.1\r\n"
                "Host: localhost\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            )
            var f3 = BytesMut()
            f3.extend(req3.as_bytes())
            WsFrameCodec.encode_frame(
                f3, True, WS_OPCODE_TEXT, "unmasked".as_bytes(), None
            )
            _ = client3[].send_all(io, f3.as_span())

            var rbuf3 = List[UInt8]()
            var tmp3 = List[UInt8](capacity=4096)
            tmp3.resize(4096, UInt8(0))
            while True:
                var n = client3[].read(io, Span(tmp3))
                if n <= 0:
                    break
                for i in range(n):
                    rbuf3.append(tmp3[i])
            var rstr3 = String(from_utf8_lossy=Span(rbuf3))
            var hend3 = rstr3.find("\r\n\r\n").value() + 4
            var cli3 = WsFrameCodec(WsConfig(), is_server=False)
            cli3.feed(
                Span(rbuf3).unsafe_subspan(
                    offset=hend3, length=len(rbuf3) - hend3
                )
            )
            var cm_opt = cli3.next_message()
            var cm = cm_opt.unsafe_take()
            assert_true(cm.is_close())
            assert_equal(cm.close_code, WsCloseCode.PROTOCOL_ERROR)

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = svc^
        _ = dc^
        _ = tok^

    _ = sim_run(_entry, seed=42, strict_fds=True)


def test_ws_simd_masking_all_lengths_and_buffer_reuse() raises:
    var srv_codec = WsFrameCodec(WsConfig(), is_server=True)
    var mask: Array[UInt8, 4] = [0xA5, 0x5A, 0xF0, 0x0F]
    var lengths = [
        0,
        1,
        2,
        3,
        4,
        7,
        15,
        16,
        17,
        31,
        32,
        33,
        63,
        64,
        65,
        125,
        126,
        127,
        257,
        1024,
    ]
    var wire = BytesMut(capacity=2048)
    for n in lengths:
        var payload = List[UInt8](capacity=n)
        for i in range(n):
            payload.append(UInt8((i * 13 + 7) & 0xFF))
        wire.clear()
        WsFrameCodec.encode_frame(
            wire, True, WS_OPCODE_BINARY, Span(payload), Optional(mask.copy())
        )
        srv_codec.feed(wire.as_span())
        var msg_opt = srv_codec.next_message()
        assert_true(Bool(msg_opt))
        var msg = msg_opt.unsafe_take()
        assert_true(msg.is_binary())
        assert_equal(msg.as_bytes(), Span(payload))

    # 50 steady-state repeated masked frames reusing _payload_slab
    var msg_txt = "0123456789abcdefghijklmnopqrstuvwxyz!@#$%^&*()"
    for _ in range(50):
        wire.clear()
        WsFrameCodec.encode_frame(
            wire,
            True,
            WS_OPCODE_TEXT,
            msg_txt.as_bytes(),
            Optional(mask.copy()),
        )
        srv_codec.feed(wire.as_span())
        var m_opt = srv_codec.next_message()
        var m = m_opt.unsafe_take()
        assert_equal(m.as_text(), msg_txt)


def test_ws_rfc8441_h2_extended_connect_permessage_deflate_and_heartbeat() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        def _h2_ws_echo(mut wio: WebIo, var ws: WebSocket) raises:
            # Regression for P1-28: H2 Extended CONNECT must preserve `parts.connection_info` (peer/local/TLS).
            assert_true(ws.is_h2())
            assert_true(ws.is_tls())
            var peer_tag = String("none")
            if case .some(ref tr) = ws._stream:
                if case .some(ref h2s) = tr._h2:
                    if case .some(ref ci) = h2s.connection_info():
                        peer_tag = String(ci.peer_addr())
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
                    ws.send_text(
                        wio, String("h2:", msg.as_text(), "|", peer_tag)
                    )
                elif msg.is_close():
                    break

        def _h2_route(var up: WebSocketUpgrade) raises -> Response:
            assert_true(up.is_h2)
            var u2 = up^.permessage_deflate(
                PerMessageDeflateConfig(enabled=True)
            )
            return u2^.on_upgrade(_h2_ws_echo)

        var r = Router()
        r.route(MethodFilter.CONNECT, "/ws-h2", _h2_route)
        var app = App(r^)
        var svc = app^.into_service()
        var tok = StopToken()

        # RFC 8441 §4: H2 Extended CONNECT carries `:protocol=websocket` + `Sec-WebSocket-Version: 13`
        # and MUST NOT require `Sec-WebSocket-Key`!
        var req_tx, req_body = BodyChannel.open(io, capacity=8)
        var req = Request(
            Method.CONNECT,
            Uri.parse(Bytes.from_static("/ws-h2")),
            version=Version.HTTP_2_0,
            body=req_body^,
        )
        var h2_tls = TlsConnectionInfo(
            TlsVersion.TLS_1_3,
            String("TLS_AES_256_GCM_SHA384"),
            Optional(String("h2")),
            Optional(String("ws.example.test")),
            False,
            False,
            None,
            None,
            None,
        )
        req.connection_info = Optional(
            ArcConnectionInfo.create(
                SockAddr.parse_ip("198.51.100.77", 54321),
                SockAddr.parse_ip("127.0.0.1", 8443),
                Optional(h2_tls^),
            )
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

        # Send masked client text frame + close frame on the H2 DATA stream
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

        # Read server response frames from H2 response Body.Stream
        var out_bytes = resp.take_body().collect(io)
        var cli_codec = WsFrameCodec(WsConfig(), is_server=False)
        cli_codec.feed(out_bytes.as_span())
        var m1_opt = cli_codec.next_message()
        assert_true(Bool(m1_opt))
        var m1 = m1_opt.unsafe_take()
        assert_true(m1.is_text())
        assert_equal(m1.as_text(), "h2:rfc8441-hello|198.51.100.77:54321")

        svc.on_shard_shutdown(io)
        return True

    var res = sim_run(_entry, seed=502, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
