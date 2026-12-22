"""Live external interoperability suite against `curl` (H1.1 & TLS 1.3 ALPN `h2`) and an external stdlib Python RFC 6455 WebSocket client.

Exercises:
  1. `curl --http1.1` & `curl --http2` (TLS 1.3 ALPN `h2`):
     - JSON POST/GET (`200`/`201`, `413` body limit, `415` bad content-type)
     - `multipart/form-data` upload (`curl -F`)
     - Static file `Range: bytes=0-63` (`206`), `If-None-Match` (`304`), and
       path traversal (`/%2e%2e/`) -> `400`/`403`/`404`
     - SSE (`text/event-stream`) streaming events
     - `Accept-Encoding: deflate, gzip` (`curl --compressed`) + gzipped request
       body decompression (`DecompressionLayer`)
  2. External stdlib Python RFC 6455 WebSocket client (`socket`, `ssl`,
     `hashlib`, `base64`, `os`, `struct`, `sys` only):
     - Client masking enforcement (unmasked frame -> close `1002`)
     - Fragmented text/binary messages + interleaved `PING`/`PONG`
     - Valid UTF-8 echo + invalid UTF-8 rejection (`1007`)
     - Oversized frame rejection (`1009`)
     - Clean `CLOSE` handshake (`1000`) over both `ws://` and `wss://`
"""

from std.atomic import Atomic, Ordering
from std.collections import List
from std.memory import MutOpaquePointer, MutPointer, Pointer
from std.os import remove, rmdir
from std.os.path import exists
from std.subprocess import run
from std.sys import CompilationTarget
from std.testing import TestSuite, assert_equal, assert_true
from std.time import sleep

from perno import RuntimeConfig, SockAddr
from perno.bytes import Bytes
from perno.spi import EagerIo, create_dir, random_u64
from perno.spi import Send
from perno.spi import EpollProactor, KqueueProactor, Proactor, Runtime
from perno.sys.thread import Thread
from perno_tls import (
    CertKeyPair,
    TlsAcceptor,
    TlsConfig,
    TlsProtocolPreset,
    TlsServerConfig,
)
from perno_http import HeaderId, Request, Response, ServerConfig, StatusCode
from perno_web import (
    App,
    BodyLimitLayer,
    CompressionLayer,
    DecompressionLayer,
    Json,
    Multipart,
    Path,
    Query,
    ServeDir,
    Sse,
    SseEvent,
    SseSender,
    State,
    WebContext,
    WebSocket,
    WebSocketUpgrade,
)
from perno_web.extract import WebIo
from perno_web.middleware import (
    LayeredMakeService,
    RequestIdLayer,
)
from perno_web.response import text_response
from perno_web.router import AppMakeService
from perno_web.server import serve_on_runtime
from perno_web.spi import GzipEncoder
from tests.support.test_certs import (
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    server_chain_pem,
)


@fieldwise_init
struct _InteropAppState(Copyable, Deinitable, Movable, Send):
    var tag: StaticString


@fieldwise_init
struct _ItemQuery(Defaultable, Deinitable, Movable):
    var q: Optional[String]


@fieldwise_init
struct _ItemIn(Defaultable, Deinitable, Movable):
    var name: String
    var count: Int


@fieldwise_init
struct _ItemOut(Defaultable, Deinitable, Movable):
    var tag: StaticString
    var id: Int
    var name: String
    var count: Int
    var query: String
    var pad: StaticString


def _get_item(
    var id: Path[Int], var st: State[_InteropAppState]
) -> Json[_ItemOut]:
    return Json(
        _ItemOut(
            st.value.tag,
            id.value,
            "interop-get",
            1,
            "none",
            "compression-padding-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        )
    )


def _post_item(
    var id: Path[Int],
    var q: Query[_ItemQuery],
    var st: State[_InteropAppState],
    var payload: Json[_ItemIn],
) -> Tuple[StatusCode, Json[_ItemOut]]:
    return (
        StatusCode.CREATED,
        Json(
            _ItemOut(
                st.value.tag,
                id.value,
                payload.value.name.copy(),
                payload.value.count,
                q.value.q.or_else("none"),
                "compression-padding-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            )
        ),
    )


def _upload_multipart(var mp_in: Multipart) raises -> Response:
    var mp = mp_in^
    var summary = String()
    while True:
        var f_opt = mp.next_field()
        if not f_opt:
            break
        var f = f_opt.unsafe_take()
        if summary.byte_length() > 0:
            summary += ";"
        var fname = f.filename().or_else("-")
        var val = f.text()
        summary += String(f.name(), "(", fname, ")=", val)
    return text_response(summary)


def _sse_stream(mut ctx: WebContext[WebIo]) raises -> Response:
    def _prod(mut wio: WebIo, mut sender: SseSender) raises:
        sender.send(wio, SseEvent().event("hello").id("1").data("event-one"))
        sender.send(wio, SseEvent().event("hello").id("2").data("event-two"))

    return Sse.spawn_ctx(ctx, _prod, capacity=4).into_response()


def _ws_echo(var ws: WebSocketUpgrade) -> Response:
    def _on_ws(mut wio: WebIo, var sock: WebSocket) raises:
        while True:
            var m_opt = sock.recv(wio)
            if not m_opt:
                break
            var m = m_opt.unsafe_take()
            if m.is_text() or m.is_binary():
                sock.send(wio, m)
            elif m.is_close():
                break
        sock^.close(wio)

    return ws^.on_upgrade(_on_ws)


def _ws_small(var ws: WebSocketUpgrade) -> Response:
    def _on_ws(mut wio: WebIo, var sock: WebSocket) raises:
        while True:
            var m_opt = sock.recv(wio)
            if not m_opt:
                break
            var m = m_opt.unsafe_take()
            if m.is_text() or m.is_binary():
                sock.send(wio, m)
            elif m.is_close():
                break
        sock^.close(wio)

    return ws^.max_frame_bytes(256).max_message_bytes(512).on_upgrade(_on_ws)


struct _WebInteropCtx[P: Proactor](not Movable):
    var use_tls: Bool
    var static_root: String
    var rt_ptr: Optional[MutPointer[Runtime[Self.P], MutUnsafeUntrackedOrigin]]
    var bound_addr: SockAddr
    var ready: Atomic[UInt8]
    var failed: Atomic[UInt8]

    def __init__(out self, use_tls: Bool, static_root: String):
        self.use_tls = use_tls
        self.static_root = static_root
        self.rt_ptr = None
        self.bound_addr = SockAddr()
        self.ready = Atomic[UInt8](0)
        self.failed = Atomic[UInt8](0)


def _web_interop_worker[
    P: Proactor
](arg_opaque: MutOpaquePointer[MutUnsafeUntrackedOrigin]) -> MutOpaquePointer[
    MutUnsafeUntrackedOrigin
]:
    var ctx = arg_opaque.unsafe_bitcast[_WebInteropCtx[P]]()
    try:
        var scfg = ServerConfig()
        if ctx[].use_tls:
            var alpn = List[String]()
            alpn.append(String("h2"))
            alpn.append(String("http/1.1"))
            var acc = TlsAcceptor(
                TlsServerConfig(
                    CertKeyPair.from_pem_bytes(
                        server_chain_pem().as_bytes(),
                        SERVER_KEY_PEM.as_bytes(),
                    ),
                    tls_config=TlsConfig(
                        preset=TlsProtocolPreset.TLS_1_3_ONLY,
                        alpn_protocols=alpn^,
                    ),
                )
            )
            scfg.tls_acceptor = Optional(acc^)

        var app = App()
        app.with_state(_InteropAppState("interop"))
        app.get("/items/{id}", _get_item)
        app.post("/items/{id}", _post_item)
        app.post("/upload", _upload_multipart)
        app.get_ctx("/events", _sse_stream)
        app.get("/ws", _ws_echo)
        app.get("/ws-small", _ws_small)
        ServeDir(ctx[].static_root).mount(app.router, "/static")

        var stack = (
            DecompressionLayer()
            | CompressionLayer(min_compress_bytes=64)
            | RequestIdLayer()
            | BodyLimitLayer(4096)
        )
        var make_svc = LayeredMakeService(app^.into_make_service(), stack^)

        with Runtime[P](
            RuntimeConfig(num_p_shards=1, enable_heartbeat=False)
        ) as rt:
            ctx[].rt_ptr = Optional(
                Pointer(to=rt[]).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            )
            serve_on_runtime(
                rt[],
                make_svc,
                SockAddr.loopback(0),
                config=scfg,
                on_bound=Optional(
                    Pointer(to=ctx[].bound_addr).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ]()
                ),
                ready_flag=Optional(
                    Pointer(to=ctx[].ready).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ]()
                ),
            )
            ctx[].rt_ptr = None
    except:
        ctx[].failed.store[ordering=Ordering.release](UInt8(1))
        ctx[].ready.store[ordering=Ordering.release](UInt8(2))
    return MutOpaquePointer[MutUnsafeUntrackedOrigin].unsafe_dangling()


def _wait_ready[
    P: Proactor
](
    ctx: MutPointer[_WebInteropCtx[P], MutUnsafeUntrackedOrigin]
) raises -> UInt16:
    for _ in range(500):
        var st = ctx[].ready.load[ordering=Ordering.acquire]()
        if st == 1:
            return ctx[].bound_addr.port()
        if st == 2:
            raise Error("web interop server failed during startup")
        sleep(0.01)
    raise Error("timed out waiting for web interop server to bind")


def _stop_server_quiet[
    P: Proactor
](
    ctx: MutPointer[_WebInteropCtx[P], MutUnsafeUntrackedOrigin],
    var thr: Thread,
):
    if case .some(rtp) = ctx[].rt_ptr:
        rtp[].request_stop()
    _ = thr.join()


def _run_checked_cmd(cmd: String) raises -> String:
    var marker = "__WEB_INTEROP_EXIT__:"
    var out = run(String(t"{cmd} 2>&1; echo \"{marker}$?\""))
    var parts = out.split(marker)
    assert_true(
        len(parts) >= 2,
        String(t"missing exit marker for cmd:\n{cmd}\noutput:\n{out}"),
    )
    var code = String(parts[len(parts) - 1]).strip()
    assert_equal(
        code,
        "0",
        String(
            t"command failed (exit={code}):\n  cmd: {cmd}\n  output:\n{out}"
        ),
    )
    return out


def _assert_curl_http2() raises:
    var ver = run("curl --version")
    assert_true(
        "HTTP2" in ver,
        String(t"expected curl with HTTP2 support, got:\n{ver}"),
    )


def _find_python3() raises -> String:
    var p = run(
        "command -v python3 2>/dev/null || command -v python 2>/dev/null ||"
        " true"
    ).strip()
    assert_true(
        p.byte_length() > 0,
        "python3/python binary required for RFC 6455 WS test",
    )
    return String(p)


def _ws_python_client_script() -> String:
    return String(
        "import base64, hashlib, os, socket, ssl, struct, sys\nWS_GUID ="
        " b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11'\n\ndef recv_exact(sock, n):\n"
        "    buf = bytearray()\n    while len(buf) < n:\n        chunk ="
        " sock.recv(n - len(buf))\n        if not chunk:\n            raise"
        " EOFError(f'unexpected EOF after {len(buf)}/{n} bytes')\n       "
        " buf.extend(chunk)\n    return bytes(buf)\n\ndef send_frame(sock, fin,"
        " opcode, payload, masked=True):\n    b0 = (0x80 if fin else 0x00) |"
        " (opcode & 0x0F)\n    plen = len(payload)\n    mask_bit = 0x80 if"
        " masked else 0x00\n    hdr = bytearray([b0])\n    if plen < 126:\n    "
        "    hdr.append(mask_bit | plen)\n    elif plen <= 0xFFFF:\n       "
        " hdr.append(mask_bit | 126)\n        hdr.extend(struct.pack('!H',"
        " plen))\n    else:\n        hdr.append(mask_bit | 127)\n       "
        " hdr.extend(struct.pack('!Q', plen))\n    if masked:\n        key ="
        " os.urandom(4)\n        hdr.extend(key)\n        masked_payload ="
        " bytes(b ^ key[i % 4] for i, b in enumerate(payload))\n       "
        " sock.sendall(bytes(hdr) + masked_payload)\n    else:\n       "
        " sock.sendall(bytes(hdr) + payload)\n\ndef recv_frame(sock):\n    b0,"
        " b1 = recv_exact(sock, 2)\n    fin = bool(b0 & 0x80)\n    opcode = b0"
        " & 0x0F\n    masked = bool(b1 & 0x80)\n    assert not masked, 'server"
        " frame must not be masked'\n    plen = b1 & 0x7F\n    if plen =="
        " 126:\n        plen = struct.unpack('!H', recv_exact(sock, 2))[0]\n   "
        " elif plen == 127:\n        plen = struct.unpack('!Q',"
        " recv_exact(sock, 8))[0]\n    payload = recv_exact(sock, plen) if plen"
        " > 0 else b''\n    return fin, opcode, payload\n\ndef ws_connect(host,"
        " port, path, use_tls=False, ca_path=None):\n    raw ="
        " socket.create_connection((host, port), timeout=5.0)\n    if"
        " use_tls:\n        ctx = ssl.create_default_context(cafile=ca_path)\n "
        "       sock = ctx.wrap_socket(raw, server_hostname='localhost')\n   "
        " else:\n        sock = raw\n    key_b64 ="
        " base64.b64encode(os.urandom(16)).decode('ascii')\n    req = (\n      "
        "  f'GET {path} HTTP/1.1\\r\\n'\n        f'Host:"
        " localhost:{port}\\r\\n'\n        'Upgrade: websocket\\r\\n'\n       "
        " 'Connection: Upgrade\\r\\n'\n        'Sec-WebSocket-Version:"
        " 13\\r\\n'\n        f'Sec-WebSocket-Key: {key_b64}\\r\\n\\r\\n'\n   "
        " ).encode('ascii')\n    sock.sendall(req)\n    buf = bytearray()\n   "
        " while b'\\r\\n\\r\\n' not in buf:\n        ch = sock.recv(4096)\n    "
        "    if not ch:\n            raise EOFError('EOF during WS"
        " handshake')\n        buf.extend(ch)\n    idx ="
        " buf.index(b'\\r\\n\\r\\n')\n    head = buf[:idx].decode('latin1')\n  "
        "  assert '101 Switching Protocols' in head, head\n    exp ="
        " base64.b64encode(hashlib.sha1(key_b64.encode('ascii') +"
        " WS_GUID).digest()).decode('ascii')\n    assert"
        " f'sec-websocket-accept: {exp}'.lower() in head.lower(), head\n   "
        " return sock\n\ndef run_suite(plain_port, tls_port, ca_path):\n    #"
        " 1. Fragmented text + interleaved PING/PONG + binary + UTF-8 echo +"
        " clean 1000 close (plain & TLS)\n    for use_tls, port in [(False,"
        " plain_port), (True, tls_port)]:\n        s = ws_connect('127.0.0.1',"
        " port, '/ws', use_tls=use_tls, ca_path=ca_path)\n        send_frame(s,"
        " False, 0x1, b'hello-', masked=True)\n        send_frame(s, True, 0x9,"
        " b'ping1', masked=True)\n        send_frame(s, True, 0x0,"
        " b'caf\\xc3\\xa9', masked=True)\n        fin, op, pay ="
        " recv_frame(s)\n        assert fin and op == 0xA and pay == b'ping1',"
        " (fin, op, pay)\n        fin, op, pay = recv_frame(s)\n        assert"
        " fin and op == 0x1 and pay == b'hello-caf\\xc3\\xa9', (fin, op, pay)\n"
        "        # Fragmented binary message\n        send_frame(s, False, 0x2,"
        " b'\\x00\\x01', masked=True)\n        send_frame(s, True, 0x0,"
        " b'\\x02\\x03', masked=True)\n        fin, op, pay = recv_frame(s)\n  "
        "      assert fin and op == 0x2 and pay == b'\\x00\\x01\\x02\\x03',"
        " (fin, op, pay)\n        # Clean CLOSE 1000 handshake\n       "
        " send_frame(s, True, 0x8, struct.pack('!H', 1000) + b'bye',"
        " masked=True)\n        fin, op, pay = recv_frame(s)\n        assert"
        " fin and op == 0x8 and struct.unpack('!H', pay[:2])[0] == 1000, (fin,"
        " op, pay)\n        s.close()\n\n    # 2. Unmasked client frame ->"
        " close 1002 PROTOCOL_ERROR\n    s_unmask = ws_connect('127.0.0.1',"
        " plain_port, '/ws')\n    send_frame(s_unmask, True, 0x1, b'unmasked',"
        " masked=False)\n    fin, op, pay = recv_frame(s_unmask)\n    assert"
        " fin and op == 0x8 and struct.unpack('!H', pay[:2])[0] == 1002, (fin,"
        " op, pay)\n    s_unmask.close()\n\n    # 3. Invalid UTF-8 in TEXT"
        " frame -> close 1007 INVALID_PAYLOAD\n    s_utf8 ="
        " ws_connect('127.0.0.1', plain_port, '/ws')\n    send_frame(s_utf8,"
        " True, 0x1, b'\\xff\\xfe\\xfd', masked=True)\n    fin, op, pay ="
        " recv_frame(s_utf8)\n    assert fin and op == 0x8 and"
        " struct.unpack('!H', pay[:2])[0] == 1007, (fin, op, pay)\n   "
        " s_utf8.close()\n\n    # 4. Oversized frame (> 256 on /ws-small) ->"
        " close 1009 MESSAGE_TOO_BIG\n    s_big = ws_connect('127.0.0.1',"
        " plain_port, '/ws-small')\n    send_frame(s_big, True, 0x2, b'X' *"
        " 300, masked=True)\n    fin, op, pay = recv_frame(s_big)\n    assert"
        " fin and op == 0x8 and struct.unpack('!H', pay[:2])[0] == 1009, (fin,"
        " op, pay)\n    s_big.close()\n    print('PYTHON_WS_INTEROP_OK')\n\nif"
        " __name__ == '__main__':\n    run_suite(int(sys.argv[1]),"
        " int(sys.argv[2]), sys.argv[3])\n"
    )


def _cleanup_interop_dir(base: String):
    var files: List[String] = [
        base + "/ca.pem",
        base + "/static/hello.txt",
        base + "/upload.bin",
        base + "/req.json.gz",
        base + "/bomb.gz",
        base + "/ws_interop.py",
    ]
    for i in range(len(files)):
        if exists(files[i]):
            try:
                remove(files[i])
            except:
                pass
    var dirs: List[String] = [base + "/static", base]
    for i in range(len(dirs)):
        if exists(dirs[i]):
            try:
                rmdir(dirs[i])
            except:
                pass


def _write_bytes_file(path: String, data: Span[UInt8, _]) raises:
    from perno import File, OpenOptions
    from perno.spi import EagerIo

    var io = EagerIo()
    var fh = File.open(io, path, OpenOptions.write_create())
    with fh^.closing(io) as f2:
        _ = f2.write_all_at(io, Int64(0), data)


def test_curl_h1_h2_and_python_rfc6455_ws_interop() raises:
    _assert_curl_http2()
    var py_bin = _find_python3()
    var io0 = EagerIo()
    var base = String("/tmp/perno_web_interop_", String(random_u64()))
    create_dir(io0, base)
    var static_dir = base + "/static"
    var ca_path = base + "/ca.pem"
    var static_file = static_dir + "/hello.txt"
    var upload_file = base + "/upload.bin"
    var gz_req_file = base + "/req.json.gz"
    var bomb_file = base + "/bomb.gz"
    var ws_script = base + "/ws_interop.py"

    create_dir(io0, static_dir)
    with open(ca_path, "w") as f:
        f.write(String(CA_CERT_PEM))
    var static_content = String(
        "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-!"
        "perno-web-static-range-etag-payload-0123456789abcdef"
    )
    with open(static_file, "w") as f:
        f.write(static_content)
    with open(upload_file, "w") as f:
        f.write("multipart-file-payload")
    with open(ws_script, "w") as f:
        f.write(_ws_python_client_script())

    var gz_payload = GzipEncoder.encode(
        '{"name":"gz-widget","count":9}'.as_bytes()
    )
    _write_bytes_file(gz_req_file, gz_payload.as_span())

    var zeros = List[UInt8]()
    zeros.resize(512 * 1024, UInt8(0))
    var bomb_gz = GzipEncoder.encode(Span(zeros))
    _write_bytes_file(bomb_file, bomb_gz.as_span())

    comptime P = KqueueProactor if CompilationTarget.is_macos() else EpollProactor

    try:
        var plain_ctx = _WebInteropCtx[P](use_tls=False, static_root=static_dir)
        var plain_ptr = Pointer(to=plain_ctx).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var plain_thr = Thread.spawn(
            _web_interop_worker[P],
            plain_ptr.unsafe_bitcast[NoneType](),
        )

        var tls_ctx = _WebInteropCtx[P](use_tls=True, static_root=static_dir)
        var tls_ptr = Pointer(to=tls_ctx).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var tls_thr = Thread.spawn(
            _web_interop_worker[P],
            tls_ptr.unsafe_bitcast[NoneType](),
        )

        try:
            var pport = _wait_ready(plain_ptr)
            var tport = _wait_ready(tls_ptr)

            # 1. JSON POST/GET over curl --http1.1 and curl --http2 (TLS 1.3 ALPN h2)
            var c_h1_json = _run_checked_cmd(
                String(
                    t"curl --http1.1 -sS -X POST"
                    t" -H 'Content-Type: application/json'"
                    t" -d '{{\"name\":\"alpha\",\"count\":5}}'"
                    t" -w '|code=%{{http_code}}|ver=%{{http_version}}'"
                    t" 'http://127.0.0.1:{pport}/items/42?q=ok'"
                )
            )
            assert_true('"id":42' in c_h1_json, c_h1_json)
            assert_true('"name":"alpha"' in c_h1_json, c_h1_json)
            assert_true('"query":"ok"' in c_h1_json, c_h1_json)
            assert_true("code=201|ver=1.1" in c_h1_json, c_h1_json)

            var c_h2_json = _run_checked_cmd(
                String(
                    t"curl --http2 --cacert {ca_path}"
                    t" --resolve localhost:{tport}:127.0.0.1 -sS -X POST"
                    t" -H 'Content-Type: application/json'"
                    t" -d '{{\"name\":\"beta\",\"count\":7}}'"
                    t" -w '|code=%{{http_code}}|ver=%{{http_version}}'"
                    t" 'https://localhost:{tport}/items/99?q=h2'"
                )
            )
            assert_true('"id":99' in c_h2_json, c_h2_json)
            assert_true('"name":"beta"' in c_h2_json, c_h2_json)
            assert_true("code=201|ver=2" in c_h2_json, c_h2_json)

            # 2. JSON 415 bad content-type & 413 body limit
            var c_415 = _run_checked_cmd(
                String(
                    t"curl --http1.1 -sS -o /dev/null -w '%{{http_code}}'"
                    t" -X POST -H 'Content-Type: text/plain' -d 'not-json'"
                    t" 'http://127.0.0.1:{pport}/items/1'"
                )
            )
            assert_true("415" in c_415, c_415)

            var big_body = String('{"name":"')
            for _ in range(4200):
                big_body += "a"
            big_body += '","count":1}'
            var c_413 = _run_checked_cmd(
                String(
                    t"curl --http2 --cacert {ca_path}"
                    t" --resolve localhost:{tport}:127.0.0.1 -sS -o /dev/null"
                    t" -w '%{{http_code}}' -X POST"
                    t" -H 'Content-Type: application/json'"
                    t" -d '{big_body}' 'https://localhost:{tport}/items/1'"
                )
            )
            assert_true("413" in c_413, c_413)

            # 3. multipart/form-data upload (`curl -F`) over H1.1 & H2
            var c_mp_h1 = _run_checked_cmd(
                String(
                    t"curl --http1.1 -sS -F 'note=hello' -F"
                    t" 'doc=@{upload_file}' -w '|code=%{{http_code}}'"
                    t" 'http://127.0.0.1:{pport}/upload'"
                )
            )
            assert_true(
                "note(-)=hello;doc(upload.bin)=multipart-file-payload"
                in c_mp_h1,
                c_mp_h1,
            )
            assert_true("code=200" in c_mp_h1, c_mp_h1)

            var c_mp_h2 = _run_checked_cmd(
                String(
                    t"curl --http2 --cacert {ca_path}"
                    t" --resolve localhost:{tport}:127.0.0.1 -sS"
                    t" -F 'note=h2' -F 'doc=@{upload_file}'"
                    t" -w '|code=%{{http_code}}'"
                    t" 'https://localhost:{tport}/upload'"
                )
            )
            assert_true(
                "note(-)=h2;doc(upload.bin)=multipart-file-payload" in c_mp_h2,
                c_mp_h2,
            )
            assert_true("code=200" in c_mp_h2, c_mp_h2)

            # 4. Static file Range: bytes=0-63 (206), ETag If-None-Match (304), traversal (/%2e%2e/)
            var c_range = _run_checked_cmd(
                String(
                    t"curl --http1.1 -sS -i -H 'Range: bytes=0-63'"
                    t" 'http://127.0.0.1:{pport}/static/hello.txt'"
                )
            )
            assert_true("206 Partial Content" in c_range, c_range)
            assert_true("content-range: bytes 0-63/" in c_range, c_range)
            assert_true(
                "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-!"
                in c_range,
                c_range,
            )

            # Extract ETag from HEAD/GET and test If-None-Match -> 304
            var c_hdrs = _run_checked_cmd(
                String(
                    t"curl --http2 --cacert {ca_path}"
                    t" --resolve localhost:{tport}:127.0.0.1 -sS -I"
                    t" 'https://localhost:{tport}/static/hello.txt'"
                )
            )
            var etag_val = String("")
            for raw_ln in c_hdrs.splitlines():
                var ln = String(raw_ln).strip()
                if ln.lower().startswith("etag:"):
                    etag_val = String(ln[byte=5:].strip())
                    break
            assert_true(etag_val.byte_length() > 0, c_hdrs)

            var c_304 = _run_checked_cmd(
                String(
                    t"curl --http2 --cacert {ca_path}"
                    t" --resolve localhost:{tport}:127.0.0.1 -sS -o /dev/null"
                    t" -w '%{{http_code}}' -H 'If-None-Match: {etag_val}'"
                    t" 'https://localhost:{tport}/static/hello.txt'"
                )
            )
            assert_true("304" in c_304, c_304)

            var c_trav = _run_checked_cmd(
                String(
                    t"curl --http1.1 --path-as-is -sS -o /dev/null"
                    t" -w '%{{http_code}}'"
                    t" 'http://127.0.0.1:{pport}/static/%2e%2e/ca.pem'"
                )
            )
            assert_true(
                "400" in c_trav or "403" in c_trav or "404" in c_trav, c_trav
            )

            # 5. SSE streaming over H1.1 & H2
            var c_sse_h1 = _run_checked_cmd(
                String(
                    t"curl --http1.1 -sS -N -i"
                    t" 'http://127.0.0.1:{pport}/events'"
                )
            )
            assert_true("text/event-stream" in c_sse_h1, c_sse_h1)
            assert_true(
                "event: hello\nid: 1\ndata: event-one" in c_sse_h1, c_sse_h1
            )
            assert_true(
                "event: hello\nid: 2\ndata: event-two" in c_sse_h1, c_sse_h1
            )

            var c_sse_h2 = _run_checked_cmd(
                String(
                    t"curl --http2 --cacert {ca_path}"
                    t" --resolve localhost:{tport}:127.0.0.1 -sS -N -i"
                    t" 'https://localhost:{tport}/events'"
                )
            )
            assert_true("text/event-stream" in c_sse_h2, c_sse_h2)
            assert_true("data: event-one" in c_sse_h2, c_sse_h2)
            assert_true("data: event-two" in c_sse_h2, c_sse_h2)

            # 6. curl --compressed (Accept-Encoding: zstd, br, gzip, deflate) + gzipped request body decompression + bomb -> 413
            var c_comp = _run_checked_cmd(
                String(
                    t"curl --http2 --cacert {ca_path}"
                    t" --resolve localhost:{tport}:127.0.0.1 -sS --compressed"
                    t" -w '|size=%{{size_download}}|code=%{{http_code}}'"
                    t" 'https://localhost:{tport}/items/7'"
                )
            )
            assert_true('"name":"interop-get"' in c_comp, c_comp)
            assert_true("code=200" in c_comp, c_comp)

            # Live curl br & zstd compression interop when local curl supports them
            var curl_ver = run("curl --version")
            if "brotli" in curl_ver:
                var c_br = _run_checked_cmd(
                    String(
                        t"curl --http1.1 -sS -i --compressed"
                        t" -H 'Accept-Encoding: br'"
                        t" 'http://127.0.0.1:{pport}/items/7'"
                    )
                )
                assert_true("content-encoding: br" in c_br.lower(), c_br)
                assert_true('"name":"interop-get"' in c_br, c_br)
            if "zstd" in curl_ver:
                var c_zstd = _run_checked_cmd(
                    String(
                        t"curl --http1.1 -sS -i --compressed"
                        t" -H 'Accept-Encoding: zstd'"
                        t" 'http://127.0.0.1:{pport}/items/7'"
                    )
                )
                assert_true("content-encoding: zstd" in c_zstd.lower(), c_zstd)
                assert_true('"name":"interop-get"' in c_zstd, c_zstd)

            var c_decomp = _run_checked_cmd(
                String(
                    t"curl --http1.1 -sS -X POST"
                    t" -H 'Content-Encoding: gzip'"
                    t" -H 'Content-Type: application/json'"
                    t" --data-binary @{gz_req_file}"
                    t" -w '|code=%{{http_code}}'"
                    t" 'http://127.0.0.1:{pport}/items/11?q=gz'"
                )
            )
            assert_true('"name":"gz-widget"' in c_decomp, c_decomp)
            assert_true("code=201" in c_decomp, c_decomp)

            var c_bomb = _run_checked_cmd(
                String(
                    t"curl --http1.1 -sS -o /dev/null -w '%{{http_code}}'"
                    t" -X POST -H 'Content-Encoding: gzip'"
                    t" -H 'Content-Type: application/json'"
                    t" --data-binary @{bomb_file}"
                    t" 'http://127.0.0.1:{pport}/items/11'"
                )
            )
            assert_true("413" in c_bomb, c_bomb)

            # 7. External stdlib Python RFC 6455 WebSocket client
            var py_ws = _run_checked_cmd(
                String(t"{py_bin} {ws_script} {pport} {tport} {ca_path}")
            )
            assert_true("PYTHON_WS_INTEROP_OK" in py_ws, py_ws)
        finally:
            _stop_server_quiet(plain_ptr, plain_thr^)
            _stop_server_quiet(tls_ptr, tls_thr^)
        assert_equal(
            plain_ctx.failed.load[ordering=Ordering.acquire](), UInt8(0)
        )
        assert_equal(tls_ctx.failed.load[ordering=Ordering.acquire](), UInt8(0))
    finally:
        _cleanup_interop_dir(base)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
