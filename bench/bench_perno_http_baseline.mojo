"""Zero-overhead raw `perno-http` baseline server across workloads W1..W5.

Build with:
  mojo build --Werror -O3 -I . bench/bench_perno_http_baseline.mojo -o /tmp/bench_perno_http_baseline

Modes:
  --mode server-w1         [--port 0] [--cores 1] [--ready-file PATH]
  --mode server-w2         [--port 0] [--cores 1] [--ready-file PATH]
  --mode server-w3         [--port 0] [--cores 1] [--ready-file PATH]
  --mode server-w4-h1      [--port 0] [--cores 1] [--ready-file PATH]
  --mode server-w4-h2-tls  [--port 0] [--cores 1] --cert CERT --key KEY [--ready-file PATH]
  --mode server-w5-ws      [--port 0] [--cores 1] [--ready-file PATH]
"""

from std.atomic import Atomic, Ordering
from std.collections import List, Span
from std.ffi import c_int, external_call
from std.memory import MutOpaquePointer, MutPointer, Pointer
from std.sys.arg import argv
from std.time import sleep

from perno import FiberIo, Runtime, RuntimeConfig, SockAddr, StopToken
from perno.bytes import Bytes, BytesMut
from perno.service import Service, SharedMakeService
from perno.spi import DefaultProactor, Io, Send
from perno_http import (
    Body,
    HeaderId,
    HttpError,
    HttpServer,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    UpgradeHandler,
    UpgradedIo,
    http_service_fn,
)
from perno_tls import (
    CertKeyPair,
    TlsAcceptor,
    TlsConfig,
    TlsProtocolPreset,
    TlsServerConfig,
)
from perno_web import WsConfig, WsMessage
from perno_web.spi import (
    WS_OPCODE_PONG,
    WsFrameCodec,
    compute_ws_accept,
)


comptime HELLO_BODY: StaticString = "Hello, World!"
comptime W4_BODY: StaticString = "perno-bench:v1"

comptime _BenchThreadFn = def(
    MutOpaquePointer[MutUnsafeUntrackedOrigin]
) thin -> MutOpaquePointer[MutUnsafeUntrackedOrigin]


struct _BenchThread(Movable):
    """Minimal POSIX `pthread_t` wrapper for benchmark ready-file notification.
    """

    var _handle: UInt
    var _active: Bool

    def __init__(out self):
        self._handle = 0
        self._active = False

    def __init__(out self, *, deinit move: Self):
        self._handle = move._handle
        self._active = move._active

    @staticmethod
    def spawn(
        entry: _BenchThreadFn, arg: MutOpaquePointer[MutUnsafeUntrackedOrigin]
    ) raises -> Self:
        var t = Self()
        var h: UInt = 0
        var null_attr = Optional[MutOpaquePointer[MutUnsafeUntrackedOrigin]]()
        var rc = external_call["pthread_create", c_int](
            Pointer(to=h), null_attr, entry, arg
        )
        if rc != 0:
            raise Error(t"pthread_create failed with code {rc}")
        t._handle = h
        t._active = True
        return t^

    def join(mut self) -> Int32:
        if not self._active:
            return 0
        self._active = False
        var null_ret = Optional[
            MutPointer[
                Optional[MutOpaquePointer[MutUnsafeUntrackedOrigin]],
                MutUnsafeUntrackedOrigin,
            ]
        ]()
        return external_call["pthread_join", c_int](self._handle, null_ret)

    def __deinit__(deinit self):
        if self._active:
            var null_ret = Optional[
                MutPointer[
                    Optional[MutOpaquePointer[MutUnsafeUntrackedOrigin]],
                    MutUnsafeUntrackedOrigin,
                ]
            ]()
            _ = external_call["pthread_join", c_int](self._handle, null_ret)


@inline(.always)
def _w1_handler(var req: Request) -> Response:
    _ = req^
    var resp = Response(
        status=StatusCode.OK,
        body=Body.from_static(HELLO_BODY),
    )
    resp.headers.append_validated(
        HeaderId.CONTENT_TYPE,
        Bytes(),
        Bytes.from_static("text/plain; charset=utf-8"),
    )
    return resp^


def _w2_handler(var req: Request) -> Response:
    var ps = req.uri.path_span()
    var prefix = "/api/v1/orgs/".as_bytes()
    if len(ps) <= len(prefix):
        _ = req^
        return Response(
            status=StatusCode.NOT_FOUND, body=Body.from_static("not found")
        )
    for i in range(len(prefix)):
        if ps[i] != prefix[i]:
            _ = req^
            return Response(
                status=StatusCode.NOT_FOUND, body=Body.from_static("not found")
            )

    var org_start = len(prefix)
    var org_end = org_start
    while org_end < len(ps) and ps[org_end] != UInt8(ord("/")):
        org_end += 1
    var mid = "/users/".as_bytes()
    if org_end + len(mid) >= len(ps):
        _ = req^
        return Response(
            status=StatusCode.NOT_FOUND, body=Body.from_static("not found")
        )
    for i in range(len(mid)):
        if ps[org_end + i] != mid[i]:
            _ = req^
            return Response(
                status=StatusCode.NOT_FOUND, body=Body.from_static("not found")
            )
    var id_start = org_end + len(mid)
    var id_end = id_start
    while id_end < len(ps) and ps[id_end] != UInt8(ord("/")):
        id_end += 1
    if id_end != len(ps) or id_end == id_start:
        _ = req^
        return Response(
            status=StatusCode.NOT_FOUND, body=Body.from_static("not found")
        )

    var org_sp = ps.unsafe_subspan(offset=org_start, length=org_end - org_start)
    var id_sp = ps.unsafe_subspan(offset=id_start, length=id_end - id_start)
    var act_val = StaticString("false")
    if case .some(qs) = req.uri.query_span():
        var qstr = StringSpan(unsafe_from_utf8=qs)
        if qstr.find("active=true") is not None:
            act_val = "true"

    var out = String(
        "org=",
        StringSpan(unsafe_from_utf8=org_sp),
        ",id=",
        StringSpan(unsafe_from_utf8=id_sp),
        ",active=",
        act_val,
    )
    _ = req^
    var resp = Response(
        status=StatusCode.OK,
        body=Body.full(Bytes.copy_from(out.as_bytes())),
    )
    resp.headers.append_validated(
        HeaderId.CONTENT_TYPE,
        Bytes(),
        Bytes.from_static("text/plain; charset=utf-8"),
    )
    return resp^


struct _W3Service(Copyable, Deinitable, Movable, Send, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    def __init__(out self):
        pass

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = tok
        var body_bytes = req.take_body().collect(io)
        var s = StringSpan(unsafe_from_utf8=body_bytes.as_span())
        var trimmed = s.strip()
        var out_buf = BytesMut(capacity=len(body_bytes) + 16)
        if trimmed.byte_length() >= 2 and trimmed.as_bytes()[
            trimmed.byte_length() - 1
        ] == UInt8(ord("}")):
            var prefix_sp = trimmed.as_bytes().unsafe_subspan(
                offset=0, length=trimmed.byte_length() - 1
            )
            out_buf.extend(prefix_sp)
            out_buf.extend(',"ok":true}'.as_bytes())
        else:
            out_buf.extend(trimmed.as_bytes())
        _ = req^
        var resp = Response(
            status=StatusCode.OK,
            body=Body.full(out_buf^.freeze()),
        )
        resp.headers.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/json"),
        )
        return resp^


struct _W4Service(Copyable, Deinitable, Movable, Send, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var is_tls: Bool
    var counter: UInt64

    def __init__(out self, is_tls: Bool = False):
        self.is_tls = is_tls
        self.counter = 0

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = io
        _ = tok
        self.counter += 1
        var rid: Bytes
        if case .some(existing) = req.headers.get(HeaderId.X_REQUEST_ID):
            rid = existing.copy()
        else:
            rid = Bytes.from_static("0000000000000001")
        _ = req^
        var resp = Response(
            status=StatusCode.OK,
            body=Body.from_static(W4_BODY),
        )
        resp.headers.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("text/plain; charset=utf-8"),
        )
        resp.headers.append_validated(HeaderId.X_REQUEST_ID, Bytes(), rid^)
        resp.headers.append_validated(
            HeaderId.X_CONTENT_TYPE_OPTIONS,
            Bytes(),
            Bytes.from_static("nosniff"),
        )
        resp.headers.append_validated(
            HeaderId.X_FRAME_OPTIONS,
            Bytes(),
            Bytes.from_static("DENY"),
        )
        resp.headers.append_validated(
            HeaderId.REFERRER_POLICY,
            Bytes(),
            Bytes.from_static("no-referrer"),
        )
        if self.is_tls:
            resp.headers.append_validated(
                HeaderId.STRICT_TRANSPORT_SECURITY,
                Bytes(),
                Bytes.from_static("max-age=31536000; includeSubDomains"),
            )
        return resp^


def _w5_upgrade_http_service(var req: Request) -> Response:
    var key_opt = req.headers.get(HeaderId.SEC_WEBSOCKET_KEY)
    if not key_opt:
        _ = req^
        return Response(
            status=StatusCode.BAD_REQUEST, body=Body.from_static("missing key")
        )
    var accept = compute_ws_accept(key_opt.value().as_span())
    _ = req^
    var resp = Response(status=StatusCode.SWITCHING_PROTOCOLS)
    resp.headers.append_validated(
        HeaderId.UPGRADE, Bytes(), Bytes.from_static("websocket")
    )
    resp.headers.append_validated(
        HeaderId.CONNECTION, Bytes(), Bytes.from_static("Upgrade")
    )
    resp.headers.append_validated(
        HeaderId.SEC_WEBSOCKET_ACCEPT,
        Bytes(),
        Bytes.copy_from(accept.as_bytes()),
    )
    return resp^


struct _BaselineWsUpgradeHandler(
    Copyable, Defaultable, Deinitable, Movable, Send, UpgradeHandler
):
    def __init__(out self):
        pass

    def on_upgrade[
        I: Io
    ](
        mut self,
        mut io: I,
        var upgraded: UpgradedIo,
        var req: Request,
        var resp: Response,
        stop_token: StopToken,
    ) raises:
        _ = req^
        _ = resp^
        var codec = WsFrameCodec(WsConfig(), is_server=True)
        var scratch = List[UInt8](capacity=4096)
        scratch.resize(4096, UInt8(0))
        var out_buf = BytesMut(capacity=4096)
        while not stop_token.stop_requested():
            var closed = False
            while True:
                var m_opt = codec.next_message()
                if not m_opt:
                    break
                var m = m_opt.unsafe_take()
                out_buf.clear()
                if m.is_text() or m.is_binary():
                    WsFrameCodec.encode_message(out_buf, m, None)
                    upgraded.write_all(
                        io, out_buf.as_span(), stop_token=stop_token
                    )
                elif m.is_ping():
                    WsFrameCodec.encode_frame(
                        out_buf, True, WS_OPCODE_PONG, m.data.as_span(), None
                    )
                    upgraded.write_all(
                        io, out_buf.as_span(), stop_token=stop_token
                    )
                elif m.is_close():
                    WsFrameCodec.encode_message(
                        out_buf, WsMessage.close(1000, ""), None
                    )
                    upgraded.write_all(
                        io, out_buf.as_span(), stop_token=stop_token
                    )
                    closed = True
                    break
            if closed:
                break
            var n = upgraded.read(io, Span(scratch))
            if n <= 0:
                break
            codec.feed(Span(scratch).unsafe_subspan(offset=0, length=n))
        upgraded^.close(io)


struct _ReadyWatchArgs(not Movable):
    var ready_flag: MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin]
    var bound_addr: MutPointer[SockAddr, MutUnsafeUntrackedOrigin]
    var ready_file: String

    def __init__(
        out self,
        ready_flag: MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin],
        bound_addr: MutPointer[SockAddr, MutUnsafeUntrackedOrigin],
        ready_file: String,
    ):
        self.ready_flag = ready_flag
        self.bound_addr = bound_addr
        self.ready_file = ready_file


def _ready_watcher_entry(
    opaque: MutOpaquePointer[MutUnsafeUntrackedOrigin],
) -> MutOpaquePointer[MutUnsafeUntrackedOrigin]:
    var arg = opaque.unsafe_bitcast[_ReadyWatchArgs]()
    while arg[].ready_flag[].load[ordering=Ordering.acquire]() == 0:
        sleep(0.002)
    var port = arg[].bound_addr[].port()
    if arg[].ready_file.byte_length() > 0:
        try:
            with open(arg[].ready_file, "w") as f:
                f.write(String(port))
        except:
            pass
    print("READY", port)
    return MutOpaquePointer[MutUnsafeUntrackedOrigin].unsafe_dangling()


def _parse_int(s: String, default_val: Int) -> Int:
    try:
        return Int(s)
    except:
        return default_val


def _read_pem_file(path: String) raises -> String:
    with open(path, "r") as f:
        return f.read()


def main() raises:
    var args = argv()
    var mode = String("server-w1")
    var port = 0
    var cores = 1
    var cert_path = String("")
    var key_path = String("")
    var ready_file = String("")

    var i = 1
    while i < len(args):
        var a = String(args[i])
        if a == "--mode" and i + 1 < len(args):
            mode = String(args[i + 1])
            i += 2
        elif a == "--port" and i + 1 < len(args):
            port = _parse_int(String(args[i + 1]), 0)
            i += 2
        elif a == "--cores" and i + 1 < len(args):
            cores = _parse_int(String(args[i + 1]), 1)
            i += 2
        elif a == "--cert" and i + 1 < len(args):
            cert_path = String(args[i + 1])
            i += 2
        elif a == "--key" and i + 1 < len(args):
            key_path = String(args[i + 1])
            i += 2
        elif a == "--ready-file" and i + 1 < len(args):
            ready_file = String(args[i + 1])
            i += 2
        else:
            i += 1

    var cfg = ServerConfig()
    cfg.reuse_port = True
    cfg.backlog = 4096

    if mode == "server-w4-h2-tls":
        if cert_path.byte_length() == 0 or key_path.byte_length() == 0:
            raise Error("--cert and --key are required for server-w4-h2-tls")
        var cert_pem = _read_pem_file(cert_path)
        var key_pem = _read_pem_file(key_path)
        var alpn = List[String]()
        alpn.append(String("h2"))
        cfg.enable_h1 = False
        cfg.enable_h2 = True
        var tls_cfg = TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            tls13_ciphersuites=String("TLS_AES_128_GCM_SHA256"),
            alpn_protocols=alpn^,
        )
        var acceptor = TlsAcceptor(
            TlsServerConfig(
                CertKeyPair.from_pem_bytes(
                    cert_pem.as_bytes(), key_pem.as_bytes()
                ),
                tls_config=tls_cfg^,
            )
        )
        cfg.tls_acceptor = Optional(acceptor^)
    else:
        cfg.enable_h1 = True
        cfg.enable_h2 = False
        cfg.enable_h2c_prior_knowledge = False

    var n_cores = cores if cores >= 1 else 1
    with Runtime[DefaultProactor](
        RuntimeConfig(
            num_p_shards=n_cores,
            enable_heartbeat=False,
            enable_signal_handler=True,
        )
    ) as rt:
        var srv = HttpServer(cfg^)
        var bound_addr = SockAddr()
        var ready = Atomic[UInt8](0)
        var watch_arg = _ReadyWatchArgs(
            Pointer(to=ready).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=bound_addr).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            ready_file,
        )
        var th = _BenchThread.spawn(
            _ready_watcher_entry,
            Pointer(to=watch_arg)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        )
        var bind_addr = SockAddr.loopback(UInt16(port))
        var ob = Optional(
            Pointer(to=bound_addr).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()
        )
        var rf = Optional(
            Pointer(to=ready).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        )

        if mode == "server-w1":
            srv.serve_all_shards(
                rt[],
                bind_addr,
                http_service_fn(_w1_handler),
                on_bound=ob,
                ready_flag=rf,
            )
        elif mode == "server-w2":
            srv.serve_all_shards(
                rt[],
                bind_addr,
                http_service_fn(_w2_handler),
                on_bound=ob,
                ready_flag=rf,
            )
        elif mode == "server-w3":
            srv.serve_all_shards(
                rt[],
                bind_addr,
                _W3Service(),
                on_bound=ob,
                ready_flag=rf,
            )
        elif mode == "server-w4-h1":
            srv.serve_all_shards(
                rt[],
                bind_addr,
                _W4Service(is_tls=False),
                on_bound=ob,
                ready_flag=rf,
            )
        elif mode == "server-w4-h2-tls":
            srv.serve_all_shards(
                rt[],
                bind_addr,
                _W4Service(is_tls=True),
                on_bound=ob,
                ready_flag=rf,
            )
        elif mode == "server-w5-ws":
            var mk_ws = SharedMakeService(
                http_service_fn(_w5_upgrade_http_service)
            )
            srv.serve_all_shards(
                rt[],
                bind_addr,
                mk_ws,
                _BaselineWsUpgradeHandler(),
                on_bound=ob,
                ready_flag=rf,
            )
        else:
            raise Error(String("unknown mode: ", mode))

        _ = th.join()
        _ = th^
        _ = watch_arg^
        _ = ready
        _ = bound_addr
