"""Comparative `perno-web` benchmark server & HTTP open-loop `HdrLatencyHistogram` client.

Build with:
  mojo build --Werror -O3 -I . bench/bench_perno_web.mojo -o /tmp/bench_perno_web

Server modes:
  --mode server-w1         [--port 0] [--cores 1] [--ready-file PATH]
  --mode server-w2         [--port 0] [--cores 1] [--ready-file PATH]
  --mode server-w3         [--port 0] [--cores 1] [--ready-file PATH]
  --mode server-w4-h1      [--port 0] [--cores 1] [--ready-file PATH]
  --mode server-w4-h2-tls  [--port 0] [--cores 1] --cert CERT --key KEY [--ready-file PATH]
  --mode server-w5-ws      [--port 0] [--cores 1] [--ready-file PATH]

Client mode (open-loop latency via HdrLatencyHistogram):
  --mode open-loop --url URL [--rate 10000] [--secs 5] [--conns 32]
                   [--method GET|POST] [--body JSON] [--content-type CT]
                   [--h1-only] [--h2c] [--ca CA_PEM]
"""

from std.atomic import Atomic, Ordering
from std.ffi import c_int, external_call
from std.memory import MutOpaquePointer, MutPointer, Pointer
from std.sys.arg import argv
from std.time import perf_counter_ns, sleep

from perno import (
    Duration,
    FiberIo,
    IoGroup,
    Runtime,
    RuntimeConfig,
    SockAddr,
    run,
)
from perno.bytes import Bytes
from perno.introspect import HdrLatencyHistogram
from perno.spi import DefaultProactor, Send
from perno_http import (
    Body,
    ClientBuilder,
    ClientHandle,
    HeaderId,
    Method,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    Uri,
)
from perno_tls import (
    CertKeyPair,
    RootCertStore,
    TlsAcceptor,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
    TlsProtocolPreset,
    TlsServerConfig,
    TlsVerifyMode,
)
from perno_web import (
    App,
    Json,
    Path,
    Query,
    RequestIdLayer,
    SecurityHeadersLayer,
    StateRef,
    WebSocket,
    WebSocketUpgrade,
)
from perno_web.spi import WebIo, serve_on_runtime


comptime HELLO_BODY: StaticString = "Hello, World!"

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


@fieldwise_init
struct OrgUserPath(Defaultable, Deinitable, Movable):
    var org: String
    var id: Int


@fieldwise_init
struct ActiveQuery(Defaultable, Deinitable, Movable):
    var active: Bool


# Non-Defaultable JSON DTOs (Wave 1 `MaybeUninit[T]` reflection serde).
@fieldwise_init
struct EchoReq(Deinitable, Movable):
    var id: Int
    var name: String
    var active: Bool
    var score: Float64

    @inline(.always)
    def into_resp(deinit self) -> EchoResp:
        return EchoResp(self.id, self.name^, self.active, self.score, True)


@fieldwise_init
struct EchoResp(Deinitable, Movable):
    var id: Int
    var name: String
    var active: Bool
    var score: Float64
    var ok: Bool


@fieldwise_init
struct AppBanner(Copyable, Deinitable, Movable, Send):
    var service: StaticString
    var version: Int


def _w1_hello() -> StaticString:
    return HELLO_BODY


def _w2_stub() -> StaticString:
    return "ok"


def _w2_target(var p: Path[OrgUserPath], var q: Query[ActiveQuery]) -> String:
    var act_str: StaticString = "true" if q.value.active else "false"
    return String("org=", p.value.org, ",id=", p.value.id, ",active=", act_str)


def _w3_echo(var body: Json[EchoReq]) -> Json[EchoResp]:
    return Json(body^.into_value().into_resp())


def _w4_item(var st: StateRef[AppBanner]) -> String:
    return String(st.get().service, ":v", st.get().version)


def _w5_ws(var ws: WebSocketUpgrade) -> Response:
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


def _register_w2_routes(mut app: App) raises:
    # 49 realistic sibling/nested API routes + target #50
    app.get("/api/v1/health", _w2_stub)
    app.get("/api/v1/version", _w2_stub)
    app.get("/api/v1/status", _w2_stub)
    app.get("/api/v1/users", _w2_stub)
    app.get("/api/v1/users/{id}", _w2_stub)
    app.get("/api/v1/users/{id}/profile", _w2_stub)
    app.get("/api/v1/users/{id}/settings", _w2_stub)
    app.get("/api/v1/users/{id}/tokens", _w2_stub)
    app.get("/api/v1/orgs", _w2_stub)
    app.get("/api/v1/orgs/{org}", _w2_stub)
    app.get("/api/v1/orgs/{org}/members", _w2_stub)
    app.get("/api/v1/orgs/{org}/projects", _w2_stub)
    app.get("/api/v1/orgs/{org}/projects/{pid}", _w2_stub)
    app.get("/api/v1/orgs/{org}/projects/{pid}/issues", _w2_stub)
    app.get("/api/v1/orgs/{org}/projects/{pid}/issues/{iid}", _w2_stub)
    app.get("/api/v1/orgs/{org}/billing", _w2_stub)
    app.get("/api/v1/orgs/{org}/audit", _w2_stub)
    app.get("/api/v1/orgs/{org}/webhooks", _w2_stub)
    app.get("/api/v1/orgs/{org}/webhooks/{wid}", _w2_stub)
    app.get("/api/v1/teams/{team}/members", _w2_stub)
    app.get("/api/v1/teams/{team}/roles", _w2_stub)
    app.get("/api/v1/repos/{owner}/{repo}", _w2_stub)
    app.get("/api/v1/repos/{owner}/{repo}/branches", _w2_stub)
    app.get("/api/v1/repos/{owner}/{repo}/commits", _w2_stub)
    app.get("/api/v1/repos/{owner}/{repo}/pulls", _w2_stub)
    app.get("/api/v1/repos/{owner}/{repo}/pulls/{pr}", _w2_stub)
    app.get("/api/v1/repos/{owner}/{repo}/releases", _w2_stub)
    app.get("/api/v1/repos/{owner}/{repo}/tags", _w2_stub)
    app.get("/api/v1/deployments/{env}", _w2_stub)
    app.get("/api/v1/deployments/{env}/logs", _w2_stub)
    app.get("/api/v1/metrics/cpu", _w2_stub)
    app.get("/api/v1/metrics/mem", _w2_stub)
    app.get("/api/v1/metrics/net", _w2_stub)
    app.get("/api/v1/metrics/disk", _w2_stub)
    app.get("/api/v1/alerts", _w2_stub)
    app.get("/api/v1/alerts/{aid}", _w2_stub)
    app.get("/api/v1/notifications", _w2_stub)
    app.get("/api/v1/notifications/{nid}", _w2_stub)
    app.get("/api/v1/search/users", _w2_stub)
    app.get("/api/v1/search/repos", _w2_stub)
    app.get("/api/v1/search/issues", _w2_stub)
    app.get("/api/v1/admin/stats", _w2_stub)
    app.get("/api/v1/admin/flags", _w2_stub)
    app.get("/api/v1/admin/jobs", _w2_stub)
    app.get("/api/v1/admin/jobs/{jid}", _w2_stub)
    app.get("/api/v2/health", _w2_stub)
    app.get("/api/v2/users/{id}", _w2_stub)
    app.get("/api/v2/orgs/{org}/summary", _w2_stub)
    app.get("/static/{*rest}", _w2_stub)
    # Route #50: target route
    app.get("/api/v1/orgs/{org}/users/{id}", _w2_target)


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


def _run_server_mode(
    mode: String,
    port: Int,
    cores: Int,
    cert_path: String,
    key_path: String,
    ready_file: String,
) raises:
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

    var app = App()
    if mode == "server-w1":
        app.get("/", _w1_hello)
    elif mode == "server-w2":
        _register_w2_routes(app)
    elif mode == "server-w3":
        app.post("/api/v1/echo", _w3_echo)
    elif mode == "server-w4-h1" or mode == "server-w4-h2-tls":
        app.with_state(AppBanner("perno-bench", 1))
        app.get("/api/v1/item", _w4_item)
    elif mode == "server-w5-ws":
        app.get("/ws", _w5_ws)
    else:
        raise Error(String("unknown server mode: ", mode))

    var n_cores = cores if cores >= 1 else 1
    with Runtime[DefaultProactor](
        RuntimeConfig(
            num_p_shards=n_cores,
            enable_heartbeat=False,
            enable_signal_handler=True,
        )
    ) as rt:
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
        if mode == "server-w4-h1" or mode == "server-w4-h2-tls":
            var layer = RequestIdLayer() | SecurityHeadersLayer()
            serve_on_runtime(
                rt[],
                app^,
                layer^,
                bind_addr,
                cfg,
                on_bound=ob,
                ready_flag=rf,
            )
        else:
            serve_on_runtime(
                rt[],
                app^,
                bind_addr,
                cfg,
                on_bound=ob,
                ready_flag=rf,
            )
        _ = th.join()
        _ = th^
        _ = watch_arg^
        _ = ready
        _ = bound_addr


def _build_client_config(
    h1_only: Bool, h2c: Bool, ca_path: String
) raises -> ClientBuilder:
    var b = (
        ClientBuilder()
        .connect_timeout(Duration.secs(10))
        .request_timeout(Optional(Duration.secs(10)))
        .max_idle_per_host(128)
        .max_total_conns(512)
    )
    if h1_only:
        b = b^.http1_only()
    elif h2c:
        b = b^.http2_prior_knowledge()

    if ca_path.byte_length() > 0:
        var ca_pem = _read_pem_file(ca_path)
        var roots = RootCertStore.empty()
        _ = roots.add_pem_bytes(ca_pem.as_bytes())
        var alpn = List[String]()
        if not h1_only:
            alpn.append(String("h2"))
        if not h2c:
            alpn.append(String("http/1.1"))
        var tls_cfg = TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            tls13_ciphersuites=String("TLS_AES_128_GCM_SHA256"),
            alpn_protocols=alpn^,
        )
        var tc = TlsConnector(
            TlsClientConfig(
                verify_mode=TlsVerifyMode.FULL,
                root_store=Optional(roots^),
                tls_config=tls_cfg^,
            )
        )
        b = b^.tls_connector(tc^)
    else:
        b = b^.no_tls()
    return b^


struct _OpenLoopArg(Deinitable, Movable):
    var cli_ptr: MutPointer[
        ClientHandle[MutUnsafeUntrackedOrigin], MutUnsafeUntrackedOrigin
    ]
    var hist_ptr: MutPointer[HdrLatencyHistogram, MutUnsafeUntrackedOrigin]
    var uri: Uri
    var is_post: Bool
    var body_bytes: Bytes
    var content_type: Bytes
    var start_ns: UInt64
    var interval_ns: UInt64
    var n_workers: Int
    var worker_idx: Int
    var total_reqs: Int
    var ok_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin]
    var err_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        cli_ptr: MutPointer[
            ClientHandle[MutUnsafeUntrackedOrigin], MutUnsafeUntrackedOrigin
        ],
        hist_ptr: MutPointer[HdrLatencyHistogram, MutUnsafeUntrackedOrigin],
        uri: Uri,
        is_post: Bool,
        var body_bytes: Bytes,
        var content_type: Bytes,
        start_ns: UInt64,
        interval_ns: UInt64,
        n_workers: Int,
        worker_idx: Int,
        total_reqs: Int,
        ok_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin],
        err_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin],
    ):
        self.cli_ptr = cli_ptr
        self.hist_ptr = hist_ptr
        self.uri = uri.copy()
        self.is_post = is_post
        self.body_bytes = body_bytes^
        self.content_type = content_type^
        self.start_ns = start_ns
        self.interval_ns = interval_ns
        self.n_workers = n_workers
        self.worker_idx = worker_idx
        self.total_reqs = total_reqs
        self.ok_ptr = ok_ptr
        self.err_ptr = err_ptr


def _make_req(
    uri: Uri, is_post: Bool, body_bytes: Bytes, content_type: Bytes
) -> Request:
    var req = Request(
        method=Method.POST if is_post else Method.GET,
        uri=uri.copy(),
    )
    if is_post:
        if len(content_type) > 0:
            req.headers.append_validated(
                HeaderId.CONTENT_TYPE, Bytes(), content_type.copy()
            )
        req.body = Body.full(body_bytes.copy())
    return req^


def _open_loop_worker(
    mut io: FiberIo[DefaultProactor], var arg: _OpenLoopArg
) raises:
    var cptr = arg.cli_ptr
    var hptr = arg.hist_ptr
    var uri = arg.uri.copy()
    var is_post = arg.is_post
    var body_b = arg.body_bytes.copy()
    var ct_b = arg.content_type.copy()
    var okp = arg.ok_ptr
    var errp = arg.err_ptr
    var idx = arg.worker_idx
    while idx < arg.total_reqs:
        var sched_ns = arg.start_ns + UInt64(idx) * arg.interval_ns
        var now_ns = UInt64(perf_counter_ns())
        if sched_ns > now_ns:
            io.sleep(Duration.ns(sched_ns - now_ns))
        try:
            var req = _make_req(uri, is_post, body_b, ct_b)
            var resp = cptr[].send(io, req^)
            _ = resp.take_body().collect(io)
            var done_ns = UInt64(perf_counter_ns())
            if resp.status == StatusCode.OK:
                hptr[].record_open_loop(sched_ns, done_ns)
                okp[] += 1
            else:
                errp[] += 1
        except:
            errp[] += 1
        idx += arg.n_workers


def _run_open_loop(
    url: String,
    rate: Int,
    secs: Int,
    conns: Int,
    method_str: String,
    body_str: String,
    content_type_str: String,
    h1_only: Bool,
    h2c: Bool,
    ca_path: String,
) raises:
    var cfg = _build_client_config(h1_only, h2c, ca_path).build()
    var target = Uri.parse(Bytes.copy_from(url.as_bytes()))
    var target_rate = rate if rate >= 1 else 1000
    var dur_secs = secs if secs >= 1 else 5
    var n_conns = conns if conns >= 1 else 16
    var total_reqs = target_rate * dur_secs
    var interval_ns = UInt64(1_000_000_000 // target_rate)
    var is_post = method_str == "POST" or method_str == "post"
    var body_b = Bytes.copy_from(body_str.as_bytes())
    var ct_b = Bytes.copy_from(content_type_str.as_bytes())

    def _entry(
        mut io: FiberIo[DefaultProactor],
    ) raises {
        imm cfg,
        imm target,
        imm is_post,
        imm body_b,
        imm ct_b,
        imm n_conns,
        imm total_reqs,
        imm interval_ns,
        imm target_rate,
    } -> Bool:
        var client = cfg.build_local(io)
        with client^.closing(io) as cli:
            var cli_ptr = (
                Pointer(to=cli)
                .unsafe_bitcast[ClientHandle[MutUnsafeUntrackedOrigin]]()
                .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            )
            # Warmup connections
            for _ in range(n_conns * 2):
                var wreq = _make_req(target, is_post, body_b, ct_b)
                var wr = cli.send(io, wreq^)
                _ = wr.take_body().collect(io)

            var hists = List[HdrLatencyHistogram](capacity=n_conns)
            var ok_counts = List[Int](length=n_conns, fill=0)
            var err_counts = List[Int](length=n_conns, fill=0)
            for _ in range(n_conns):
                hists.append(HdrLatencyHistogram())

            var grp = IoGroup.for_io(io)
            var start_ns = UInt64(perf_counter_ns()) + UInt64(10_000_000)
            for i in range(n_conns):
                var hp = Pointer(to=hists[i]).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
                var op = Pointer(to=ok_counts[i]).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
                var ep = Pointer(to=err_counts[i]).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
                grp.spawn(
                    io,
                    _OpenLoopArg(
                        cli_ptr,
                        hp,
                        target,
                        is_post,
                        body_b.copy(),
                        ct_b.copy(),
                        start_ns,
                        interval_ns,
                        n_conns,
                        i,
                        total_reqs,
                        op,
                        ep,
                    ),
                    _open_loop_worker,
                    usable_stack_bytes=256 * 1024,
                )
            grp^.wait_all_raising(io)
            var end_ns = UInt64(perf_counter_ns())

            var merged = HdrLatencyHistogram()
            var ok_tot = 0
            var err_tot = 0
            for i in range(n_conns):
                merged.merge(hists[i])
                ok_tot += ok_counts[i]
                err_tot += err_counts[i]

            var elapsed_s = Float64(end_ns - start_ns) / 1e9
            var achieved_rps = Float64(ok_tot) / elapsed_s
            print(
                "OPEN_LOOP target_rps=",
                target_rate,
                " achieved_rps=",
                achieved_rps,
                " ok=",
                ok_tot,
                " err=",
                err_tot,
                " p50_us=",
                Float64(merged.percentile_ns(50.0)) / 1000.0,
                " p99_us=",
                Float64(merged.percentile_ns(99.0)) / 1000.0,
                " p999_us=",
                Float64(merged.percentile_ns(99.9)) / 1000.0,
            )
        return True

    _ = run(_entry)


def main() raises:
    var args = argv()
    var mode = String("server-w1")
    var port = 0
    var cores = 1
    var cert_path = String("")
    var key_path = String("")
    var ca_path = String("")
    var ready_file = String("")
    var url = String("")
    var conns = 32
    var rate = 10000
    var secs = 5
    var method_str = String("GET")
    var body_str = String("")
    var content_type_str = String("application/json")
    var h1_only = False
    var h2c = False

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
        elif a == "--ca" and i + 1 < len(args):
            ca_path = String(args[i + 1])
            i += 2
        elif a == "--ready-file" and i + 1 < len(args):
            ready_file = String(args[i + 1])
            i += 2
        elif a == "--url" and i + 1 < len(args):
            url = String(args[i + 1])
            i += 2
        elif a == "--conns" and i + 1 < len(args):
            conns = _parse_int(String(args[i + 1]), 32)
            i += 2
        elif a == "--rate" and i + 1 < len(args):
            rate = _parse_int(String(args[i + 1]), 10000)
            i += 2
        elif a == "--secs" and i + 1 < len(args):
            secs = _parse_int(String(args[i + 1]), 5)
            i += 2
        elif a == "--method" and i + 1 < len(args):
            method_str = String(args[i + 1])
            i += 2
        elif a == "--body" and i + 1 < len(args):
            body_str = String(args[i + 1])
            i += 2
        elif a == "--content-type" and i + 1 < len(args):
            content_type_str = String(args[i + 1])
            i += 2
        elif a == "--h1-only":
            h1_only = True
            i += 1
        elif a == "--h2c":
            h2c = True
            i += 1
        else:
            i += 1

    if mode == "open-loop":
        _run_open_loop(
            url,
            rate,
            secs,
            conns,
            method_str,
            body_str,
            content_type_str,
            h1_only,
            h2c,
            ca_path,
        )
    else:
        _run_server_mode(mode, port, cores, cert_path, key_path, ready_file)
