"""ASan/LSan, TSan, and multi-shard lifecycle churn verification suite for `perno-web`.

Exercises:
  1. Non-trivial destructor & refcount hygiene for `LocalRc`, `ResponseScratchPool`,
     and boxed `App`/`Router` closures + `!Send` `ShardState` drop on shutdown
  2. Multi-shard (`num_p_shards=2`) `AppMakeService` + `LayeredMakeService`
     (`RequestIdLayer`, `SecurityHeadersLayer`, `CompressionLayer`) with
     per-shard `!Send` `ShardState` (zero locks/atomics) + shared `State`
  3. Concurrent `Json[T]`, `WebSocketUpgrade` (`into_split()`), `Sse` (including
     early aborted stream), and `ServeDir` (`Body.Stream`, `ETag`, `Range`)
     traffic over H1.1, `h2c`, and TLS 1.3 ALPN `h2`, plus graceful shutdown
"""

from std.atomic import Atomic, Ordering
from std.collections import Array, List
from std.memory import MutOpaquePointer, MutPointer, Pointer
from std.os import remove, rmdir
from std.os.path import exists
from std.sys import CompilationTarget
from std.sys.defines import get_defined_bool, get_defined_int
from std.testing import TestSuite, assert_equal, assert_true
from std.time import sleep

from perno import (
    Duration,
    FiberIo,
    RuntimeConfig,
    SockAddr,
    StopToken,
    TcpStream,
    sim_run,
)
from perno.bytes import Bytes, BytesMut
from perno.spi import Send, Sync
from perno.spi import CoreShard, FiberExecutor
from perno.spi import File, OpenOptions, create_dir
from perno.spi import random_u64
from perno.spi import EagerIo, Io
from perno.spi import (
    EpollProactor,
    KqueueProactor,
    Proactor,
    Runtime,
    SimProactor,
)
from perno.service import Service
from perno.sys.thread import Thread
from perno_tls import (
    CertKeyPair,
    RootCertStore,
    TlsAcceptor,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
    TlsProtocolPreset,
    TlsServerConfig,
)
from perno_tls.spi import OpenSsl3Backend
from perno_http import (
    Body,
    ClientBuilder,
    HeaderId,
    HttpClient,
    Method,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    Uri,
)
from perno_web import (
    App,
    CompressionLayer,
    Json,
    Path,
    RequestIdLayer,
    SecurityHeadersLayer,
    ServeDir,
    ShardState,
    Sse,
    SseEvent,
    SseSender,
    State,
    WebContext,
    WebSocket,
    WebSocketUpgrade,
    WsCloseCode,
    WsConfig,
    WsMessage,
)
from perno_web.extract import WebIo
from perno_web.metrics import MetricsRegistry
from perno_web.middleware import LayeredMakeService
from perno_web.scratch import LocalRc, ResponseScratchPool
from perno_web.security import (
    RateLimitAlgorithm,
    RateLimitConfig,
    RateLimitKeyKind,
    RateLimitLayer,
)
from perno_web.server import serve_on_runtime
from perno_web.session import InMemorySessionStore, SessionData
from perno_web.spi import WS_OPCODE_TEXT, WsFrameCodec
from tests.support.test_certs import (
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    server_chain_pem,
)


# ===-----------------------------------------------------------------------===#
# 1. Non-Trivial Destructor & LocalRc / ShardState Lifecycle Hygiene
# ===-----------------------------------------------------------------------===#


struct _DropTracker(Defaultable, not Movable):
    var created: Atomic[Int]
    var dropped: Atomic[Int]

    def __init__(out self):
        self.created = Atomic[Int](0)
        self.dropped = Atomic[Int](0)


@fieldwise_init
struct _DropTrackerSeed(Copyable, Deinitable, Movable, Send, Sync):
    """`Send & Sync` handle to an atomic `_DropTracker` for multi-shard state factories.
    """

    var ptr: MutPointer[_DropTracker, MutUnsafeUntrackedOrigin]


struct _LocalShardState(Deinitable, Movable):
    """Per-shard `!Send` state holding non-atomic allocations & drop tracking.
    """

    var shard_id: Int
    var hits: Int
    var history: List[Int]
    var tracker: MutPointer[_DropTracker, MutUnsafeUntrackedOrigin]
    var active: Bool

    def __init__(
        out self,
        shard_id: Int,
        tracker: MutPointer[_DropTracker, MutUnsafeUntrackedOrigin],
    ):
        self.shard_id = shard_id
        self.hits = 0
        self.history = List[Int](capacity=16)
        self.tracker = tracker
        self.active = True
        _ = tracker[].created.fetch_add[ordering=Ordering.relaxed](1)

    def __init__(out self, *, deinit move: Self):
        self.shard_id = move.shard_id
        self.hits = move.hits
        self.history = move.history^
        self.tracker = move.tracker
        self.active = move.active

    def __deinit__(deinit self):
        if self.active:
            _ = self.tracker[].dropped.fetch_add[ordering=Ordering.relaxed](1)


def test_local_rc_scratch_pool_and_make_service_zero_leaks() raises:
    var dt = _DropTracker()
    var dt_ptr = Pointer(to=dt).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()

    # 1. LocalRc + ResponseScratchPool churn
    for s in range(8):
        var rc0 = LocalRc(
            ResponseScratchPool(slab_size=4096, ring_size=4, shard_id=s)
        )
        var rc1 = rc0.copy()
        var rc2 = rc1.copy()
        for _ in range(10):
            var b = rc1.as_mut_ptr()[].next_request_id_bytes()
            assert_equal(len(b), 32)
            _ = b^
        _ = rc0^
        _ = rc2^
        _ = rc1^

    # 2. AppMakeService multi-shard creation & teardown
    var app = App()

    def _mk(seed: _DropTrackerSeed, sid: Int) -> _LocalShardState:
        return _LocalShardState(sid, seed.ptr)

    def _ping(var sh: ShardState[_LocalShardState]) -> String:
        sh.get_mut().hits += 1
        sh.get_mut().history.append(sh.get().hits)
        return String("s=", sh.get().shard_id, ",h=", sh.get().hits)

    app.with_shard_state_with[_LocalShardState, _DropTrackerSeed](
        _DropTrackerSeed(dt_ptr), _mk
    )
    app.get("/ping", _ping)

    var mk = app^.into_make_service()
    var io = EagerIo()
    var tok = StopToken()
    for _ in range(4):
        var s0 = mk.make_service(0)
        var s1 = mk.make_service(1)
        var s0_clone = s0.copy()
        var r0 = s0.call(io, Request.get("/ping"), tok)
        assert_equal(r0.take_body().collect(io), Bytes.from_static("s=0,h=1"))
        var r0b = s0_clone.call(io, Request.get("/ping"), tok)
        assert_equal(r0b.take_body().collect(io), Bytes.from_static("s=0,h=2"))
        var r1 = s1.call(io, Request.get("/ping"), tok)
        assert_equal(r1.take_body().collect(io), Bytes.from_static("s=1,h=1"))
        _ = s0_clone^
        _ = s0^
        _ = s1^

    _ = mk^
    assert_equal(dt.created.load[ordering=Ordering.acquire](), 8)
    assert_equal(dt.dropped.load[ordering=Ordering.acquire](), 8)


# ===-----------------------------------------------------------------------===#
# 2. Multi-Shard Full Lifecycle (AppState + !Send ShardState + Json + WS + SSE + ServeDir)
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _LifecycleAppState(Copyable, Deinitable, Movable, Send):
    var service_name: StaticString


@fieldwise_init
struct _ItemIn(Defaultable, Deinitable, Movable):
    var title: String
    var count: Int


@fieldwise_init
struct _ItemOut(Defaultable, Deinitable, Movable):
    var service: StaticString
    var id: Int
    var shard_id: Int
    var shard_hits: Int
    var title: String
    var count: Int


def _json_shard_route(
    var id: Path[Int],
    var st: State[_LifecycleAppState],
    var sh: ShardState[_LocalShardState],
    var payload: Json[_ItemIn],
) -> Tuple[StatusCode, Json[_ItemOut]]:
    sh.get_mut().hits += 1
    sh.get_mut().history.append(id.value)
    return (
        StatusCode.CREATED,
        Json(
            _ItemOut(
                st.value.service_name,
                id.value,
                sh.get().shard_id,
                sh.get().hits,
                payload.value.title.copy(),
                payload.value.count,
            )
        ),
    )


def _ws_split_route(var ws: WebSocketUpgrade) -> Response:
    def _on_ws(mut wio: WebIo, var sock: WebSocket) raises:
        var rh, wh = sock^.into_split(wio)
        while True:
            var m_opt = rh.recv(wio)
            if not m_opt:
                break
            var m = m_opt.unsafe_take()
            if m.is_text():
                wh.send_text(wio, String("ws:", m.as_text()))
            elif m.is_ping():
                wh.send_pong(wio, m.as_bytes())
            elif m.is_close():
                wh.close_frame(wio, m.close_code)
                break
        rh^.close(wio)
        wh^.close(wio)

    return ws^.on_upgrade(_on_ws)


def _sse_lifecycle_route(mut ctx: WebContext[WebIo]) raises -> Response:
    def _prod(mut wio: WebIo, mut sender: SseSender) raises:
        sender.send(wio, SseEvent().event("lc").id("1").data("ev-1"))
        sender.send(wio, SseEvent().event("lc").id("2").data("ev-2"))

    return Sse.spawn_ctx(ctx, _prod, capacity=4).into_response()


struct _LifecycleClientArg[P: Proactor](not Movable):
    var ready_ptr: MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin]
    var addr_ptr: MutPointer[SockAddr, MutUnsafeUntrackedOrigin]
    var connector: Optional[TlsConnector]
    var use_tls: Bool
    var use_h2_prior: Bool
    var iters: Int
    var ok_count: Atomic[Int]

    def __init__(
        out self,
        ready_ptr: MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin],
        addr_ptr: MutPointer[SockAddr, MutUnsafeUntrackedOrigin],
        var connector: Optional[TlsConnector],
        use_tls: Bool,
        use_h2_prior: Bool,
        iters: Int,
    ):
        self.ready_ptr = ready_ptr
        self.addr_ptr = addr_ptr
        self.connector = connector^
        self.use_tls = use_tls
        self.use_h2_prior = use_h2_prior
        self.iters = iters
        self.ok_count = Atomic[Int](0)


def _lifecycle_client_worker[
    P: Proactor
](arg_opaque: MutOpaquePointer[MutUnsafeUntrackedOrigin]) -> MutOpaquePointer[
    MutUnsafeUntrackedOrigin
]:
    var arg = arg_opaque.unsafe_bitcast[_LifecycleClientArg[P]]()
    while arg[].ready_ptr[].load[ordering=Ordering.acquire]() == 0:
        sleep(0.001)
    var addr = arg[].addr_ptr[].copy()
    var use_tls = arg[].use_tls
    var use_h2_prior = arg[].use_h2_prior
    var iters = arg[].iters
    var ok_ptr = Pointer(to=arg[].ok_count).unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()
    var conn_opt = arg[].connector.copy()
    var conn_ptr = Pointer(to=conn_opt).unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()

    try:
        var shard = CoreShard[P]()
        var exec = FiberExecutor(shard)

        def _cli_entry(
            mut io: FiberIo[P],
        ) raises {
            imm addr,
            imm use_tls,
            imm use_h2_prior,
            imm iters,
            imm ok_ptr,
            imm conn_ptr,
        }:
            var builder = ClientBuilder()
            if conn_ptr[]:
                builder = builder^.tls_connector(conn_ptr[].unsafe_take())
            if not use_tls:
                if use_h2_prior:
                    builder = builder^.http2_prior_knowledge()
                else:
                    builder = builder^.http1_only()

            var cli = builder.build_local(io)
            with cli^.closing(io) as c:
                var scheme = "https://" if use_tls else "http://"
                var base = String(scheme, "127.0.0.1:", addr.port())
                for i in range(iters):
                    # 1. Json POST with Path + State + !Send ShardState + RequestId + SecurityHeaders + Compression
                    var item_uri = Uri.parse(
                        Bytes.copy_from(
                            String(base, "/items/", String(i + 1)).as_bytes()
                        )
                    )
                    var r_json = c.send(
                        io,
                        Request.builder()
                        .method(Method.POST)
                        .uri(item_uri^)
                        .header(HeaderId.CONTENT_TYPE, "application/json")
                        .header(HeaderId.ACCEPT_ENCODING, "gzip")
                        .body('{"title":"lc","count":3}')
                        .build(),
                    )
                    if r_json.status == StatusCode.CREATED:
                        _ = r_json.take_body().collect(io)
                        _ = ok_ptr[].fetch_add[ordering=Ordering.relaxed](1)

                    # 2. Static file Body.Stream + ETag/304 + Range/206
                    var r_st = c.get(io, String(base, "/static/asset.bin"))
                    if r_st.status == StatusCode.OK:
                        if i % 2 == 0:
                            var b = r_st.take_body().collect(io)
                            if len(b) == 40 * 1024:
                                _ = ok_ptr[].fetch_add[
                                    ordering=Ordering.relaxed
                                ](1)
                        else:
                            # Exercise early Body.Stream abort on H1 & H2
                            r_st.take_body().abort()
                            _ = ok_ptr[].fetch_add[ordering=Ordering.relaxed](1)

                    var rng_uri = Uri.parse(
                        Bytes.copy_from(
                            String(base, "/static/small.txt").as_bytes()
                        )
                    )
                    var r_rng = c.send(
                        io,
                        Request.builder()
                        .uri(rng_uri^)
                        .header(HeaderId.RANGE, "bytes=0-3")
                        .build(),
                    )
                    if r_rng.status == StatusCode.PARTIAL_CONTENT:
                        _ = r_rng.take_body().collect(io)
                        _ = ok_ptr[].fetch_add[ordering=Ordering.relaxed](1)

                    # 3. SSE streaming
                    var r_sse = c.get(io, String(base, "/events"))
                    if r_sse.status == StatusCode.OK:
                        var sb = r_sse.take_body().collect(io)
                        if "data: ev-2" in String(from_utf8_lossy=sb.as_span()):
                            _ = ok_ptr[].fetch_add[ordering=Ordering.relaxed](1)

                # 4. WebSocket split full-duplex echo + close handshake (plaintext H1.1)
                if not use_tls and not use_h2_prior:
                    var mask: Array[UInt8, 4] = [0x11, 0x22, 0x33, 0x44]
                    var tcp_ws = TcpStream.connect(io, addr)
                    with tcp_ws^.closing(io) as wsc:
                        var wire = BytesMut()
                        wire.extend(
                            String(
                                "GET /ws HTTP/1.1\r\n"
                                "Host: localhost\r\n"
                                "Upgrade: websocket\r\n"
                                "Connection: Upgrade\r\n"
                                "Sec-WebSocket-Version: 13\r\n"
                                "Sec-WebSocket-Key:"
                                " dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                            ).as_bytes()
                        )
                        WsFrameCodec.encode_frame(
                            wire,
                            True,
                            WS_OPCODE_TEXT,
                            "tsan".as_bytes(),
                            Optional(mask.copy()),
                        )
                        WsFrameCodec.encode_message(
                            wire,
                            WsMessage.close(1000, "bye"),
                            Optional(mask.copy()),
                        )
                        _ = wsc[].send_all(io, wire.as_span())

                        var rbuf = List[UInt8]()
                        var tmp = List[UInt8](capacity=4096)
                        tmp.resize(4096, UInt8(0))
                        while True:
                            var n = wsc[].read(io, Span(tmp))
                            if n <= 0:
                                break
                            for k in range(n):
                                rbuf.append(tmp[k])
                        var raw = String(from_utf8_lossy=Span(rbuf))
                        if "101 Switching Protocols" in raw:
                            var off = raw.find("\r\n\r\n").value() + 4
                            var cli_codec = WsFrameCodec(
                                WsConfig(), is_server=False
                            )
                            cli_codec.feed(
                                Span(rbuf).unsafe_subspan(
                                    offset=off, length=len(rbuf) - off
                                )
                            )
                            var m1_opt = cli_codec.next_message()
                            var m1 = m1_opt.unsafe_take()
                            var m2_opt = cli_codec.next_message()
                            var m2 = m2_opt.unsafe_take()
                            if (
                                m1.is_text()
                                and m1.as_text() == "ws:tsan"
                                and m2.is_close()
                                and m2.close_code == WsCloseCode.NORMAL
                            ):
                                _ = ok_ptr[].fetch_add[
                                    ordering=Ordering.relaxed
                                ](1)

        exec.run_fiber(_cli_entry)
        _ = conn_opt^
    except:
        pass

    return MutOpaquePointer[MutUnsafeUntrackedOrigin].unsafe_dangling()


struct _LifecycleCoordArg[P: Proactor](not Movable):
    var rt_ptr: MutPointer[Runtime[Self.P], MutUnsafeUntrackedOrigin]
    var ready_ptr: MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin]
    var addr_ptr: MutPointer[SockAddr, MutUnsafeUntrackedOrigin]
    var use_tls: Bool
    var connector: Optional[TlsConnector]
    var ok_total: Atomic[Int]

    def __init__(
        out self,
        rt_ptr: MutPointer[Runtime[Self.P], MutUnsafeUntrackedOrigin],
        ready_ptr: MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin],
        addr_ptr: MutPointer[SockAddr, MutUnsafeUntrackedOrigin],
        use_tls: Bool,
        var connector: Optional[TlsConnector],
    ):
        self.rt_ptr = rt_ptr
        self.ready_ptr = ready_ptr
        self.addr_ptr = addr_ptr
        self.use_tls = use_tls
        self.connector = connector^
        self.ok_total = Atomic[Int](0)


def _lifecycle_coord_worker[
    P: Proactor
](arg_opaque: MutOpaquePointer[MutUnsafeUntrackedOrigin]) -> MutOpaquePointer[
    MutUnsafeUntrackedOrigin
]:
    var arg = arg_opaque.unsafe_bitcast[_LifecycleCoordArg[P]]()
    while arg[].ready_ptr[].load[ordering=Ordering.acquire]() == 0:
        sleep(0.001)
    var rptr = arg[].ready_ptr
    var aptr = arg[].addr_ptr

    try:
        if arg[].use_tls:
            var c1 = _LifecycleClientArg[P](
                rptr, aptr, arg[].connector.copy(), True, False, 4
            )
            var c2 = _LifecycleClientArg[P](
                rptr, aptr, arg[].connector.copy(), True, False, 4
            )
            var t1 = Thread.spawn(
                _lifecycle_client_worker[P],
                Pointer(to=c1)
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            )
            var t2 = Thread.spawn(
                _lifecycle_client_worker[P],
                Pointer(to=c2)
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            )
            _ = t1.join()
            _ = t2.join()
            if case .some(ref cc1) = c1.connector:
                cc1.clear_cache()
            if case .some(ref cc2) = c2.connector:
                cc2.clear_cache()
            _ = arg[].ok_total.fetch_add[ordering=Ordering.relaxed](
                c1.ok_count.load[ordering=Ordering.acquire]()
                + c2.ok_count.load[ordering=Ordering.acquire]()
            )
        else:
            var c1 = _LifecycleClientArg[P](
                rptr, aptr, arg[].connector.copy(), False, False, 4
            )
            var c2 = _LifecycleClientArg[P](
                rptr, aptr, arg[].connector.copy(), False, True, 4
            )
            var t1 = Thread.spawn(
                _lifecycle_client_worker[P],
                Pointer(to=c1)
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            )
            var t2 = Thread.spawn(
                _lifecycle_client_worker[P],
                Pointer(to=c2)
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            )
            _ = t1.join()
            _ = t2.join()
            if case .some(ref cc1) = c1.connector:
                cc1.clear_cache()
            if case .some(ref cc2) = c2.connector:
                cc2.clear_cache()
            _ = arg[].ok_total.fetch_add[ordering=Ordering.relaxed](
                c1.ok_count.load[ordering=Ordering.acquire]()
                + c2.ok_count.load[ordering=Ordering.acquire]()
            )
    except:
        pass

    arg[].rt_ptr[].request_stop()
    return MutOpaquePointer[MutUnsafeUntrackedOrigin].unsafe_dangling()


def _run_multishard_web_lifecycle[
    P: Proactor
](
    backend: OpenSsl3Backend,
    static_root: String,
    use_tls: Bool,
    num_shards: Int = 2,
) raises:
    var scfg = ServerConfig()
    var cli_conn: Optional[TlsConnector]
    if use_tls:
        comptime IS_TSAN = (
            get_defined_int["__SANITIZE_THREAD", 0]() != 0
            or get_defined_bool["PERNO_SANITIZE_THREAD", False]()
        )
        var use_tickets = True if (num_shards <= 1 or not IS_TSAN) else False
        var chain = server_chain_pem()
        var alpn = List[String]()
        alpn.append(String("h2"))
        alpn.append(String("http/1.1"))
        var acc = TlsAcceptor(
            TlsServerConfig(
                CertKeyPair.from_pem_bytes(
                    chain.as_bytes(),
                    SERVER_KEY_PEM.as_bytes(),
                    Optional(backend.copy()),
                ),
                enable_tickets=use_tickets,
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    alpn_protocols=alpn.copy(),
                ),
            ),
            backend=Optional(backend.copy()),
        )
        scfg.tls_acceptor = Optional(acc^)
        var roots = RootCertStore.empty(Optional(backend.copy()))
        _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
        cli_conn = Optional(
            TlsConnector(
                TlsClientConfig(
                    root_store=Optional(roots^),
                    tls_config=TlsConfig(
                        preset=TlsProtocolPreset.TLS_1_3_ONLY,
                        alpn_protocols=alpn^,
                    ),
                ),
                backend=Optional(backend.copy()),
            )
        )
    else:
        cli_conn = Optional(
            TlsConnector(
                TlsClientConfig(),
                backend=Optional(backend.copy()),
            )
        )

    var drop_tracker = _DropTracker()
    var dt_ptr = Pointer(to=drop_tracker).unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()

    var app = App()
    app.with_state(_LifecycleAppState("perno-web-lc"))

    def _mk_shard(seed: _DropTrackerSeed, sid: Int) -> _LocalShardState:
        return _LocalShardState(sid, seed.ptr)

    app.with_shard_state_with[_LocalShardState, _DropTrackerSeed](
        _DropTrackerSeed(dt_ptr), _mk_shard
    )
    app.post("/items/{id}", _json_shard_route)
    app.get("/ws", _ws_split_route)
    app.get_ctx("/events", _sse_lifecycle_route)
    ServeDir(static_root, stream_threshold=16384, chunk_size=16384).mount(
        app.router, "/static"
    )

    var stack = (
        RequestIdLayer()
        | SecurityHeadersLayer()
        | CompressionLayer(min_compress_bytes=64)
    )
    var make_svc = LayeredMakeService(app^.into_make_service(), stack^)

    var ready = Atomic[UInt8](0)
    var bound_addr = SockAddr()

    with Runtime[P](
        RuntimeConfig(num_p_shards=num_shards, enable_heartbeat=False)
    ) as rt:
        var coord = _LifecycleCoordArg[P](
            Pointer(to=rt[]).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=ready).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=bound_addr).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            use_tls,
            cli_conn^,
        )
        var cthr = Thread.spawn(
            _lifecycle_coord_worker[P],
            Pointer(to=coord)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        )

        serve_on_runtime(
            rt[],
            make_svc,
            SockAddr.loopback(0),
            config=scfg,
            on_bound=Optional(
                Pointer(to=bound_addr).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
            ),
            ready_flag=Optional(
                Pointer(to=ready).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            ),
        )
        _ = cthr.join()
        var expected_ok = 32 if use_tls else 33
        assert_equal(
            coord.ok_total.load[ordering=Ordering.acquire](), expected_ok
        )
        if case .some(ref cc) = coord.connector:
            cc.clear_cache()

    _ = scfg^
    _ = make_svc^
    assert_equal(
        drop_tracker.created.load[ordering=Ordering.acquire](), num_shards
    )
    assert_equal(
        drop_tracker.dropped.load[ordering=Ordering.acquire](), num_shards
    )


def test_multishard_app_make_service_full_lifecycle() raises:
    var io = EagerIo()
    var root = String("/tmp/perno_web_san_", String(random_u64()))
    create_dir(io, root)
    var small_path = root + "/small.txt"
    var bin_path = root + "/asset.bin"
    try:
        var f1 = File.open(io, small_path, OpenOptions.write_create())
        with f1^.closing(io) as fh1:
            _ = fh1.write_all_at(io, Int64(0), "0123456789".as_bytes())

        var big = List[UInt8](capacity=40 * 1024)
        for i in range(40 * 1024):
            big.append(UInt8(ord("a") + (i % 26)))
        var f2 = File.open(io, bin_path, OpenOptions.write_create())
        with f2^.closing(io) as fh2:
            _ = fh2.write_all_at(io, Int64(0), Span(big))

        comptime P = (
            KqueueProactor if CompilationTarget.is_macos() else EpollProactor
        )
        var backend = OpenSsl3Backend()
        _run_multishard_web_lifecycle[P](
            backend, root, use_tls=False, num_shards=2
        )
        _run_multishard_web_lifecycle[P](
            backend, root, use_tls=True, num_shards=1
        )
        _run_multishard_web_lifecycle[P](
            backend, root, use_tls=True, num_shards=2
        )
        _ = backend^
    finally:
        if exists(small_path):
            try:
                remove(small_path)
            except:
                pass
        if exists(bin_path):
            try:
                remove(bin_path)
            except:
                pass
        if exists(root):
            try:
                rmdir(root)
            except:
                pass


struct _V02TsanArg(Deinitable, not Movable):
    var shard_id: Int
    var iters: Int
    var metrics: MetricsRegistry
    var store: InMemorySessionStore
    var shared_rl: RateLimitLayer
    var local_rl: RateLimitLayer
    var ok: Atomic[Int]

    def __init__(
        out self,
        shard_id: Int,
        iters: Int,
        metrics: MetricsRegistry,
        store: InMemorySessionStore,
        shared_rl: RateLimitLayer,
        local_rl: RateLimitLayer,
    ):
        self.shard_id = shard_id
        self.iters = iters
        self.metrics = metrics.copy()
        self.store = store.copy()
        self.shared_rl = shared_rl.copy()
        self.local_rl = local_rl.copy()
        self.ok = Atomic[Int](0)


def _v02_tsan_worker(
    arg_opaque: MutOpaquePointer[MutUnsafeUntrackedOrigin],
) -> MutOpaquePointer[MutUnsafeUntrackedOrigin]:
    var arg = arg_opaque.unsafe_bitcast[_V02TsanArg]()
    var sh = arg[].shard_id
    var iters = arg[].iters
    var io = EagerIo()
    var tok = StopToken()
    var d = SessionData()
    try:
        d.set("k", "v", 1024)
    except:
        pass

    def _rl_ok() -> StaticString:
        return "ok"

    var app_s = App()
    var app_l = App()
    try:
        app_s.get("/rl", _rl_ok)
        app_l.get("/rl", _rl_ok)
        var svc_shared = (
            arg[].shared_rl.copy().layer_for_shard(app_s^.into_service(sh), sh)
        )
        var svc_local = (
            arg[].local_rl.copy().layer_for_shard(app_l^.into_service(sh), sh)
        )
        var uri = Uri.parse(Bytes.from_static("/rl"))
        for i in range(iters):
            arg[].metrics.record_match(sh)
            arg[].metrics.record_response(
                sh, StatusCode.OK, UInt64((i + 1) * 1000)
            )
            if i % 8 == 0:
                arg[].metrics.record_rate_limited(sh)
                var prom = arg[].metrics.render_prometheus()
                if len(prom) > 0:
                    _ = arg[].ok.fetch_add[ordering=Ordering.relaxed](1)
            var sid = String("s-", sh, "-", i % 16)
            arg[].store.save(io, sid, d, Duration.secs(60), tok)
            _ = arg[].store.load(io, sid, tok)

            var r_sh = svc_shared.call(io, Request(Method.GET, uri.copy()), tok)
            r_sh.take_body().abort()
            var r_lo = svc_local.call(io, Request(Method.GET, uri.copy()), tok)
            r_lo.take_body().abort()
        svc_shared.on_shard_shutdown(io)
        svc_local.on_shard_shutdown(io)
    except:
        pass
    _ = arg[].ok.fetch_add[ordering=Ordering.release](1)
    return arg_opaque


def test_v02_multishard_tsan_metrics_and_sessions() raises:
    var metrics = MetricsRegistry()
    var store = InMemorySessionStore(max_sessions=64)
    var shared_rl = RateLimitLayer(
        RateLimitConfig(
            rate_per_sec=1000.0,
            burst=1000,
            algorithm=RateLimitAlgorithm.GCRA,
            key_kind=RateLimitKeyKind.GLOBAL,
            max_entries=128,
            shared_across_shards=True,
        )
    )
    var local_rl = RateLimitLayer(
        RateLimitConfig(
            rate_per_sec=1000.0,
            burst=1000,
            algorithm=RateLimitAlgorithm.GCRA,
            key_kind=RateLimitKeyKind.GLOBAL,
            max_entries=128,
            shared_across_shards=False,
        )
    )
    var iters = 64

    var a0 = _V02TsanArg(0, iters, metrics, store, shared_rl, local_rl)
    var a1 = _V02TsanArg(1, iters, metrics, store, shared_rl, local_rl)
    var a2 = _V02TsanArg(2, iters, metrics, store, shared_rl, local_rl)
    var a3 = _V02TsanArg(3, iters, metrics, store, shared_rl, local_rl)

    var t0 = Thread.spawn(
        _v02_tsan_worker,
        Pointer(to=a0)
        .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        .unsafe_bitcast[NoneType](),
    )
    var t1 = Thread.spawn(
        _v02_tsan_worker,
        Pointer(to=a1)
        .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        .unsafe_bitcast[NoneType](),
    )
    var t2 = Thread.spawn(
        _v02_tsan_worker,
        Pointer(to=a2)
        .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        .unsafe_bitcast[NoneType](),
    )
    var t3 = Thread.spawn(
        _v02_tsan_worker,
        Pointer(to=a3)
        .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        .unsafe_bitcast[NoneType](),
    )

    # Concurrent main-thread Prometheus scrapes & snapshots while all 4 shards mutate!
    for _ in range(32):
        var snap = metrics.snapshot()
        _ = snap.routes_matched
        var prom = metrics.render_prometheus()
        assert_true(len(prom) > 0)

    _ = t0.join()
    _ = t1.join()
    _ = t2.join()
    _ = t3.join()
    _ = a0^
    _ = a1^
    _ = a2^
    _ = a3^

    var final_snap = metrics.snapshot()
    assert_equal(final_snap.routes_matched, UInt64(4 * iters))
    assert_equal(final_snap.status_2xx, UInt64(4 * iters))
    assert_equal(final_snap.latency_count, UInt64(4 * iters))
    assert_true(store.len() <= 64)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
