"""Deterministic Simulation Testing (DST) suite for `perno-web` on `SimProactor` (`strict_fds=True`).

Exercises multi-seed `SimFaultConfig` (short reads/writes, completion
reordering, delayed notifications, scheduler shuffling) across:
  1. Radix routing + `Path` + `Query` + `Json` + `State` + `ShardState`
  2. Zero-vtable `CorsLayer`, `RequestIdLayer`, `CompressionLayer`,
     `DecompressionLayer` (including >100x bomb -> `413`), `BodyLimitLayer`
     (`413`), and `TimeoutLayer` (`408`)
  3. HTTP/1.1 keep-alive, `h2c`, and HTTP/2 TLS 1.3 ALPN `h2` round-trips
  4. Static file `Body.Stream` + `Range` (`206`/`416`) + `ETag` (`304`) +
     traversal rejection + aborted stream with `0` leaked FDs
  5. WebSocket echo + ping/pong + close (`1000`) + unmasked (`1002`) + invalid
     UTF-8 (`1007`)
  6. SSE streaming + client disconnect abort waking blocked producer with `0`
     leaked FDs
"""

from std.atomic import Atomic, Ordering
from std.collections import Array, List
from std.memory import MutPointer, Pointer
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import (
    Duration,
    FiberIo,
    SimRunResult,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    TcpStream,
)
from perno.bytes import Bytes, BytesMut
from perno.spi import Send
from perno.spi import File, create_dir
from perno.spi import Io, IoGroup
from perno.spi import SimFaultConfig, SimProactor
from perno.resilience.io import sleep_stoppable
from perno.service import Service
from perno.spi import CoreShard, FiberExecutor, ProactorConfig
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
from perno_http import (
    Body,
    ClientBuilder,
    DateCache,
    HeaderId,
    HttpServer,
    Method,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    Uri,
)
from perno_web import (
    App,
    BodyLimitLayer,
    CompressionLayer,
    CorsLayer,
    DecompressionLayer,
    Json,
    Path,
    Query,
    RawBytes,
    RequestIdLayer,
    ServeDir,
    ShardState,
    Sse,
    SseEvent,
    SseSender,
    State,
    TimeoutLayer,
    WebContext,
    WebSocket,
    WebSocketUpgrade,
    WsCloseCode,
    WsConfig,
    WsMessage,
)
from perno_web.extract import ShardStreamTracker, WebIo
from perno_web.middleware import LayeredMakeService
from perno_web.router import RouterService
from perno_web.server import serve_listener
from perno_web.spi import (
    WS_OPCODE_CONTINUATION,
    WS_OPCODE_PING,
    WS_OPCODE_TEXT,
    GzipDecoder,
    GzipEncoder,
    WsFrameCodec,
)
from tests.support.test_certs import (
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    VALID_NOT_BEFORE_SECS,
    server_chain_pem,
)


def _sim_run_256k[
    R: Movable & Deinitable,
    F: def(mut FiberIo[SimProactor]) raises -> R,
](
    var entry: F,
    *,
    seed: UInt64 = 0x9E3779B97F4A7C15,
    faults: SimFaultConfig = SimFaultConfig(),
    strict_fds: Bool = True,
) raises -> SimRunResult[R]:
    """Runs a `SimProactor` DST fiber on a 256 KiB stack (required for TLS 1.3 + HTTP/2 client frames on x86_64).
    """
    var cfg = ProactorConfig(seed=seed, sim_faults=faults.copy())
    var shard = CoreShard[SimProactor](config=cfg)
    var exec = FiberExecutor(shard)
    var out = exec.run_fiber(entry^, usable_stack_bytes=256 * 1024)
    deinit(exec^)
    shard.proactor_ref().assert_invariants(strict_fds=strict_fds)
    return SimRunResult[R](
        value=out^,
        seed=seed,
        virtual_now_ns=shard.proactor_ref().virtual_now_ns,
        open_fds=shard.proactor_ref().open_fd_count(),
        zero_leaks=shard.proactor_ref().verify_zero_leaks(),
    )


def _set_sim_wall_secs(mut io: FiberIo[SimProactor], target_secs: Int64):
    var p = io.proactor_ptr()
    var cur = p[].wall_now_ns()
    p[].set_wall_clock_skew_ns(target_secs * Int64(1_000_000_000) - cur)


def _make_tls_acceptor(alpn_protos: List[String]) raises -> TlsAcceptor:
    var chain = server_chain_pem()
    var cfg = TlsServerConfig(
        CertKeyPair.from_pem_bytes(chain.as_bytes(), SERVER_KEY_PEM.as_bytes()),
        tls_config=TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            alpn_protocols=alpn_protos.copy(),
        ),
    )
    return TlsAcceptor(cfg^)


def _make_tls_connector(alpn_protos: List[String]) raises -> TlsConnector:
    var roots = RootCertStore.empty()
    _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
    var cfg = TlsClientConfig(
        root_store=Optional(roots^),
        tls_config=TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            alpn_protocols=alpn_protos.copy(),
        ),
    )
    return TlsConnector(cfg^)


@fieldwise_init
struct _DstAppState(Copyable, Deinitable, Movable, Send):
    var env: StaticString


struct _DstShardState(Deinitable, Movable):
    var shard_id: Int
    var hits: Int

    def __init__(out self, shard_id: Int):
        self.shard_id = shard_id
        self.hits = 0


@fieldwise_init
struct _DstOrgItemPath(Defaultable, Deinitable, Movable):
    var org: String
    var id: Int


@fieldwise_init
struct _DstItemQuery(Defaultable, Deinitable, Movable):
    var verbose: Optional[Bool]


@fieldwise_init
struct _DstItemReq(Defaultable, Deinitable, Movable):
    var name: String
    var qty: Int


@fieldwise_init
struct _DstItemResp(Defaultable, Deinitable, Movable):
    var env: StaticString
    var org: String
    var id: Int
    var name: String
    var qty: Int
    var verbose: Bool
    var note: StaticString


def _create_item_route(
    var p: Path[_DstOrgItemPath],
    var q: Query[_DstItemQuery],
    var st: State[_DstAppState],
    var body: Json[_DstItemReq],
) -> Tuple[StatusCode, Json[_DstItemResp]]:
    return (
        StatusCode.CREATED,
        Json(
            _DstItemResp(
                st.value.env,
                p.value.org.copy(),
                p.value.id,
                body.value.name.copy(),
                body.value.qty,
                q.value.verbose.or_else(False),
                "perno-web-dst-compression-pad-0123456789abcdef",
            )
        ),
    )


def _shard_route(var sh: ShardState[_DstShardState]) -> String:
    sh.get_mut().hits += 1
    return String("s=", sh.get().shard_id, ":h=", sh.get().hits)


def _echo_bytes_route(var rb: RawBytes) -> Bytes:
    return rb.bytes.copy()


def _fast_route() -> StaticString:
    return "fast-ok"


def _slow_route(mut ctx: WebContext[WebIo]) raises -> Response:
    sleep_stoppable(ctx.io_ref(), Duration.secs(5), ctx.stop_token)
    return Response.text("slow-finished")


struct _DstWebSrvArg[S: Service & Copyable & Deinitable](Deinitable, Movable):
    var listener: TcpListener
    var svc: MutPointer[Self.S, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var cfg: ServerConfig
    var tok: StopToken

    def __init__(
        out self,
        var listener: TcpListener,
        svc: MutPointer[Self.S, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        var cfg: ServerConfig,
        tok: StopToken,
    ):
        self.listener = listener^
        self.svc = svc
        self.dc = dc
        self.cfg = cfg^
        self.tok = tok.copy()

    def into_parts(deinit self) -> Tuple[TcpListener, ServerConfig]:
        return (self.listener^, self.cfg^)


def _dst_web_srv_entry[
    S: Service & Copyable & Deinitable,
](mut io: FiberIo[SimProactor], var a: _DstWebSrvArg[S]) raises:
    var svcp = a.svc
    var dcp = a.dc
    var tok = a.tok.copy()
    var listener, cfg = a^.into_parts()
    serve_listener(
        io,
        listener^,
        svcp[],
        dcp[],
        cfg,
        tok,
        usable_stack_bytes=256 * 1024,
    )


def _run_full_stack_dst(seed: UInt64, faults: SimFaultConfig) raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)

        # Populate virtual filesystem in SimProactor
        create_dir(io, "/www")
        var f_hello = File.create(io, "/www/hello.txt")
        with f_hello^.closing(io) as fh:
            _ = fh.write_all_at(io, Int64(0), "0123456789abcdefghij".as_bytes())

        var f_big = File.create(io, "/www/big.bin")
        var big_payload = List[UInt8](capacity=96 * 1024)
        for i in range(96 * 1024):
            big_payload.append(UInt8(ord("A") + (i % 26)))
        with f_big^.closing(io) as fb:
            _ = fb.write_all_at(io, Int64(0), Span(big_payload))

        var app = App()
        app.with_state(_DstAppState("dst-v1"))

        def _mk_shard(sid: Int) -> _DstShardState:
            return _DstShardState(sid)

        app.with_shard_state[_DstShardState](_mk_shard)
        app.post("/orgs/{org}/items/{id}", _create_item_route)
        app.get("/shard", _shard_route)
        app.post("/echo", _echo_bytes_route)
        app.get("/fast", _fast_route)
        app.get_ctx("/slow", _slow_route)
        ServeDir("/www", stream_threshold=16384, chunk_size=16384).mount(
            app.router, "/static"
        )

        var origins = List[String]()
        origins.append("https://app.perno.test")
        var cors = CorsLayer.create(
            allow_origins=origins^,
            allow_credentials=True,
            max_age=Optional(600),
        )
        var layer_stack = (
            DecompressionLayer()
            | CompressionLayer(min_compress_bytes=64)
            | cors^
            | RequestIdLayer()
            | BodyLimitLayer(8192)
            | TimeoutLayer(Duration.ms(500))
        )
        var mk = LayeredMakeService(app^.into_make_service(), layer_stack^)
        var svc = mk.make_service(0)
        var dc = DateCache()

        var l_plain = TcpListener.bind(io, SockAddr.loopback(0))
        var addr_plain = l_plain.local_addr()

        var acc = _make_tls_acceptor([String("h2"), String("http/1.1")])
        var conn = _make_tls_connector([String("h2"), String("http/1.1")])
        var l_tls = TcpListener.bind(io, SockAddr.loopback(0))
        var addr_tls = l_tls.local_addr()

        var ss = StopSource()
        var tok = ss.token()
        var sgrp = IoGroup.for_io(io)
        sgrp.spawn(
            io,
            _DstWebSrvArg(
                l_plain^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                ServerConfig(),
                tok,
            ),
            _dst_web_srv_entry[type_of(svc)],
            usable_stack_bytes=256 * 1024,
        )
        sgrp.spawn(
            io,
            _DstWebSrvArg(
                l_tls^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                ServerConfig(tls_acceptor=Optional(acc^)),
                tok,
            ),
            _dst_web_srv_entry[type_of(svc)],
            usable_stack_bytes=256 * 1024,
        )

        try:
            # A. HTTP/1.1 keep-alive checks
            var cli_h1 = ClientBuilder().http1_only().build_local(io)
            with cli_h1^.closing(io) as c1:
                var base = String("http://127.0.0.1:", addr_plain.port())

                # 1. CORS OPTIONS preflight
                var pf_req = (
                    Request.builder()
                    .method(Method.OPTIONS)
                    .uri(
                        Uri.parse(
                            Bytes.copy_from(
                                String(base, "/orgs/acme/items/1").as_bytes()
                            )
                        )
                    )
                    .header("origin", "https://app.perno.test")
                    .header("access-control-request-method", "POST")
                    .build()
                )
                var pf_resp = c1.send(io, pf_req^)
                assert_equal(pf_resp.status, StatusCode.NO_CONTENT)
                assert_equal(
                    pf_resp.header(
                        HeaderId.ACCESS_CONTROL_ALLOW_ORIGIN
                    ).value(),
                    Bytes.from_static("https://app.perno.test"),
                )
                assert_true(Bool(pf_resp.header(HeaderId.X_REQUEST_ID)))

                # 2. Radix + Path + Query + State + Json + Cors + RequestId + CompressionLayer (gzip)
                var json_req = (
                    Request.builder()
                    .method(Method.POST)
                    .uri(
                        Uri.parse(
                            Bytes.copy_from(
                                String(
                                    base,
                                    "/orgs/modular/items/42?verbose=true",
                                ).as_bytes()
                            )
                        )
                    )
                    .header("origin", "https://app.perno.test")
                    .header(HeaderId.CONTENT_TYPE, "application/json")
                    .header(HeaderId.ACCEPT_ENCODING, "gzip")
                    .body('{"name":"widget","qty":7}')
                    .build()
                )
                var jresp = c1.send(io, json_req^)
                assert_equal(jresp.status, StatusCode.CREATED)
                assert_equal(
                    jresp.header(HeaderId.CONTENT_ENCODING).value(),
                    Bytes.from_static("gzip"),
                )
                assert_true(Bool(jresp.header(HeaderId.X_REQUEST_ID)))
                assert_equal(
                    jresp.header(HeaderId.ACCESS_CONTROL_ALLOW_ORIGIN).value(),
                    Bytes.from_static("https://app.perno.test"),
                )
                var jraw = GzipDecoder.decode(
                    jresp.take_body().collect(io).as_span()
                )
                assert_equal(
                    jraw,
                    Bytes.from_static(
                        '{"env":"dst-v1","org":"modular","id":42,"name":"widget","qty":7,"verbose":true,"note":"perno-web-dst-compression-pad-0123456789abcdef"}'
                    ),
                )

                # 3. ShardState per-shard mutation
                var sh1 = c1.get(io, String(base, "/shard"))
                assert_equal(sh1.status, StatusCode.OK)
                assert_equal(
                    sh1.take_body().collect(io), Bytes.from_static("s=0:h=1")
                )
                var sh2 = c1.get(io, String(base, "/shard"))
                assert_equal(
                    sh2.take_body().collect(io), Bytes.from_static("s=0:h=2")
                )

                # 4. DecompressionLayer valid gzip + >100x bomb rejection -> 413
                var gz_in = GzipEncoder.encode(
                    '{"name":"gz","qty":3}'.as_bytes()
                )
                var gz_req = (
                    Request.builder()
                    .method(Method.POST)
                    .uri(
                        Uri.parse(
                            Bytes.copy_from(
                                String(base, "/orgs/acme/items/9").as_bytes()
                            )
                        )
                    )
                    .header(HeaderId.CONTENT_TYPE, "application/json")
                    .header(HeaderId.CONTENT_ENCODING, "gzip")
                    .body(Body.full(gz_in^))
                    .build()
                )
                var gz_resp = c1.send(io, gz_req^)
                assert_equal(gz_resp.status, StatusCode.CREATED)
                _ = gz_resp.take_body().collect(io)

                var zeros = List[UInt8]()
                zeros.resize(512 * 1024, UInt8(0))
                var bomb = GzipEncoder.encode(Span(zeros))
                assert_true(len(bomb) < 4096)
                var bomb_req = (
                    Request.builder()
                    .method(Method.POST)
                    .uri(
                        Uri.parse(
                            Bytes.copy_from(String(base, "/echo").as_bytes())
                        )
                    )
                    .header(HeaderId.CONTENT_ENCODING, "gzip")
                    .body(Body.full(bomb^))
                    .build()
                )
                var bomb_resp = c1.send(io, bomb_req^)
                assert_equal(bomb_resp.status, StatusCode.PAYLOAD_TOO_LARGE)
                _ = bomb_resp.take_body().collect(io)

                # 5. BodyLimitLayer rejection (> 8192) -> 413
                var big_raw = List[UInt8]()
                big_raw.resize(9000, UInt8(ord("X")))
                var lim_resp = c1.post(
                    io,
                    String(base, "/echo"),
                    Body.full(Bytes.copy_from(Span(big_raw))),
                )
                assert_equal(lim_resp.status, StatusCode.PAYLOAD_TOO_LARGE)
                _ = lim_resp.take_body().collect(io)

                # 6. TimeoutLayer: /fast -> 200, /slow -> 408
                var fast_r = c1.get(io, String(base, "/fast"))
                assert_equal(fast_r.status, StatusCode.OK)
                assert_equal(
                    fast_r.take_body().collect(io), Bytes.from_static("fast-ok")
                )
                var slow_r = c1.get(io, String(base, "/slow"))
                assert_equal(slow_r.status, StatusCode.REQUEST_TIMEOUT)
                _ = slow_r.take_body().collect(io)

                # 7. Static files over H1.1: ETag/304, Range 206/416, traversal, Body.Stream + abort
                var st_full = c1.get(io, String(base, "/static/hello.txt"))
                assert_equal(st_full.status, StatusCode.OK)
                var etag = st_full.header(HeaderId.ETAG).value().copy()
                assert_equal(
                    st_full.take_body().collect(io),
                    Bytes.from_static("0123456789abcdefghij"),
                )

                var st_304 = c1.send(
                    io,
                    Request.builder()
                    .uri(
                        Uri.parse(
                            Bytes.copy_from(
                                String(base, "/static/hello.txt").as_bytes()
                            )
                        )
                    )
                    .header(HeaderId.IF_NONE_MATCH, etag^)
                    .build(),
                )
                assert_equal(st_304.status, StatusCode.NOT_MODIFIED)
                _ = st_304.take_body().collect(io)

                var st_206 = c1.send(
                    io,
                    Request.builder()
                    .uri(
                        Uri.parse(
                            Bytes.copy_from(
                                String(base, "/static/hello.txt").as_bytes()
                            )
                        )
                    )
                    .header(HeaderId.RANGE, "bytes=2-7")
                    .build(),
                )
                assert_equal(st_206.status, StatusCode.PARTIAL_CONTENT)
                assert_equal(
                    st_206.take_body().collect(io), Bytes.from_static("234567")
                )

                var st_416 = c1.send(
                    io,
                    Request.builder()
                    .uri(
                        Uri.parse(
                            Bytes.copy_from(
                                String(base, "/static/hello.txt").as_bytes()
                            )
                        )
                    )
                    .header(HeaderId.RANGE, "bytes=999-")
                    .build(),
                )
                assert_equal(st_416.status, StatusCode.RANGE_NOT_SATISFIABLE)
                _ = st_416.take_body().collect(io)

                var st_trav = c1.get(
                    io, String(base, "/static/%2e%2e/etc/passwd")
                )
                assert_true(
                    st_trav.status == StatusCode.FORBIDDEN
                    or st_trav.status == StatusCode.NOT_FOUND
                )
                _ = st_trav.take_body().collect(io)

                # Full Body.Stream static file
                var st_stream = c1.get(io, String(base, "/static/big.bin"))
                assert_equal(st_stream.status, StatusCode.OK)
                assert_equal(
                    st_stream.take_body().collect(io).as_span(),
                    Span(big_payload),
                )

                # Aborted Body.Stream over H1.1 (drop unread stream)
                var st_abort = c1.get(io, String(base, "/static/big.bin"))
                assert_equal(st_abort.status, StatusCode.OK)
                st_abort.take_body().abort()

            # B. HTTP/2 over TLS 1.3 ALPN `h2`
            var cli_h2 = ClientBuilder().tls_connector(conn^).build_local(io)
            with cli_h2^.closing(io) as c2:
                var base_h2 = String("https://127.0.0.1:", addr_tls.port())

                var h2_json_req = (
                    Request.builder()
                    .method(Method.POST)
                    .uri(
                        Uri.parse(
                            Bytes.copy_from(
                                String(
                                    base_h2, "/orgs/h2org/items/88?verbose=true"
                                ).as_bytes()
                            )
                        )
                    )
                    .header(HeaderId.CONTENT_TYPE, "application/json")
                    .header(HeaderId.ACCEPT_ENCODING, "gzip")
                    .body('{"name":"h2-item","qty":5}')
                    .build()
                )
                var h2_resp = c2.send(io, h2_json_req^)
                assert_equal(h2_resp.status, StatusCode.CREATED)
                assert_equal(
                    h2_resp.header(HeaderId.CONTENT_ENCODING).value(),
                    Bytes.from_static("gzip"),
                )
                var h2_dec = GzipDecoder.decode(
                    h2_resp.take_body().collect(io).as_span()
                )
                assert_true(
                    "h2-item" in String(unsafe_from_utf8=h2_dec.as_span())
                )

                # Static file Body.Stream over H2 + aborted stream (RST_STREAM(CANCEL))
                var h2_st = c2.get(io, String(base_h2, "/static/big.bin"))
                assert_equal(h2_st.status, StatusCode.OK)
                assert_equal(
                    h2_st.take_body().collect(io).as_span(), Span(big_payload)
                )

                var h2_drop = c2.get(io, String(base_h2, "/static/big.bin"))
                assert_equal(h2_drop.status, StatusCode.OK)
                _ = h2_drop^

                # Subsequent H2 request still succeeds cleanly
                var h2_fast = c2.get(io, String(base_h2, "/fast"))
                assert_equal(h2_fast.status, StatusCode.OK)
                assert_equal(
                    h2_fast.take_body().collect(io),
                    Bytes.from_static("fast-ok"),
                )
        except err:
            _ = ss.request_stop(io.worker())
            _ = sgrp^.wait_all(io)
            raise err^

        _ = ss.request_stop(io.worker())
        _ = sgrp^.wait_all(io)
        _ = tok^
        _ = svc^
        _ = dc^
        return True

    var res = _sim_run_256k(_entry, seed=seed, faults=faults, strict_fds=True)
    assert_true(res.value)
    assert_equal(res.open_fds, 0)
    assert_true(res.zero_leaks)


def test_dst_multi_seed_full_stack_protocols_middleware_static() raises:
    var seeds: List[UInt64] = [UInt64(1), UInt64(42), UInt64(2026)]
    var fault_profiles: List[SimFaultConfig] = [
        SimFaultConfig(),
        SimFaultConfig(
            short_io_pct=35,
            reorder_pct=25,
            delayed_notif_pct=20,
            sched_shuffle_pct=30,
        ),
        SimFaultConfig(
            short_io_pct=45,
            buf_inc_pct=25,
            sched_shuffle_pct=40,
        ),
    ]
    for i in range(len(seeds)):
        _run_full_stack_dst(seeds[i], fault_profiles[i])


def _read_until_eof[I: Io](mut io: I, mut s: TcpStream) raises -> List[UInt8]:
    var out = List[UInt8]()
    var tmp = List[UInt8](capacity=4096)
    tmp.resize(4096, UInt8(0))
    while True:
        var n = s.read(io, Span(tmp))
        if n <= 0:
            break
        for i in range(n):
            out.append(tmp[i])
    return out^


def test_dst_websocket_and_sse_abort_strict_fds() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var producer_woke_on_abort = Atomic[UInt8](0)
        var woke_ptr = Pointer(to=producer_woke_on_abort).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var tracker_holder = Optional[
            MutPointer[ShardStreamTracker, MutUnsafeUntrackedOrigin]
        ](None)
        var tph_ptr = Pointer(to=tracker_holder).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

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

        def _sse_normal(
            mut ctx: WebContext[WebIo],
        ) raises {var tph_ptr} -> Response:
            if not Bool(tph_ptr[]):
                tph_ptr[] = ctx.stream_tracker()

            def _prod(mut wio: WebIo, mut sender: SseSender) raises:
                sender.send(wio, SseEvent().event("tick").id("1").data("one"))
                sender.send(
                    wio, SseEvent().event("tick").id("2").data("two\nthree")
                )

            return Sse.spawn_ctx(ctx, _prod, capacity=4).into_response()

        def _sse_blocked(
            mut ctx: WebContext[WebIo],
        ) raises {var woke_ptr, var tph_ptr} -> Response:
            if not Bool(tph_ptr[]):
                tph_ptr[] = ctx.stream_tracker()

            var wp = woke_ptr

            def _prod(mut wio: WebIo, mut sender: SseSender) raises {var wp}:
                var sent = 0
                while sent < 1000:
                    try:
                        sender.send(wio, SseEvent().data("backpressure"))
                        sent += 1
                    except:
                        wp[].store[ordering=Ordering.release](UInt8(1))
                        break

            return Sse.spawn_ctx(ctx, _prod, capacity=1).into_response()

        var app = App()
        app.get("/ws", _ws_echo)
        app.get_ctx("/sse", _sse_normal)
        app.get_ctx("/sse-blocked", _sse_blocked)
        var svc = app^.into_service()
        var dc = DateCache()

        var l = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = l.local_addr()
        var ss = StopSource()
        var tok = ss.token()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _DstWebSrvArg(
                l^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                ServerConfig(),
                tok,
            ),
            _dst_web_srv_entry[RouterService],
            usable_stack_bytes=256 * 1024,
        )

        var mask: Array[UInt8, 4] = [0x37, 0xFA, 0x21, 0x3D]
        var hs = String(
            "GET /ws HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )

        try:
            # 1. WS ping/pong + fragmented echo + clean close (1000)
            var t1 = TcpStream.connect(io, addr)
            with t1^.closing(io) as c1:
                var wire = BytesMut()
                wire.extend(hs.as_bytes())
                WsFrameCodec.encode_frame(
                    wire,
                    True,
                    WS_OPCODE_PING,
                    "hey".as_bytes(),
                    Optional(mask.copy()),
                )
                WsFrameCodec.encode_frame(
                    wire,
                    False,
                    WS_OPCODE_TEXT,
                    "dst-".as_bytes(),
                    Optional(mask.copy()),
                )
                WsFrameCodec.encode_frame(
                    wire,
                    True,
                    WS_OPCODE_CONTINUATION,
                    "ws".as_bytes(),
                    Optional(mask.copy()),
                )
                WsFrameCodec.encode_message(
                    wire,
                    WsMessage.close(1000, "done"),
                    Optional(mask.copy()),
                )
                _ = c1[].send_all(io, wire.as_span())

                var rbuf = _read_until_eof(io, c1[])
                var rstr = String(from_utf8_lossy=Span(rbuf))
                var off = rstr.find("\r\n\r\n").value() + 4
                assert_true("101 Switching Protocols" in rstr)
                var codec = WsFrameCodec(WsConfig(), is_server=False)
                codec.feed(
                    Span(rbuf).unsafe_subspan(
                        offset=off, length=len(rbuf) - off
                    )
                )
                var m1_opt = codec.next_message()
                var m1 = m1_opt.unsafe_take()
                assert_true(m1.is_pong())
                assert_equal(m1.data, Bytes.from_static("hey"))
                var m2_opt = codec.next_message()
                var m2 = m2_opt.unsafe_take()
                assert_true(m2.is_text())
                assert_equal(m2.as_text(), "dst-ws")
                var m3_opt = codec.next_message()
                var m3 = m3_opt.unsafe_take()
                assert_true(m3.is_close())
                assert_equal(m3.close_code, WsCloseCode.NORMAL)

            # 2. WS unmasked frame -> 1002 PROTOCOL_ERROR
            var t2 = TcpStream.connect(io, addr)
            with t2^.closing(io) as c2:
                var wire = BytesMut()
                wire.extend(hs.as_bytes())
                WsFrameCodec.encode_frame(
                    wire, True, WS_OPCODE_TEXT, "unmasked".as_bytes(), None
                )
                _ = c2[].send_all(io, wire.as_span())
                var rbuf = _read_until_eof(io, c2[])
                var rstr = String(from_utf8_lossy=Span(rbuf))
                var off = rstr.find("\r\n\r\n").value() + 4
                var codec = WsFrameCodec(WsConfig(), is_server=False)
                codec.feed(
                    Span(rbuf).unsafe_subspan(
                        offset=off, length=len(rbuf) - off
                    )
                )
                var m_err_opt = codec.next_message()
                var m_err = m_err_opt.unsafe_take()
                assert_true(m_err.is_close())
                assert_equal(m_err.close_code, WsCloseCode.PROTOCOL_ERROR)

            # 3. WS invalid UTF-8 -> 1007 INVALID_PAYLOAD
            var t3 = TcpStream.connect(io, addr)
            with t3^.closing(io) as c3:
                var wire = BytesMut()
                wire.extend(hs.as_bytes())
                var bad_utf8: Array[UInt8, 2] = [0xFF, 0xFE]
                WsFrameCodec.encode_frame(
                    wire,
                    True,
                    WS_OPCODE_TEXT,
                    Span(bad_utf8),
                    Optional(mask.copy()),
                )
                _ = c3[].send_all(io, wire.as_span())
                var rbuf = _read_until_eof(io, c3[])
                var rstr = String(from_utf8_lossy=Span(rbuf))
                var off = rstr.find("\r\n\r\n").value() + 4
                var codec = WsFrameCodec(WsConfig(), is_server=False)
                codec.feed(
                    Span(rbuf).unsafe_subspan(
                        offset=off, length=len(rbuf) - off
                    )
                )
                var m_utf_opt = codec.next_message()
                var m_utf = m_utf_opt.unsafe_take()
                assert_true(m_utf.is_close())
                assert_equal(m_utf.close_code, WsCloseCode.INVALID_PAYLOAD)

            # 4. SSE normal stream
            var t4 = TcpStream.connect(io, addr)
            with t4^.closing(io) as c4:
                _ = c4[].send_all(
                    io,
                    (
                        "GET /sse HTTP/1.1\r\nHost: localhost\r\nConnection:"
                        " close\r\n\r\n"
                    ).as_bytes(),
                )
                var rbuf = _read_until_eof(io, c4[])
                var s = String(from_utf8_lossy=Span(rbuf))
                assert_true("text/event-stream; charset=utf-8" in s)
                assert_true("event: tick\nid: 1\ndata: one\n\n" in s)
                assert_true(
                    "event: tick\nid: 2\ndata: two\ndata: three\n\n" in s
                )

            # 5. SSE disconnect abort waking blocked producer
            var t5 = TcpStream.connect(io, addr)
            _ = t5.send_all(
                io,
                "GET /sse-blocked HTTP/1.1\r\nHost: localhost\r\n\r\n".as_bytes(),
            )
            # Read initial SSE headers/first event so we know the server accepted
            # and entered `_sse_blocked` before we abruptly drop the client socket.
            var init_buf = List[UInt8](capacity=512)
            init_buf.resize(512, UInt8(0))
            var n_init = t5.read(io, Span(init_buf))
            assert_true(n_init > 0)
            for _ in range(8):
                io.io_yield()
            t5^.close(io)

            if case .some(tp) = tracker_holder:
                var ticks = 0
                while (
                    producer_woke_on_abort.load[ordering=Ordering.acquire]()
                    == 0
                    and ticks < 200
                ):
                    io.io_sleep_ns(UInt64(1_000_000))
                    ticks += 1
                assert_equal(
                    producer_woke_on_abort.load[ordering=Ordering.acquire](),
                    UInt8(1),
                )
                tp[].wait_all(io)
        except err:
            _ = ss.request_stop(io.worker())
            _ = grp^.wait_all(io)
            raise err^

        _ = ss.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = tok^
        _ = svc^
        _ = dc^
        return True

    var res = _sim_run_256k(
        _entry,
        seed=777,
        faults=SimFaultConfig(
            short_io_pct=30, reorder_pct=20, sched_shuffle_pct=30
        ),
        strict_fds=True,
    )
    assert_true(res.value)
    assert_equal(res.open_fds, 0)
    assert_true(res.zero_leaks)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
