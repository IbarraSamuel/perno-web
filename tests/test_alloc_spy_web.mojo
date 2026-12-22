"""Hard `alloc_spy == 0` gate for steady-state `perno-web` routed H1.1 keep-alive & H2 requests.

Asserts `count() == 0` and `thread_count() == 0` across >= 500 steady-state requests for:
  1. Static & radix path-param routes (`GET /health`, `GET /orgs/{org}/users/{id}`)
  2. Stacked middleware (`State` + `RequestIdLayer` + `SecurityHeadersLayer` + `BodyLimitLayer` + `TraceLayer`)
  3. Pooled `Json[T]` responses via `PooledIntoResponse` / `ResponseScratchPool`
"""

from std.benchmark import keep
from std.collections import Array
from std.ffi import external_call
from std.memory import MutOpaquePointer, MutPointer, Pointer
from std.testing import TestSuite, assert_equal, assert_true

from perno import (
    FiberIo,
    RuntimeConfig,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
)
from perno.bytes import Bytes, BytesMut
from perno.spi import Send
from perno.spi import EagerIo, Io, IoGroup
from perno.sched import RuntimeApp
from perno.service import Layer, Service
from perno.spi import Proactor, Runtime, Sync, with_default_runtime
from perno_http import (
    ArcConnectionInfo,
    ClientBuilder,
    DateCache,
    HeaderId,
    HeaderMap,
    HttpClient,
    HttpError,
    HttpServer,
    Method,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    Uri,
)
from std.builtin.rebind import downcast, rebind_var
from perno_compress import CompressionConfig, ContentEncoding, StreamEncoder
from perno_web.compression import _CompStreamBufPool
from perno_web.extract import Path, State, StateRef
from perno_web.json import Json
from perno_web.metrics import MetricsLayer, MetricsRegistry
from perno_web.middleware import (
    BodyLimitLayer,
    RequestIdLayer,
    SecurityHeadersLayer,
    TraceLayer,
)
from perno_web.openapi import OpenApiBuilder, OpenApiInfo, OpenApiSpec
from perno_web.router import App, Router
from perno_web.security import (
    RateLimitAlgorithm,
    RateLimitConfig,
    RateLimitKeyKind,
    RateLimitLayer,
    TrustedProxyConfig,
    TrustedProxyLayer,
    resolve_client_ip,
)
from perno_web.ws import WS_OPCODE_TEXT, WsConfig, WsFrameCodec
from tests.support.alloc_spy_guard import AllocSpy


comptime _WARMUP_ROUNDS: Int = 32
comptime _MEASURED_ROUNDS: Int = 500


@fieldwise_init
struct _SpyState(Copyable, Deinitable, Movable, Send):
    var version: Int
    var tag: StaticString


@fieldwise_init
struct _SpyPath(Defaultable, Deinitable, Movable):
    var org: String
    var id: Int


@fieldwise_init
struct _UserJsonOut(Deinitable, Movable):
    var org: String
    var id: Int
    var score: Float64
    var ok: Bool
    var tag: StaticString


enum _SpyRole(Copyable, Deinitable, Equatable, Movable):
    case Admin
    case User


@fieldwise_init
struct _SpyStrictIn(Deinitable, Movable):
    var id: Int64
    var score: Float64
    var role: _SpyRole
    var active: Bool


def _health_handler() -> StaticString:
    return "ok"


def _radix_state_json_handler(
    var p: Path[_SpyPath], var st: StateRef[_SpyState]
) -> Json[_UserJsonOut]:
    return Json(
        _UserJsonOut(
            p.value.org.copy(),
            p.value.id,
            3.141592653589793,
            True,
            st.get().tag,
        )
    )


def _build_hot_service() raises -> (
    type_of(
        App().into_service()
        | RequestIdLayer()
        | SecurityHeadersLayer()
        | BodyLimitLayer(65536)
        | TraceLayer()
    )
):
    var sub = Router()
    sub.get("/users/{id}", _radix_state_json_handler)
    sub.layer(SecurityHeadersLayer())

    var app = App()
    app.with_state(_SpyState(1, "v1-long-tag-for-simd-escaping-check"))
    app.get("/health", _health_handler)
    app.nest("/orgs/{org}", sub^)
    return (
        app^.into_service()
        | RequestIdLayer()
        | SecurityHeadersLayer()
        | BodyLimitLayer(65536)
        | TraceLayer()
    )


struct _WebSrvArg[S: Service & Copyable & Deinitable](Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[Self.S, MutUnsafeUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUnsafeUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[Self.S, MutUnsafeUntrackedOrigin],
        dc: MutPointer[DateCache, MutUnsafeUntrackedOrigin],
        tok: StopToken,
    ):
        self.srv = srv
        self.listener = listener^
        self.svc = svc
        self.dc = dc
        self.tok = tok.copy()

    def into_listener(deinit self) -> TcpListener:
        return self.listener^


def _web_srv_entry[
    P: Proactor,
    S: Service & Copyable & Deinitable,
](mut io: FiberIo[P], var a: _WebSrvArg[S]) raises:
    var srvp = a.srv
    var svcp = a.svc
    var dcp = a.dc
    var tok = a.tok.copy()
    srvp[].serve_listener(
        io,
        a^.into_listener(),
        svcp[],
        dcp[],
        tok,
        usable_stack_bytes=256 * 1024,
    )


struct _H2ReqArg(Copyable, Deinitable, Movable):
    var client: MutPointer[HttpClient, MutUnsafeUntrackedOrigin]
    var uri: Uri

    def __init__(
        out self,
        client: MutPointer[HttpClient, MutUnsafeUntrackedOrigin],
        uri: Uri,
    ):
        self.client = client
        self.uri = uri.copy()


def _h2_one[P: Proactor](mut io: FiberIo[P], var a: _H2ReqArg) raises:
    var req = Request(method=Method.GET, uri=a.uri.copy())
    var resp = a.client[].send(io, req^)
    assert_equal(resp.status, StatusCode.OK)
    var b = resp.take_body().collect(io)
    _ = b^
    _ = resp^


def _run_h1_keepalive_zero_alloc[
    P: Proactor
](
    mut rt: Runtime[P],
    spy_ptr: MutPointer[AllocSpy, MutUnsafeUntrackedOrigin],
) raises -> Bool:
    def _entry(mut io: FiberIo[P]) raises {var spy_ptr} -> Bool:
        var srv = HttpServer(ServerConfig())
        var svc = _build_hot_service()
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(io)

        var srv_ptr = Pointer(to=srv).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var svc_ptr = Pointer(to=svc).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var dc_ptr = Pointer(to=dc).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        grp.spawn(
            io,
            _WebSrvArg(srv_ptr, listener^, svc_ptr, dc_ptr, tok),
            _web_srv_entry[P, type_of(svc)],
            usable_stack_bytes=256 * 1024,
        )

        try:
            var cli = ClientBuilder().http1_only().build_local(io)
            with cli^.closing(io) as c:
                var u_health = Uri.parse(
                    Bytes.copy_from(
                        String(
                            "http://127.0.0.1:", addr.port(), "/health"
                        ).as_bytes()
                    )
                )
                var u_radix = Uri.parse(
                    Bytes.copy_from(
                        String(
                            "http://127.0.0.1:",
                            addr.port(),
                            "/orgs/modular/users/42",
                        ).as_bytes()
                    )
                )

                # Warmup both static and radix+middleware+pooled-JSON paths
                for _ in range(_WARMUP_ROUNDS):
                    var r1 = c.send(
                        io, Request(method=Method.GET, uri=u_health.copy())
                    )
                    assert_equal(r1.status, StatusCode.OK)
                    _ = r1.take_body().collect(io)
                    var r2 = c.send(
                        io, Request(method=Method.GET, uri=u_radix.copy())
                    )
                    assert_equal(r2.status, StatusCode.OK)
                    _ = r2.take_body().collect(io)

                if spy_ptr[].active:
                    spy_ptr[].reset()

                # >= 500 steady-state H1.1 keep-alive requests across static & radix+middleware+JSON
                for i in range(_MEASURED_ROUNDS):
                    var target = (
                        u_health.copy() if (i & 1) == 0 else u_radix.copy()
                    )
                    var resp = c.send(
                        io, Request(method=Method.GET, uri=target^)
                    )
                    assert_equal(resp.status, StatusCode.OK)
                    var body = resp.take_body().collect(io)
                    _ = body^
                    _ = resp^

                if spy_ptr[].active:
                    var cnt = spy_ptr[].count()
                    var tcnt = spy_ptr[].thread_count()
                    if cnt != UInt64(0) or tcnt != UInt64(0):
                        spy_ptr[].dump_recent()
                    assert_equal(
                        cnt,
                        UInt64(0),
                        "H1.1 keep-alive perno-web hot path must hit 0 allocs",
                    )
                    assert_equal(
                        tcnt,
                        UInt64(0),
                        (
                            "H1.1 keep-alive perno-web hot path must hit 0"
                            " thread allocs"
                        ),
                    )
                _ = u_health^
                _ = u_radix^
        except err:
            _ = stop_src.request_stop(io.worker())
            _ = grp^.wait_all(io)
            _ = tok^
            _ = srv^
            _ = svc^
            _ = dc^
            raise err^

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = tok^
        _ = srv^
        _ = svc^
        _ = dc^
        return True

    return rt.run_fiber(_entry)


def _run_h2_multiplexed_zero_alloc[
    P: Proactor
](
    mut rt: Runtime[P],
    spy_ptr: MutPointer[AllocSpy, MutUnsafeUntrackedOrigin],
) raises -> Bool:
    def _entry(mut io: FiberIo[P]) raises {var spy_ptr} -> Bool:
        var srv = HttpServer(ServerConfig())
        var svc = _build_hot_service()
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(io)

        var srv_ptr = Pointer(to=srv).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var svc_ptr = Pointer(to=svc).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var dc_ptr = Pointer(to=dc).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        grp.spawn(
            io,
            _WebSrvArg(srv_ptr, listener^, svc_ptr, dc_ptr, tok),
            _web_srv_entry[P, type_of(svc)],
            usable_stack_bytes=256 * 1024,
        )

        try:
            var cli = ClientBuilder().http2_prior_knowledge().build_local(io)
            with cli^.closing(io) as c:
                var u_radix = Uri.parse(
                    Bytes.copy_from(
                        String(
                            "http://127.0.0.1:",
                            addr.port(),
                            "/orgs/modular/users/99",
                        ).as_bytes()
                    )
                )
                var c_ptr = c._ptr.unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()

                def _batch_4(
                    mut io3: FiberIo[P],
                    cptr: MutPointer[HttpClient, MutUnsafeUntrackedOrigin],
                    ref u: Uri,
                ) raises:
                    var cgrp = IoGroup.for_io(io3)
                    for _ in range(4):
                        cgrp.spawn(
                            io3,
                            _H2ReqArg(cptr, u),
                            _h2_one[P],
                            usable_stack_bytes=256 * 1024,
                        )
                    cgrp^.wait_all_raising(io3)

                for _ in range(8):
                    _batch_4(io, c_ptr, u_radix)

                if spy_ptr[].active:
                    spy_ptr[].reset()

                # 125 * 4 = 500 steady-state H2 multiplexed requests
                for _ in range(125):
                    _batch_4(io, c_ptr, u_radix)

                if spy_ptr[].active:
                    var cnt = spy_ptr[].count()
                    var tcnt = spy_ptr[].thread_count()
                    if cnt != UInt64(0) or tcnt != UInt64(0):
                        spy_ptr[].dump_recent()
                    assert_equal(
                        cnt,
                        UInt64(0),
                        "H2 multiplexed perno-web hot path must hit 0 allocs",
                    )
                    assert_equal(
                        tcnt,
                        UInt64(0),
                        (
                            "H2 multiplexed perno-web hot path must hit 0"
                            " thread allocs"
                        ),
                    )
                _ = u_radix^
        except err:
            _ = stop_src.request_stop(io.worker())
            _ = grp^.wait_all(io)
            _ = tok^
            _ = srv^
            _ = svc^
            _ = dc^
            raise err^

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = tok^
        _ = srv^
        _ = svc^
        _ = dc^
        return True

    return rt.run_fiber(_entry)


struct _WebAllocSpyApp(RuntimeApp):
    comptime Result = Bool

    var spy_ptr: MutPointer[AllocSpy, MutUnsafeUntrackedOrigin]

    def __init__(
        out self, spy_ptr: MutPointer[AllocSpy, MutUnsafeUntrackedOrigin]
    ):
        self.spy_ptr = spy_ptr

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        assert_true(_run_h1_keepalive_zero_alloc(rt, self.spy_ptr))
        assert_true(_run_h2_multiplexed_zero_alloc(rt, self.spy_ptr))
        return True


def test_web_hot_path_zero_alloc() raises:
    var spy = AllocSpy()
    var app = _WebAllocSpyApp(
        Pointer(to=spy).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    )
    var cfg = RuntimeConfig(num_p_shards=1)
    assert_true(with_default_runtime(app, cfg))


def test_upgraded_json_and_ws_codec_zero_alloc() raises:
    var spy = AllocSpy()
    var payload = (
        '{"id":9876543210,"score":1.23456789012345e-42,"role":"Admin",'
        '"active":true,"ignored":{"nested":[1,2,3,"skip-me-without-alloc"]}}'
    )
    var out_buf = BytesMut(capacity=512)
    var ws_wire = BytesMut(capacity=512)
    var ws_codec = WsFrameCodec(WsConfig(), is_server=True)
    var ws_mask: Array[UInt8, 4] = [0x37, 0xFA, 0x21, 0x3D]
    var ws_txt = "zero-alloc-simd-unmask-websocket-frame-payload-steady-state!"

    # Warmup
    for _ in range(8):
        var j = Json[_SpyStrictIn].from_bytes(payload.as_bytes())
        out_buf.clear()
        j.write_into_buf(out_buf)
        ws_wire.clear()
        WsFrameCodec.encode_frame(
            ws_wire,
            True,
            WS_OPCODE_TEXT,
            ws_txt.as_bytes(),
            Optional(ws_mask.copy()),
        )
        ws_codec.feed(ws_wire.as_span())
        _ = ws_codec.next_message()

    if spy.active:
        spy.reset()

    for _ in range(200):
        var j = Json[_SpyStrictIn].from_bytes(payload.as_bytes())
        assert_equal(j.value.id, Int64(9876543210))
        out_buf.clear()
        j.write_into_buf(out_buf)
        ws_wire.clear()
        WsFrameCodec.encode_frame(
            ws_wire,
            True,
            WS_OPCODE_TEXT,
            ws_txt.as_bytes(),
            Optional(ws_mask.copy()),
        )
        ws_codec.feed(ws_wire.as_span())
        var m_opt = ws_codec.next_message()
        var m = m_opt.unsafe_take()
        assert_equal(len(m.as_bytes()), ws_txt.byte_length())
        _ = m^

    if spy.active:
        var cnt = spy.count()
        var tcnt = spy.thread_count()
        if cnt != UInt64(0) or tcnt != UInt64(0):
            spy.dump_recent()
        assert_equal(
            cnt,
            UInt64(0),
            (
                "Upgraded JSON serde + WS SIMD unmask steady-state must hit 0"
                " allocs"
            ),
        )
        assert_equal(
            tcnt,
            UInt64(0),
            (
                "Upgraded JSON serde + WS SIMD unmask steady-state must hit 0"
                " thread allocs"
            ),
        )


def test_v02_security_metrics_and_openapi_zero_alloc() raises:
    var spy = AllocSpy()

    def _ok_txt() -> StaticString:
        return "ok"

    var metrics = MetricsRegistry()
    var r = Router()
    r.get("/ok", _ok_txt)
    var spec = OpenApiBuilder.from_router(
        r, OpenApiInfo(String("AllocSpy API"), String("0.2.0"))
    )
    spec.mount(r)

    var tcfg = TrustedProxyConfig()
    tcfg.trust_cidr("10.0.0.0/8")

    var rl_cfg = RateLimitConfig(
        rate_per_sec=1_000_000.0,
        burst=1_000_000,
        algorithm=RateLimitAlgorithm.GCRA,
        key_kind=RateLimitKeyKind.CLIENT_IP,
        max_entries=1024,
        shared_across_shards=False,
        metrics=Optional(metrics.copy()),
    )

    var app = App(r^)
    app.with_metrics(metrics)
    var svc = MetricsLayer(metrics).layer(
        RateLimitLayer(rl_cfg).layer(
            TrustedProxyLayer(tcfg).layer(app^.into_service())
        )
    )

    var io = EagerIo()
    var tok = StopToken()
    var peer = SockAddr.parse_ip("10.0.0.1", 443)
    var local = SockAddr.parse_ip("127.0.0.1", 8080)
    var ci = ArcConnectionInfo.create(peer, local)
    var uri_ok = Uri.parse(Bytes.from_static("/ok"))
    var uri_oa = Uri.parse(Bytes.from_static("/openapi.json"))
    var xff_hdrs = HeaderMap()
    xff_hdrs.append(HeaderId.X_FORWARDED_FOR, "198.51.100.10, 10.0.0.2")

    # Warmup (populates per-shard RateLimit slot & scratch pool)
    for _ in range(16):
        var req1 = Request(Method.GET, uri_ok.copy())
        req1.connection_info = Optional(ci.copy())
        var resp1 = svc.call(io, req1^, tok)
        assert_equal(resp1.status, StatusCode.OK)
        resp1.take_body().abort()

        var req2 = Request(Method.GET, uri_oa.copy())
        req2.connection_info = Optional(ci.copy())
        var resp2 = svc.call(io, req2^, tok)
        assert_equal(resp2.status, StatusCode.OK)
        resp2.take_body().abort()

        var _ip, _proto = resolve_client_ip(peer, False, xff_hdrs, tcfg)
        _ = _ip^

    if spy.active:
        spy.reset()

    # Steady-state measured loop: 200 iterations of Metrics + RateLimit + TrustedProxy + cached /openapi.json
    for _ in range(200):
        var req1 = Request(Method.GET, uri_ok.copy())
        req1.connection_info = Optional(ci.copy())
        var resp1 = svc.call(io, req1^, tok)
        assert_equal(resp1.status, StatusCode.OK)
        resp1.take_body().abort()

        var req2 = Request(Method.GET, uri_oa.copy())
        req2.connection_info = Optional(ci.copy())
        var resp2 = svc.call(io, req2^, tok)
        assert_equal(resp2.status, StatusCode.OK)
        resp2.take_body().abort()

        var _ip, _proto = resolve_client_ip(peer, False, xff_hdrs, tcfg)
        _ = _ip^

    if spy.active:
        var cnt = spy.count()
        var tcnt = spy.thread_count()
        if cnt != UInt64(0) or tcnt != UInt64(0):
            spy.dump_recent()
        assert_equal(
            cnt,
            UInt64(0),
            (
                "v0.2 Metrics + RateLimit + TrustedProxy + cached OpenAPI hot"
                " path must hit 0 allocs"
            ),
        )
        assert_equal(
            tcnt,
            UInt64(0),
            (
                "v0.2 Metrics + RateLimit + TrustedProxy + cached OpenAPI hot"
                " path must hit 0 thread allocs"
            ),
        )

    svc.on_shard_shutdown(io)


struct _NonBlaPassService[S: Service](
    Copyable where conforms_to(S, Copyable),
    Deinitable where conforms_to(S, Deinitable),
    Movable,
    Service,
):
    """Custom non-`BodyLimitAware` middleware verifying zero-alloc `Router.layer` dispatch.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _inner: Self.S

    def __init__(out self, var inner: Self.S):
        self._inner = inner^

    def __init__(out self, *, copy: Self) where conforms_to(Self.S, Copyable):
        self._inner = rebind_var[Self.S](
            Pointer(to=copy._inner)
            .unsafe_bitcast[downcast[Self.S, Copyable]]()[]
            .copy()
        )

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        try:
            var raw = self._inner.call(
                io, rebind_var[Self.S.Request](req^), tok
            )
            return rebind_var[Response](raw^)
        except err:
            raise rebind_var[HttpError](err^)

    def on_shard_shutdown[I: Io](mut self, mut io: I):
        self._inner.on_shard_shutdown(io)


struct _NonBlaPassLayer(Copyable, Deinitable, Layer, Movable, Send, Sync):
    comptime Wrapped[S: Service] = _NonBlaPassService[S]

    def __init__(out self):
        pass

    def __init__(out self, *, copy: Self):
        pass

    def layer[S: Service](deinit self, var inner: S) -> _NonBlaPassService[S]:
        return _NonBlaPassService[S](inner^)


def test_layered_parameterized_route_zero_alloc() raises:
    """Regression for P1-26: Router.layer / sub.layer / App.layer parameterized routes hit 0 allocs.
    """
    var spy = AllocSpy()

    var sub = Router()
    sub.get("/users/{id}", _radix_state_json_handler)
    sub.layer(SecurityHeadersLayer())
    sub.layer(_NonBlaPassLayer())

    var app = App()
    app.with_state(_SpyState(1, "layered-param-tag"))
    app.nest("/orgs/{org}", sub^)
    app.layer(RequestIdLayer())

    var svc = BodyLimitLayer(65536).layer(app^.into_service())
    var io = EagerIo()
    var tok = StopToken()
    var uri = Uri.parse(Bytes.from_static("/orgs/modular/users/42"))

    # Warmup
    for _ in range(16):
        var resp = svc.call(io, Request(Method.GET, uri.copy()), tok)
        assert_equal(resp.status, StatusCode.OK)
        resp.take_body().abort()

    if spy.active:
        spy.reset()

    for _ in range(200):
        var resp = svc.call(io, Request(Method.GET, uri.copy()), tok)
        assert_equal(resp.status, StatusCode.OK)
        resp.take_body().abort()

    if spy.active:
        var cnt = spy.count()
        var tcnt = spy.thread_count()
        if cnt != UInt64(0) or tcnt != UInt64(0):
            spy.dump_recent()
        assert_equal(
            cnt,
            UInt64(0),
            "Layered parameterized route must hit 0 allocs (no Extensions box)",
        )
        assert_equal(
            tcnt,
            UInt64(0),
            "Layered parameterized route must hit 0 thread allocs",
        )

    svc.on_shard_shutdown(io)


def test_alloc_spy_40b_non_openssl_not_exempted() raises:
    """Regression for P1-30c: non-OpenSSL 40-byte malloc MUST NOT be exempted as WPACKET.
    """
    var spy = AllocSpy()
    if not spy.active:
        return
    spy.reset()
    var p = external_call["malloc", MutOpaquePointer[MutUnsafeUntrackedOrigin]](
        Int(40)
    )
    p.unsafe_bitcast[UInt8]().unsafe_store(UInt8(0x5A))
    keep(p)
    var c = spy.count()
    var nw = spy.non_wpacket_count()
    external_call["free", NoneType](p)
    assert_true(c >= UInt64(1), "40-byte malloc must increment count()")
    assert_equal(
        nw,
        c,
        (
            "non-OpenSSL 40-byte malloc must NOT be subtracted by"
            " non_wpacket_count()"
        ),
    )


def test_p3_compress_stream_buf_pool_zero_alloc() raises:
    """Regression for P3-4: steady-state pooled 16 KiB streaming compression hits 0 heap allocs.
    """
    var spy = AllocSpy()
    var pool = _CompStreamBufPool()
    var cfg = CompressionConfig()
    var enc = StreamEncoder(ContentEncoding.GZIP, cfg)
    var chunk_src = BytesMut(capacity=2048)
    for _ in range(64):
        chunk_src.extend("steady-state-stream-compress-0alloc!".as_bytes())
    var chunk = chunk_src^.freeze()
    var sp = chunk.as_span()

    # Warmup: populate pool slabs & encoder state
    for _ in range(4):
        enc.reset()
        var out_buf = pool.acquire()
        for _ in range(8):
            out_buf = pool.ensure_spare(out_buf^)
            enc.write(sp, out_buf)
            if len(out_buf) > 0:
                var emitted = out_buf.split_to(len(out_buf)).freeze()
                keep(len(emitted))
                _ = emitted^
        out_buf = pool.ensure_spare(out_buf^)
        enc.finish(out_buf)
        if len(out_buf) > 0:
            var tail = out_buf.split_to(len(out_buf)).freeze()
            keep(len(tail))
            _ = tail^
        pool.release(out_buf^)

    var allocs_before = pool.alloc_count
    var reuses_before = pool.reuse_count
    if spy.active:
        spy.reset()

    # Steady-state: 100 multi-chunk streams with 0 heap allocations
    for _ in range(100):
        enc.reset()
        var out_buf = pool.acquire()
        for _ in range(8):
            out_buf = pool.ensure_spare(out_buf^)
            enc.write(sp, out_buf)
            if len(out_buf) > 0:
                var emitted = out_buf.split_to(len(out_buf)).freeze()
                keep(len(emitted))
                _ = emitted^
        out_buf = pool.ensure_spare(out_buf^)
        enc.finish(out_buf)
        if len(out_buf) > 0:
            var tail = out_buf.split_to(len(out_buf)).freeze()
            keep(len(tail))
            _ = tail^
        pool.release(out_buf^)

    assert_equal(
        pool.alloc_count,
        allocs_before,
        "steady-state streaming compression must not allocate new 16 KiB slabs",
    )
    assert_true(
        pool.reuse_count >= reuses_before + UInt64(100),
        "steady-state streaming compression must reuse pooled 16 KiB slabs",
    )

    if spy.active:
        var cnt = spy.count()
        var tcnt = spy.thread_count()
        if cnt != UInt64(0) or tcnt != UInt64(0):
            spy.dump_recent()
        assert_equal(
            cnt,
            UInt64(0),
            "Pooled streaming compression steady-state must hit 0 allocs",
        )
        assert_equal(
            tcnt,
            UInt64(0),
            (
                "Pooled streaming compression steady-state must hit 0 thread"
                " allocs"
            ),
        )


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
