"""Downstream `.mojoc` & `pixi-build-mojo` consumer verification suite.

Runs isolated from source `.mojo` files (using only precompiled `perno_web.mojoc`,
`perno_http.mojoc`, `perno_tls.mojoc`, and `perno.mojoc`) under both
`mojo run --Werror` and `mojo build --Werror -O3` (+ `alloc_spy == 0`
verification on steady-state routed + middleware + `Json[T]` requests).
"""

from std.ffi import OwnedDLHandle
from std.memory import MutPointer, Pointer
from std.os import getenv
from std.testing import TestSuite, assert_equal, assert_true

from perno import (
    FiberIo,
    RuntimeConfig,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    sim_run,
)
from perno.bytes import Bytes
from perno.spi import Send
from perno.spi import Io, IoGroup
from perno.spi import SimProactor
from perno.sched import RuntimeApp
from perno.service import Service
from perno.spi import Proactor, Runtime, with_default_runtime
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
    Cookie,
    CookieJar,
    CorsLayer,
    DecompressionLayer,
    Json,
    Path,
    Query,
    RequestIdLayer,
    RouteMeta,
    Router,
    SameSite,
    SecurityHeadersLayer,
    ShardState,
    SseEvent,
    State,
)
from perno_web.auth import BearerAuth, JwtKeyRing
from perno_web.experimental import OpenApiRouteCatalog, WebRuntimeStats
from perno_web.metrics import MetricsLayer, MetricsRegistry
from perno_web.openapi import OpenApiBuilder, OpenApiInfo, OpenApiSpec
from perno_web.security import (
    ClientIp,
    CsrfLayer,
    RateLimitLayer,
    TrustedProxyLayer,
)
from perno_web.session import CookieKeyRing, InMemorySessionStore, SessionLayer
from perno_web.spi import (
    PERNO_WEB_VERSION,
    TESTED_MOJO_SNAPSHOT,
    DeflateEncoder,
    GzipDecoder,
    RadixTree,
    WsFrameCodec,
    serve_listener,
)
from perno_web.stream import Ndjson, NdjsonLineReader, is_ndjson_content_type


@fieldwise_init
struct _ConsumerAppState(Copyable, Deinitable, Movable, Send):
    var env: StaticString


struct _ConsumerShardCounter(Deinitable, Movable):
    var shard_id: Int
    var hits: Int

    def __init__(out self, shard_id: Int):
        self.shard_id = shard_id
        self.hits = 0


@fieldwise_init
struct _ItemPath(Defaultable, Deinitable, Movable):
    var org: String
    var id: Int


@fieldwise_init
struct _ItemQuery(Defaultable, Deinitable, Movable):
    var active: Optional[Bool]


@fieldwise_init
struct _HotJsonOut(Defaultable, Deinitable, Movable):
    var org: String
    var id: Int
    var env: StaticString
    var ok: Bool


def _health() -> StaticString:
    return "ok"


def _hot_json_route(
    var p: Path[_ItemPath], var st: State[_ConsumerAppState]
) -> Json[_HotJsonOut]:
    return Json(_HotJsonOut(p.value.org.copy(), p.value.id, st.value.env, True))


def _query_shard_route(
    var p: Path[_ItemPath],
    var q: Query[_ItemQuery],
    var sh: ShardState[_ConsumerShardCounter],
) -> String:
    sh.get_mut().hits += 1
    var act = q.value.active.or_else(False)
    return String(
        p.value.org,
        ":",
        p.value.id,
        ":",
        ("1" if act else "0"),
        ":s",
        sh.get().shard_id,
        ":h",
        sh.get().hits,
    )


def test_consumer_tiers_routing_extractors_and_subsystems() raises:
    assert_equal(PERNO_WEB_VERSION, "0.2.0")
    assert_equal(TESTED_MOJO_SNAPSHOT, "1.3.0")

    # Verify all 6 v0.2 feature facades load and operate cleanly from precompiled `.mojoc`
    assert_true(is_ndjson_content_type("application/x-ndjson".as_bytes()))
    var nd_r = NdjsonLineReader()
    _ = nd_r^
    var mreg = MetricsRegistry()
    mreg.record_match(0)
    assert_equal(mreg.snapshot().routes_matched, UInt64(1))
    var sstore = InMemorySessionStore(max_sessions=8)
    assert_equal(sstore.len(), 0)
    var r_oa = Router()
    r_oa.get("/health", _health)
    var oa_spec = OpenApiBuilder.from_router(
        r_oa, OpenApiInfo(String("Mojoc API"), String("0.2.0"))
    )
    assert_true(
        '"openapi":"3.1.0"'
        in String(unsafe_from_utf8=oa_spec.json_bytes().as_span())
    )

    var jar = CookieJar()
    jar.add(
        Cookie.create(
            "__Host-session",
            "tok123",
            same_site=Optional(SameSite.Strict),
        )
    )
    assert_equal(jar.outgoing_len(), 1)

    var ev = SseEvent().event("ping").id("1").data("hello")
    assert_true(len(ev.encode()) > 0)

    var gz = DeflateEncoder.encode("consumer-deflate-check".as_bytes())
    _ = gz^
    var tree = RadixTree()
    _ = tree^
    var ws_codec = WsFrameCodec()
    _ = ws_codec^

    var stats = WebRuntimeStats()
    stats.record_match()
    assert_equal(stats.routes_matched, UInt64(1))


struct _ConsumerSrvArg[S: Service & Copyable & Deinitable](Deinitable, Movable):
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


def _consumer_srv_entry[
    P: Proactor,
    S: Service & Copyable & Deinitable,
](mut io: FiberIo[P], var a: _ConsumerSrvArg[S]) raises:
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


def _build_consumer_app() raises -> App:
    var app = App()
    app.with_state(_ConsumerAppState("prod"))

    def _mk_shard(sid: Int) -> _ConsumerShardCounter:
        return _ConsumerShardCounter(sid)

    app.with_shard_state[_ConsumerShardCounter](_mk_shard)
    app.get(
        "/health",
        _health,
        RouteMeta("Health", "Health probe", "ops", False, "", ""),
    )
    app.get("/orgs/{org}/items/{id}", _hot_json_route)
    app.get("/orgs/{org}/shard/{id}", _query_shard_route)
    return app^


def test_consumer_sim_proactor_roundtrip() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var app = _build_consumer_app()
        var cat = OpenApiRouteCatalog.from_app(app)
        assert_equal(len(cat), 3)

        var svc = (
            app^.into_service()
            | RequestIdLayer()
            | SecurityHeadersLayer()
            | BodyLimitLayer(65536)
        )
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(io)

        grp.spawn(
            io,
            _ConsumerSrvArg(
                listener^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _consumer_srv_entry[SimProactor, type_of(svc)],
            usable_stack_bytes=256 * 1024,
        )

        try:
            var cli = ClientBuilder().http1_only().build_local(io)
            with cli^.closing(io) as c:
                var r1 = c.get(
                    io,
                    String(
                        "http://127.0.0.1:",
                        addr.port(),
                        "/orgs/acme/items/42",
                    ),
                )
                assert_equal(r1.status, StatusCode.OK)
                assert_true(Bool(r1.header(HeaderId.X_REQUEST_ID)))
                assert_equal(
                    r1.take_body().collect(io),
                    Bytes.from_static(
                        '{"org":"acme","id":42,"env":"prod","ok":true}'
                    ),
                )

                var r2 = c.get(
                    io,
                    String(
                        "http://127.0.0.1:",
                        addr.port(),
                        "/orgs/acme/shard/7?active=true",
                    ),
                )
                assert_equal(r2.status, StatusCode.OK)
                assert_equal(
                    r2.take_body().collect(io),
                    Bytes.from_static("acme:7:1:s0:h1"),
                )
        except err:
            _ = stop_src.request_stop(io.worker())
            _ = grp^.wait_all(io)
            raise err^

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = tok^
        _ = svc^
        _ = dc^
        return True

    assert_true(sim_run(_entry, seed=101, strict_fds=True).into_value())


struct _ConsumerLoopbackApp(RuntimeApp):
    comptime Result = Bool
    var spy_active: Bool
    var thread_spy: Bool
    var dl_ptr: MutPointer[OwnedDLHandle, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        spy_active: Bool,
        thread_spy: Bool,
        dl_ptr: MutPointer[OwnedDLHandle, MutUnsafeUntrackedOrigin],
    ):
        self.spy_active = spy_active
        self.thread_spy = thread_spy
        self.dl_ptr = dl_ptr

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        var spy_active = self.spy_active
        var thread_spy = self.thread_spy
        var dl_ptr = self.dl_ptr

        def _entry(
            mut io: FiberIo[P],
        ) raises {imm spy_active, imm thread_spy, var dl_ptr} -> Bool:
            var app = _build_consumer_app()
            var svc = (
                app^.into_service()
                | RequestIdLayer()
                | SecurityHeadersLayer()
                | BodyLimitLayer(65536)
            )
            var dc = DateCache()
            var listener = TcpListener.bind(io, SockAddr.localhost(0))
            var addr = listener.local_addr()
            var stop_src = StopSource()
            var tok = stop_src.token()
            var grp = IoGroup.for_io(io)

            grp.spawn(
                io,
                _ConsumerSrvArg(
                    listener^,
                    Pointer(to=svc).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                    Pointer(to=dc).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                    tok,
                ),
                _consumer_srv_entry[P, type_of(svc)],
                usable_stack_bytes=256 * 1024,
            )

            try:
                var cli = ClientBuilder().http1_only().build_local(io)
                with cli^.closing(io) as c:
                    var uri_health = Uri.parse(
                        Bytes.copy_from(
                            String(
                                "http://127.0.0.1:", addr.port(), "/health"
                            ).as_bytes()
                        )
                    )
                    var uri_json = Uri.parse(
                        Bytes.copy_from(
                            String(
                                "http://127.0.0.1:",
                                addr.port(),
                                "/orgs/modular/items/42",
                            ).as_bytes()
                        )
                    )

                    for _ in range(16):
                        var r1 = c.send(
                            io,
                            Request(method=Method.GET, uri=uri_health.copy()),
                        )
                        assert_equal(r1.status, StatusCode.OK)
                        _ = r1.take_body().collect(io)
                        var r2 = c.send(
                            io, Request(method=Method.GET, uri=uri_json.copy())
                        )
                        assert_equal(r2.status, StatusCode.OK)
                        _ = r2.take_body().collect(io)

                    if spy_active:
                        var f_reset = dl_ptr[].get_function[NoneType](
                            "perno_alloc_spy_reset"
                        )
                        var f_count = dl_ptr[].get_function[UInt64](
                            "perno_alloc_spy_count"
                        )
                        f_reset()
                        if thread_spy:
                            var f_treset = dl_ptr[].get_function[NoneType](
                                "perno_alloc_spy_thread_reset"
                            )
                            f_treset()
                        for i in range(64):
                            var target = (
                                uri_health.copy() if (i & 1)
                                == 0 else uri_json.copy()
                            )
                            var resp = c.send(
                                io, Request(method=Method.GET, uri=target^)
                            )
                            assert_equal(resp.status, StatusCode.OK)
                            _ = resp.take_body().collect(io)
                            _ = resp^
                        assert_equal(
                            f_count(),
                            UInt64(0),
                            (
                                "mojoc consumer routed + middleware + Json"
                                " steady-state must hit 0 allocs"
                            ),
                        )
                        if thread_spy:
                            var f_tcount = dl_ptr[].get_function[UInt64](
                                "perno_alloc_spy_thread_count"
                            )
                            assert_equal(
                                f_tcount(),
                                UInt64(0),
                                (
                                    "mojoc consumer steady-state must hit 0"
                                    " thread allocs"
                                ),
                            )
            except err:
                _ = stop_src.request_stop(io.worker())
                _ = grp^.wait_all(io)
                raise err^

            _ = stop_src.request_stop(io.worker())
            _ = grp^.wait_all(io)
            _ = tok^
            _ = svc^
            _ = dc^
            return True

        return rt.run_fiber(_entry)


def test_consumer_live_loopback_and_alloc_spy() raises:
    var dl = OwnedDLHandle()
    var spy_active = dl.check_symbol(
        "perno_alloc_spy_count"
    ) and dl.check_symbol("perno_alloc_spy_reset")
    var thread_spy = dl.check_symbol(
        "perno_alloc_spy_thread_count"
    ) and dl.check_symbol("perno_alloc_spy_thread_reset")
    if getenv("PERNO_REQUIRE_ALLOC_SPY", "") == "1":
        assert_true(
            spy_active,
            "PERNO_REQUIRE_ALLOC_SPY=1 set but alloc_spy symbols are missing",
        )

    var dl_ptr = Pointer(to=dl).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    var app = _ConsumerLoopbackApp(spy_active, thread_spy, dl_ptr)
    assert_true(with_default_runtime(app, RuntimeConfig(num_p_shards=1)))
    _ = dl^


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
