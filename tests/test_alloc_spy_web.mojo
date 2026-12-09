"""Hard `alloc_spy == 0` gate for steady-state `perno-web` routed H1.1 keep-alive & H2 requests.

Asserts `count() == 0` and `thread_count() == 0` across >= 500 steady-state requests for:
  1. Static & radix path-param routes (`GET /health`, `GET /orgs/{org}/users/{id}`)
  2. Stacked middleware (`State` + `RequestIdLayer` + `SecurityHeadersLayer` + `BodyLimitLayer` + `TraceLayer`)
  3. Pooled `Json[T]` responses via `PooledIntoResponse` / `ResponseScratchPool`
"""

from std.memory import MutPointer, Pointer
from std.testing import TestSuite, assert_equal, assert_true

from perno import (
    FiberIo,
    RuntimeConfig,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
)
from perno.bytes import Bytes
from perno.core.traits import Send
from perno.io.traits import Io, IoGroup
from perno.sched import RuntimeApp
from perno.service import Service
from perno.spi import Proactor, Runtime, with_default_runtime
from perno_http import (
    ClientBuilder,
    DateCache,
    HttpClient,
    HttpServer,
    Method,
    Request,
    ServerConfig,
    StatusCode,
    Uri,
)
from perno_web.extract import Path, State
from perno_web.json import Json
from perno_web.middleware import (
    BodyLimitLayer,
    RequestIdLayer,
    SecurityHeadersLayer,
    TraceLayer,
)
from perno_web.router import App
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
struct _UserJsonOut(Defaultable, Deinitable, Movable):
    var org: String
    var id: Int
    var ok: Bool
    var tag: StaticString


def _health_handler() -> StaticString:
    return "ok"


def _radix_state_json_handler(
    var p: Path[_SpyPath], var st: State[_SpyState]
) -> Json[_UserJsonOut]:
    return Json(
        _UserJsonOut(p.value.org.copy(), p.value.id, True, st.value.tag)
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
    var app = App()
    app.with_state(_SpyState(1, "v1"))
    app.get("/health", _health_handler)
    app.get("/orgs/{org}/users/{id}", _radix_state_json_handler)
    return (
        app^.into_service()
        | RequestIdLayer()
        | SecurityHeadersLayer()
        | BodyLimitLayer(65536)
        | TraceLayer()
    )


struct _WebSrvArg[S: Service & Copyable & Deinitable](Deinitable, Movable):
    var srv: MutPointer[HttpServer, MutUntrackedOrigin]
    var listener: TcpListener
    var svc: MutPointer[Self.S, MutUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        srv: MutPointer[HttpServer, MutUntrackedOrigin],
        var listener: TcpListener,
        svc: MutPointer[Self.S, MutUntrackedOrigin],
        dc: MutPointer[DateCache, MutUntrackedOrigin],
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
    var client: MutPointer[HttpClient, MutUntrackedOrigin]
    var uri: Uri

    def __init__(
        out self,
        client: MutPointer[HttpClient, MutUntrackedOrigin],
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
    spy_ptr: MutPointer[AllocSpy, MutUntrackedOrigin],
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

        var srv_ptr = Pointer(to=srv).unsafe_origin_cast[MutUntrackedOrigin]()
        var svc_ptr = Pointer(to=svc).unsafe_origin_cast[MutUntrackedOrigin]()
        var dc_ptr = Pointer(to=dc).unsafe_origin_cast[MutUntrackedOrigin]()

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
    spy_ptr: MutPointer[AllocSpy, MutUntrackedOrigin],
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

        var srv_ptr = Pointer(to=srv).unsafe_origin_cast[MutUntrackedOrigin]()
        var svc_ptr = Pointer(to=svc).unsafe_origin_cast[MutUntrackedOrigin]()
        var dc_ptr = Pointer(to=dc).unsafe_origin_cast[MutUntrackedOrigin]()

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
                var c_ptr = c._ptr.unsafe_origin_cast[MutUntrackedOrigin]()

                def _batch_4(
                    mut io3: FiberIo[P],
                    cptr: MutPointer[HttpClient, MutUntrackedOrigin],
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

    var spy_ptr: MutPointer[AllocSpy, MutUntrackedOrigin]

    def __init__(out self, spy_ptr: MutPointer[AllocSpy, MutUntrackedOrigin]):
        self.spy_ptr = spy_ptr

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        assert_true(_run_h1_keepalive_zero_alloc(rt, self.spy_ptr))
        assert_true(_run_h2_multiplexed_zero_alloc(rt, self.spy_ptr))
        return True


def test_web_hot_path_zero_alloc() raises:
    var spy = AllocSpy()
    var app = _WebAllocSpyApp(
        Pointer(to=spy).unsafe_origin_cast[MutUntrackedOrigin]()
    )
    var cfg = RuntimeConfig(num_p_shards=1)
    assert_true(with_default_runtime(app, cfg))


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
