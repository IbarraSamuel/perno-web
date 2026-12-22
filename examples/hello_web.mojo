"""Example 1: Hello Web — Radix routing, `Path`, `|` middleware stacking, per-route `Router.layer`, `TestClient`, & `serve_listener`."""

from std.memory import MutPointer, Pointer
from std.testing import assert_equal, assert_false, assert_true

from perno import (
    FiberIo,
    IoGroup,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    TcpStream,
    run,
)
from perno.bytes import Bytes
from perno.service import Service
from perno.spi import DefaultProactor
from perno_http import (
    ClientConnection,
    DateCache,
    HeaderId,
    Request,
    ServerConfig,
    StatusCode,
)
from perno_tls import MaybeTlsStream
from perno_web import (
    App,
    BodyLimitLayer,
    Path,
    RequestIdLayer,
    Router,
    SecurityHeadersLayer,
)
from perno_web.spi import TestClient, serve_listener


def _health() -> StaticString:
    return "ok"


def _greet(var name: Path[String]) -> String:
    return String("hello, ", name.value, "!")


def _admin_info() -> StaticString:
    return "admin-ok"


def _build_app() raises -> App:
    var admin = Router()
    admin.get("/info", _admin_info)
    # Per-route middleware applied only to nested `/admin/*` routes.
    admin.layer(SecurityHeadersLayer())

    var app = App()
    app.get("/health", _health)
    app.get("/hello/{name}", _greet)
    app.nest("/admin", admin^)
    return app^


struct _SrvArgs[S: Service & Copyable & Deinitable](Deinitable, Movable):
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


def _serve_task[
    S: Service & Copyable & Deinitable,
](mut io: FiberIo[DefaultProactor], var args: _SrvArgs[S]) raises:
    var svcp = args.svc
    var dcp = args.dc
    var tok = args.tok.copy()
    serve_listener(
        io,
        args^.into_listener(),
        svcp[],
        dcp[],
        ServerConfig(),
        tok,
        usable_stack_bytes=256 * 1024,
    )


def main() raises:
    # 1. Zero-socket in-process verification via `TestClient` + `|` StackLayer
    var test_svc = (
        _build_app().into_service()
        | RequestIdLayer()
        | BodyLimitLayer(1024 * 1024)
    )
    var tc = TestClient(test_svc^)

    var tr_pub = tc.get("/health")
    tr_pub.assert_status(StatusCode.OK)
    assert_true(Bool(tr_pub.header(HeaderId.X_REQUEST_ID)))
    assert_false(Bool(tr_pub.header(HeaderId.X_CONTENT_TYPE_OPTIONS)))
    assert_equal(tr_pub.text(), "ok")

    var tr_adm = tc.get("/admin/info")
    tr_adm.assert_status(StatusCode.OK)
    assert_true(Bool(tr_adm.header(HeaderId.X_REQUEST_ID)))
    assert_equal(
        tr_adm.header_str(HeaderId.X_CONTENT_TYPE_OPTIONS).or_else(""),
        "nosniff",
    )
    assert_equal(tr_adm.text(), "admin-ok")

    # 2. Live HTTP/1.1 loopback verification via `serve_listener`
    def _entry(mut io: FiberIo[DefaultProactor]) raises -> Bool:
        var svc = (
            _build_app().into_service()
            | RequestIdLayer()
            | BodyLimitLayer(1024 * 1024)
        )
        var dc = DateCache()

        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _SrvArgs(
                listener^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                stop_src.token(),
            ),
            _serve_task[type_of(svc)],
            usable_stack_bytes=256 * 1024,
        )

        var tcp = TcpStream.connect(io, addr)
        var conn = ClientConnection.handshake_h1(
            io, MaybeTlsStream[TcpStream].plain(tcp^)
        )
        with conn^.closing(io) as cli:
            var req1 = (
                Request.builder()
                .uri("/admin/info")
                .header(HeaderId.HOST, "localhost")
                .build()
            )
            var r1 = cli.send(io, req1^)
            assert_equal(r1.status, StatusCode.OK)
            assert_true(Bool(r1.header(HeaderId.X_REQUEST_ID)))
            assert_equal(
                r1.header(HeaderId.X_CONTENT_TYPE_OPTIONS).value(),
                Bytes.from_static("nosniff"),
            )
            assert_equal(
                r1.take_body().collect(io), Bytes.from_static("admin-ok")
            )

            var req2 = (
                Request.builder()
                .uri("/hello/perno")
                .header(HeaderId.HOST, "localhost")
                .build()
            )
            var r2 = cli.send(io, req2^)
            assert_equal(r2.status, StatusCode.OK)
            assert_equal(
                r2.take_body().collect(io), Bytes.from_static("hello, perno!")
            )

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        svc.on_shard_shutdown(io)
        _ = svc^
        _ = dc^
        print("hello_web example OK")
        return True

    _ = run(_entry)
