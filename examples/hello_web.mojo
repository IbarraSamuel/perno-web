"""Example 1: Hello Web — Radix routing, `Path` extraction, zero-vtable middleware & `serve_listener`."""

from std.memory import MutPointer, Pointer
from std.testing import assert_equal, assert_true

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
from perno.proactor import DefaultProactor
from perno.service import Service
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
    SecurityHeadersLayer,
)
from perno_web.spi import serve_listener


def _health() -> StaticString:
    return "ok"


def _greet(var name: Path[String]) -> String:
    return String("hello, ", name.value, "!")


struct _SrvArgs[S: Service & Copyable & Deinitable](Deinitable, Movable):
    var listener: TcpListener
    var svc: MutPointer[Self.S, MutUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        var listener: TcpListener,
        svc: MutPointer[Self.S, MutUntrackedOrigin],
        dc: MutPointer[DateCache, MutUntrackedOrigin],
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
    def _entry(mut io: FiberIo[DefaultProactor]) raises -> Bool:
        var app = App()
        app.get("/health", _health)
        app.get("/hello/{name}", _greet)

        var svc = (
            app^.into_service()
            | RequestIdLayer()
            | SecurityHeadersLayer()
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
                Pointer(to=svc).unsafe_origin_cast[MutUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUntrackedOrigin](),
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
                .uri("/health")
                .header(HeaderId.HOST, "localhost")
                .build()
            )
            var r1 = cli.send(io, req1^)
            assert_equal(r1.status, StatusCode.OK)
            assert_true(Bool(r1.header(HeaderId.X_REQUEST_ID)))
            assert_equal(
                r1.header("x-content-type-options").value(),
                Bytes.from_static("nosniff"),
            )
            assert_equal(r1.take_body().collect(io), Bytes.from_static("ok"))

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
        _ = svc^
        _ = dc^
        print("hello_web example OK")
        return True

    _ = run(_entry)
