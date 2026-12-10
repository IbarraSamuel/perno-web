"""Example 4: Static File Serving (`ServeDir`, `ETag`, `Range`, traversal defense) & Pure-Mojo Compression."""

from std.memory import MutPointer, Pointer
from std.os import remove, rmdir
from std.os.path import exists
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
from perno.spi import DefaultProactor, EagerIo, create_dir
from perno.service import Service
from perno_http import (
    Body,
    ClientConnection,
    DateCache,
    HeaderId,
    Method,
    Request,
    ServerConfig,
    StatusCode,
)
from perno_tls import MaybeTlsStream
from perno_web import (
    App,
    CompressionLayer,
    DecompressionLayer,
    RawBytes,
    ServeDir,
)
from perno_web.spi import GzipEncoder, serve_listener


def _echo_decompressed(var body: RawBytes) -> Bytes:
    return body.bytes.copy()


struct _StaticSrvArg[S: Copyable & Deinitable & Service](Deinitable, Movable):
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


def _serve_static[
    S: Copyable & Deinitable & Service,
](mut io: FiberIo[DefaultProactor], var a: _StaticSrvArg[S]) raises:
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


def main() raises:
    var root = String("/tmp/perno_web_example_static")
    var sample_file = String(root, "/readme.txt")
    var sample_content = String(
        "Perno-Web static file serving with ETag, Range, path-traversal"
        " protection, and pure-Mojo gzip compression! "
    )
    # Repeat content so total >= min_compress_bytes (256)
    var full_text = sample_content + sample_content + sample_content

    if not exists(root):
        var io0 = EagerIo()
        create_dir(io0, root)
    with open(sample_file, "w") as f:
        f.write(full_text)

    try:

        def _entry(mut io: FiberIo[DefaultProactor]) raises {imm root} -> Bool:
            var app = App()
            var static_dir = ServeDir(root)
            static_dir.mount(app.router, "/static")
            app.post("/echo", _echo_decompressed)

            var svc = (
                app^.into_service()
                | DecompressionLayer()
                | CompressionLayer(min_compress_bytes=128)
            )
            var dc = DateCache()

            var listener = TcpListener.bind(io, SockAddr.loopback(0))
            var addr = listener.local_addr()
            var stop_src = StopSource()
            var grp = IoGroup.for_io(io)
            grp.spawn(
                io,
                _StaticSrvArg(
                    listener^,
                    Pointer(to=svc).unsafe_origin_cast[MutUntrackedOrigin](),
                    Pointer(to=dc).unsafe_origin_cast[MutUntrackedOrigin](),
                    stop_src.token(),
                ),
                _serve_static[type_of(svc)],
                usable_stack_bytes=256 * 1024,
            )

            var tcp = TcpStream.connect(io, addr)
            var conn = ClientConnection.handshake_h1(
                io, MaybeTlsStream[TcpStream].plain(tcp^)
            )
            with conn^.closing(io) as cli:
                # 1. Static file with ETag + gzip CompressionLayer
                var req1 = (
                    Request.builder()
                    .uri("/static/readme.txt")
                    .header(HeaderId.HOST, "localhost")
                    .header(HeaderId.ACCEPT_ENCODING, "gzip")
                    .build()
                )
                var r1 = cli.send(io, req1^)
                assert_equal(r1.status, StatusCode.OK)
                assert_equal(
                    r1.header(HeaderId.CONTENT_ENCODING).value(),
                    Bytes.from_static("gzip"),
                )
                assert_true(Bool(r1.header(HeaderId.ETAG)))
                _ = r1.take_body().collect(io)

                # 2. Byte-range request -> 206 Partial Content
                var req2 = (
                    Request.builder()
                    .uri("/static/readme.txt")
                    .header(HeaderId.HOST, "localhost")
                    .header(HeaderId.RANGE, "bytes=0-8")
                    .build()
                )
                var r2 = cli.send(io, req2^)
                assert_equal(r2.status, StatusCode.PARTIAL_CONTENT)
                assert_equal(
                    r2.take_body().collect(io), Bytes.from_static("Perno-Web")
                )

                # 3. Path traversal blocked -> 403/404
                var req3 = (
                    Request.builder()
                    .uri("/static/%2e%2e/etc/passwd")
                    .header(HeaderId.HOST, "localhost")
                    .build()
                )
                var r3 = cli.send(io, req3^)
                assert_true(
                    r3.status == StatusCode.FORBIDDEN
                    or r3.status == StatusCode.NOT_FOUND
                )
                _ = r3.take_body().collect(io)

                # 4. Request decompression with DecompressionLayer
                var gz = GzipEncoder.encode("compressed-hello".as_bytes())
                var req4 = (
                    Request.builder()
                    .method(Method.POST)
                    .uri("/echo")
                    .header(HeaderId.HOST, "localhost")
                    .header(HeaderId.CONTENT_ENCODING, "gzip")
                    .body(Body.full(gz^))
                    .build()
                )
                var r4 = cli.send(io, req4^)
                assert_equal(r4.status, StatusCode.OK)
                assert_equal(
                    r4.take_body().collect(io),
                    Bytes.from_static("compressed-hello"),
                )

            _ = stop_src.request_stop(io.worker())
            _ = grp^.wait_all(io)
            _ = svc^
            _ = dc^
            print("static_and_compression example OK")
            return True

        _ = run(_entry)
    finally:
        if exists(sample_file):
            remove(sample_file)
        if exists(root):
            rmdir(root)
