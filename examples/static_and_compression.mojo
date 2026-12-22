"""Example 4: Async TOCTOU-Free `ServeDir` (`BodyChannel`, `ETag`, `If-Range`, `Range`, traversal defense) & Streaming `zstd` / `br` / `gzip` Compression."""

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
from perno.service import Service
from perno.spi import DefaultProactor, EagerIo, create_dir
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
from perno_web.spi import (
    BrotliDecoder,
    BrotliEncoder,
    GzipDecoder,
    GzipEncoder,
    ZstdDecoder,
    ZstdEncoder,
    serve_listener,
)


def _echo_decompressed(var body: RawBytes) -> Bytes:
    return body.bytes.copy()


struct _StaticSrvArg[S: Copyable & Deinitable & Service](Deinitable, Movable):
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
        "Perno-Web async TOCTOU-free static file serving with BodyChannel,"
        " ETag, If-Range, Range, and streaming pure-Mojo gzip compression! "
    )
    # Repeat content so total exceeds stream_threshold (256 B) and streams via BodyChannel.
    var full_text = (
        sample_content + sample_content + sample_content + sample_content
    )

    if not exists(root):
        var io0 = EagerIo()
        create_dir(io0, root)
    with open(sample_file, "w") as f:
        f.write(full_text)

    try:

        def _entry(
            mut io: FiberIo[DefaultProactor],
        ) raises {imm root, imm full_text} -> Bool:
            var app = App()
            var static_dir = ServeDir(
                root, stream_threshold=256, chunk_size=256
            )
            static_dir.mount(app.router, "/static")
            app.post("/echo", _echo_decompressed)

            var svc = (
                app^.into_service()
                | DecompressionLayer()
                | CompressionLayer(min_compress_bytes=64)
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
                    Pointer(to=svc).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                    Pointer(to=dc).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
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
                # 1. Streaming gzip over ServeDir Body.Stream + weak W/ ETag + Vary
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
                assert_true(r1.headers.contains(HeaderId.VARY))
                var weak_etag = r1.header(HeaderId.ETAG).value().copy()
                assert_true(
                    len(weak_etag) > 2 and weak_etag[0] == UInt8(ord("W"))
                )
                var gz_body = r1.take_body().collect(io)
                var decoded = GzipDecoder.decode(gz_body.as_span())
                assert_equal(
                    String(unsafe_from_utf8=decoded.as_span()), full_text
                )

                # 1b. Streaming zstd over ServeDir Body.Stream + weak W/ ETag + Vary
                var req1_zstd = (
                    Request.builder()
                    .uri("/static/readme.txt")
                    .header(HeaderId.HOST, "localhost")
                    .header(HeaderId.ACCEPT_ENCODING, "zstd, br, gzip")
                    .build()
                )
                var r1_z = cli.send(io, req1_zstd^)
                assert_equal(r1_z.status, StatusCode.OK)
                assert_equal(
                    r1_z.header(HeaderId.CONTENT_ENCODING).value(),
                    Bytes.from_static("zstd"),
                )
                assert_true(r1_z.headers.contains(HeaderId.VARY))
                var z_body = r1_z.take_body().collect(io)
                var z_decoded = ZstdDecoder.decode(z_body.as_span())
                assert_equal(
                    String(unsafe_from_utf8=z_decoded.as_span()), full_text
                )

                # 1c. Streaming Brotli (br) over ServeDir Body.Stream + weak W/ ETag + Vary
                var req1_br = (
                    Request.builder()
                    .uri("/static/readme.txt")
                    .header(HeaderId.HOST, "localhost")
                    .header(HeaderId.ACCEPT_ENCODING, "br, gzip")
                    .build()
                )
                var r1_b = cli.send(io, req1_br^)
                assert_equal(r1_b.status, StatusCode.OK)
                assert_equal(
                    r1_b.header(HeaderId.CONTENT_ENCODING).value(),
                    Bytes.from_static("br"),
                )
                assert_true(r1_b.headers.contains(HeaderId.VARY))
                var b_body = r1_b.take_body().collect(io)
                var b_decoded = BrotliDecoder.decode(b_body.as_span())
                assert_equal(
                    String(unsafe_from_utf8=b_decoded.as_span()), full_text
                )

                # 2. Fetch uncompressed strong ETag, then verify Range + If-Range
                var req_etag = (
                    Request.builder()
                    .uri("/static/readme.txt")
                    .header(HeaderId.HOST, "localhost")
                    .build()
                )
                var r_etag = cli.send(io, req_etag^)
                assert_equal(r_etag.status, StatusCode.OK)
                var strong_etag = r_etag.header(HeaderId.ETAG).value().copy()
                _ = r_etag.take_body().collect(io)

                # Matching If-Range -> 206 Partial Content
                var req2 = (
                    Request.builder()
                    .uri("/static/readme.txt")
                    .header(HeaderId.HOST, "localhost")
                    .header(HeaderId.RANGE, "bytes=0-8")
                    .header(HeaderId.IF_RANGE, strong_etag^)
                    .build()
                )
                var r2 = cli.send(io, req2^)
                assert_equal(r2.status, StatusCode.PARTIAL_CONTENT)
                assert_equal(
                    r2.take_body().collect(io), Bytes.from_static("Perno-Web")
                )

                # Mismatched If-Range -> 200 OK full representation
                var req_mismatch = (
                    Request.builder()
                    .uri("/static/readme.txt")
                    .header(HeaderId.HOST, "localhost")
                    .header(HeaderId.RANGE, "bytes=0-8")
                    .header(HeaderId.IF_RANGE, '"stale-etag"')
                    .build()
                )
                var r_mis = cli.send(io, req_mismatch^)
                assert_equal(r_mis.status, StatusCode.OK)
                assert_equal(
                    String(
                        unsafe_from_utf8=r_mis.take_body().collect(io).as_span()
                    ),
                    full_text,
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

                # 4. Request decompression with DecompressionLayer (`gzip`, `zstd`, `br`)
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

                var z_req_bytes = ZstdEncoder.encode("zstd-hello".as_bytes())
                var req4_z = (
                    Request.builder()
                    .method(Method.POST)
                    .uri("/echo")
                    .header(HeaderId.HOST, "localhost")
                    .header(HeaderId.CONTENT_ENCODING, "zstd")
                    .body(Body.full(z_req_bytes^))
                    .build()
                )
                var r4_z = cli.send(io, req4_z^)
                assert_equal(r4_z.status, StatusCode.OK)
                assert_equal(
                    r4_z.take_body().collect(io),
                    Bytes.from_static("zstd-hello"),
                )

                var br_req_bytes = BrotliEncoder.encode("br-hello".as_bytes())
                var req4_b = (
                    Request.builder()
                    .method(Method.POST)
                    .uri("/echo")
                    .header(HeaderId.HOST, "localhost")
                    .header(HeaderId.CONTENT_ENCODING, "br")
                    .body(Body.full(br_req_bytes^))
                    .build()
                )
                var r4_b = cli.send(io, req4_b^)
                assert_equal(r4_b.status, StatusCode.OK)
                assert_equal(
                    r4_b.take_body().collect(io),
                    Bytes.from_static("br-hello"),
                )

            _ = stop_src.request_stop(io.worker())
            _ = grp^.wait_all(io)
            svc.on_shard_shutdown(io)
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
