"""Unit, security, and SimProactor DST tests for `ServeDir`, `ServeFile`, `PathSecurity`, and `MimeType`."""

from std.collections import List
from std.os import remove, rmdir, symlink
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import FiberIo, StopToken, sim_run
from perno.bytes import Bytes
from perno.spi import (
    EagerIo,
    File,
    Io,
    OpenOptions,
    SimProactor,
    canonicalize,
    create_dir,
    random_u64,
)
from perno.service import Service
from perno_http import (
    Body,
    HeaderId,
    Method,
    Request,
    Response,
    StatusCode,
    Uri,
)
from perno_web.error import WebErrorCode
from perno_web.router import Router
from perno_web.static_files import (
    MimeType,
    PathSecurity,
    ServeDir,
    ServeFile,
)


def _write_real_file(path: String, data: Span[UInt8, _]) raises:
    var io = EagerIo()
    var f = File.open(io, path, OpenOptions.write_create())
    with f^.closing(io) as fh:
        _ = fh.write_all_at(io, Int64(0), data)


def _cleanup_tree(base: String):
    var paths_files: List[String] = [
        base + "/root/index.html",
        base + "/root/README.md",
        base + "/root/sub/hello.txt",
        base + "/root/.secret",
        base + "/root/large.bin",
        base + "/root/link_inside.txt",
        base + "/root/link_escape.txt",
        base + "/root/dir_escape",
        base + "/outside/secret.txt",
    ]
    for i in range(len(paths_files)):
        try:
            remove(paths_files[i])
        except:
            pass
    var paths_dirs: List[String] = [
        base + "/root/sub",
        base + "/root",
        base + "/outside",
        base,
    ]
    for i in range(len(paths_dirs)):
        try:
            rmdir(paths_dirs[i])
        except:
            pass


def _setup_real_fixture() raises -> Tuple[String, String, String]:
    var io = EagerIo()
    var base = String("/tmp/perno_web_static_", String(random_u64()))
    create_dir(io, base)
    var root = base + "/root"
    var outside = base + "/outside"
    create_dir(io, root)
    create_dir(io, root + "/sub")
    create_dir(io, outside)

    _write_real_file(root + "/index.html", "<h1>Index</h1>".as_bytes())
    _write_real_file(root + "/README.md", "ReadMeExactCase".as_bytes())
    _write_real_file(root + "/sub/hello.txt", "0123456789abcdefghij".as_bytes())
    _write_real_file(root + "/.secret", "hidden-dotfile".as_bytes())
    _write_real_file(outside + "/secret.txt", "TOP_SECRET_OUTSIDE".as_bytes())

    # 200 KiB large file to trigger Body.Stream (> 16384 threshold)
    var large = List[UInt8](capacity=200 * 1024)
    for i in range(200 * 1024):
        large.append(UInt8(ord("a") + (i % 26)))
    _write_real_file(root + "/large.bin", Span(large))

    var root_real = canonicalize(io, root)
    var outside_real = canonicalize(io, outside)
    symlink(root_real + "/sub/hello.txt", root + "/link_inside.txt")
    symlink(outside_real + "/secret.txt", root + "/link_escape.txt")
    symlink(outside_real, root + "/dir_escape")

    return (base^, root^, outside^)


def test_mime_type_lookup() raises:
    assert_equal(
        MimeType.from_path("/a/b/index.html"), "text/html; charset=utf-8"
    )
    assert_equal(MimeType.from_path("APP.CSS"), "text/css; charset=utf-8")
    assert_equal(
        MimeType.from_path("main.mjs"), "application/javascript; charset=utf-8"
    )
    assert_equal(
        MimeType.from_path("data.json"), "application/json; charset=utf-8"
    )
    assert_equal(MimeType.from_path("logo.svg"), "image/svg+xml")
    assert_equal(MimeType.from_path("pic.PNG"), "image/png")
    assert_equal(MimeType.from_path("mod.wasm"), "application/wasm")
    assert_equal(MimeType.from_path("noext"), "application/octet-stream")
    assert_equal(
        MimeType.from_path("dir.with.dots/raw"), "application/octet-stream"
    )


def test_path_security_traversal_and_encoding_defense() raises:
    var bad_paths: List[String] = [
        "/../outside/secret.txt",
        "/sub/../../outside/secret.txt",
        "/./README.md",
        "/%2e%2e/outside/secret.txt",
        "/%2E%2E/outside/secret.txt",
        "/%2e%2e%2foutside%2fsecret.txt",
        "/%252e%252e/outside/secret.txt",
        "/%252f/etc/passwd",
        "/sub%2fhello.txt",
        "/sub%5chello.txt",
        "/sub\\hello.txt",
        "/foo%00.txt",
        "/C:/Windows/win.ini",
        "/.secret",
        "/sub/.hidden",
    ]
    for i in range(len(bad_paths)):
        var rejected = False
        try:
            _ = PathSecurity.decode_and_validate_relative(
                bad_paths[i], allow_dotfiles=False
            )
        except rej:
            rejected = (
                rej.status == StatusCode.FORBIDDEN
                or rej.status == StatusCode.BAD_REQUEST
            )
        assert_true(rejected)

    # Malformed %XX -> 400
    var malformed: List[String] = ["/bad%2", "/bad%ZZ.txt", "/%"]
    for i in range(len(malformed)):
        var got_400 = False
        try:
            _ = PathSecurity.decode_and_validate_relative(malformed[i])
        except rej:
            got_400 = rej.status == StatusCode.BAD_REQUEST
        assert_true(got_400)

    # Literal '%' in filename ("100%25.txt" -> "100%.txt") is allowed
    var segs, _ = PathSecurity.decode_and_validate_relative("/100%25.txt")
    assert_equal(len(segs), 1)
    assert_equal(segs[0], "100%.txt")


def test_real_fs_symlinks_dotfiles_case_and_http_semantics() raises:
    var base, root, _ = _setup_real_fixture()
    try:
        var io = EagerIo()
        var tok = StopToken()
        var svc = ServeDir(root)

        # 1. Index file at /
        var r_idx = svc.call(io, Request.get("/"), tok)
        assert_equal(r_idx.status, StatusCode.OK)
        assert_equal(
            r_idx.header(HeaderId.CONTENT_TYPE).value(),
            Bytes.from_static("text/html; charset=utf-8"),
        )
        assert_equal(
            r_idx.take_body().collect(io), Bytes.from_static("<h1>Index</h1>")
        )

        # 2. Strict case sensitivity: README.md -> 200, readme.md -> 404
        var r_case_ok = svc.call(io, Request.get("/README.md"), tok)
        assert_equal(r_case_ok.status, StatusCode.OK)
        assert_equal(
            r_case_ok.take_body().collect(io),
            Bytes.from_static("ReadMeExactCase"),
        )
        var r_case_bad = svc.call(io, Request.get("/readme.md"), tok)
        assert_equal(r_case_bad.status, StatusCode.NOT_FOUND)

        # 3. Dotfiles rejected when allow_dotfiles=False, allowed when True
        assert_equal(
            svc.call(io, Request.get("/.secret"), tok).status,
            StatusCode.FORBIDDEN,
        )
        var svc_dots = ServeDir(root, allow_dotfiles=True)
        var r_dot = svc_dots.call(io, Request.get("/.secret"), tok)
        assert_equal(r_dot.status, StatusCode.OK)
        assert_equal(
            r_dot.take_body().collect(io), Bytes.from_static("hidden-dotfile")
        )

        # 4. Symlinks rejected when follow_symlinks=False (both inside and outside root)
        assert_equal(
            svc.call(io, Request.get("/link_inside.txt"), tok).status,
            StatusCode.FORBIDDEN,
        )
        assert_equal(
            svc.call(io, Request.get("/link_escape.txt"), tok).status,
            StatusCode.FORBIDDEN,
        )
        assert_equal(
            svc.call(io, Request.get("/dir_escape/secret.txt"), tok).status,
            StatusCode.FORBIDDEN,
        )

        # 5. hide_symlinks=True returns 404 instead of 403
        var svc_hide = ServeDir(root, hide_symlinks=True)
        assert_equal(
            svc_hide.call(io, Request.get("/link_inside.txt"), tok).status,
            StatusCode.NOT_FOUND,
        )

        # 6. follow_symlinks=True allows in-root symlink, still blocks outside-root symlink escapes!
        var svc_follow = ServeDir(root, follow_symlinks=True)
        var r_in = svc_follow.call(io, Request.get("/link_inside.txt"), tok)
        assert_equal(r_in.status, StatusCode.OK)
        assert_equal(
            r_in.take_body().collect(io),
            Bytes.from_static("0123456789abcdefghij"),
        )
        assert_equal(
            svc_follow.call(io, Request.get("/link_escape.txt"), tok).status,
            StatusCode.FORBIDDEN,
        )
        assert_equal(
            svc_follow.call(
                io, Request.get("/dir_escape/secret.txt"), tok
            ).status,
            StatusCode.FORBIDDEN,
        )

        # 7. ETag, Last-Modified, If-None-Match (exact, W/, *), If-Modified-Since -> 304
        var r_meta = svc.call(io, Request.get("/sub/hello.txt"), tok)
        assert_equal(r_meta.status, StatusCode.OK)
        var etag = r_meta.header(HeaderId.ETAG).value().copy()
        var lmod = r_meta.header(HeaderId.LAST_MODIFIED).value().copy()
        assert_equal(
            r_meta.header(HeaderId.ACCEPT_RANGES).value(),
            Bytes.from_static("bytes"),
        )
        assert_equal(
            r_meta.header(HeaderId.CONTENT_LENGTH).value(),
            Bytes.from_static("20"),
        )
        _ = r_meta.take_body().collect(io)

        var r_inm1 = svc.call(
            io,
            Request.builder()
            .uri("/sub/hello.txt")
            .header(HeaderId.IF_NONE_MATCH, etag.copy())
            .build(),
            tok,
        )
        assert_equal(r_inm1.status, StatusCode.NOT_MODIFIED)
        assert_true(r_inm1.body.is_empty())

        var weak_tag = Bytes.copy_from(
            ("W/" + String(unsafe_from_utf8=etag.as_span())).as_bytes()
        )
        var r_inm_weak = svc.call(
            io,
            Request.builder()
            .uri("/sub/hello.txt")
            .header(HeaderId.IF_NONE_MATCH, weak_tag^)
            .build(),
            tok,
        )
        assert_equal(r_inm_weak.status, StatusCode.NOT_MODIFIED)

        var r_inm_star = svc.call(
            io,
            Request.builder()
            .uri("/sub/hello.txt")
            .header(HeaderId.IF_NONE_MATCH, "*")
            .build(),
            tok,
        )
        assert_equal(r_inm_star.status, StatusCode.NOT_MODIFIED)

        var r_inm_star_extra = svc.call(
            io,
            Request.builder()
            .uri("/sub/hello.txt")
            .header(HeaderId.IF_NONE_MATCH, "*extra")
            .build(),
            tok,
        )
        assert_equal(r_inm_star_extra.status, StatusCode.OK)
        _ = r_inm_star_extra.take_body().collect(io)

        var r_inm_multi_star = svc.call(
            io,
            Request.builder()
            .uri("/sub/hello.txt")
            .header(HeaderId.IF_NONE_MATCH, '"other", *')
            .build(),
            tok,
        )
        assert_equal(r_inm_multi_star.status, StatusCode.NOT_MODIFIED)

        var r_ims = svc.call(
            io,
            Request.builder()
            .uri("/sub/hello.txt")
            .header(HeaderId.IF_MODIFIED_SINCE, lmod^)
            .build(),
            tok,
        )
        assert_equal(r_ims.status, StatusCode.NOT_MODIFIED)

        # 8. Range requests: 206 start-end, start-, -suffix, 416 unsatisfiable, multi-range -> 200
        var r_p1 = svc.call(
            io,
            Request.builder()
            .uri("/sub/hello.txt")
            .header(HeaderId.RANGE, "bytes=0-9")
            .build(),
            tok,
        )
        assert_equal(r_p1.status, StatusCode.PARTIAL_CONTENT)
        assert_equal(
            r_p1.header(HeaderId.CONTENT_RANGE).value(),
            Bytes.from_static("bytes 0-9/20"),
        )
        assert_equal(
            r_p1.header(HeaderId.CONTENT_LENGTH).value(),
            Bytes.from_static("10"),
        )
        assert_equal(
            r_p1.take_body().collect(io), Bytes.from_static("0123456789")
        )

        var r_p2 = svc.call(
            io,
            Request.builder()
            .uri("/sub/hello.txt")
            .header(HeaderId.RANGE, "bytes=15-")
            .build(),
            tok,
        )
        assert_equal(r_p2.status, StatusCode.PARTIAL_CONTENT)
        assert_equal(r_p2.take_body().collect(io), Bytes.from_static("fghij"))

        var r_p3 = svc.call(
            io,
            Request.builder()
            .uri("/sub/hello.txt")
            .header(HeaderId.RANGE, "bytes=-4")
            .build(),
            tok,
        )
        assert_equal(r_p3.status, StatusCode.PARTIAL_CONTENT)
        assert_equal(r_p3.take_body().collect(io), Bytes.from_static("ghij"))

        var r_416 = svc.call(
            io,
            Request.builder()
            .uri("/sub/hello.txt")
            .header(HeaderId.RANGE, "bytes=999-")
            .build(),
            tok,
        )
        assert_equal(r_416.status, StatusCode.RANGE_NOT_SATISFIABLE)
        assert_equal(
            r_416.header(HeaderId.CONTENT_RANGE).value(),
            Bytes.from_static("bytes */20"),
        )

        var r_multi = svc.call(
            io,
            Request.builder()
            .uri("/sub/hello.txt")
            .header(HeaderId.RANGE, "bytes=0-2, 5-7")
            .build(),
            tok,
        )
        assert_equal(r_multi.status, StatusCode.OK)
        assert_equal(
            r_multi.take_body().collect(io),
            Bytes.from_static("0123456789abcdefghij"),
        )

        # 9. HEAD returns full headers with Body.empty()
        var r_head = svc.call(
            io,
            Request(method=Method.HEAD, uri=Uri.from_static("/large.bin")),
            tok,
        )
        assert_equal(r_head.status, StatusCode.OK)
        assert_true(r_head.body.is_empty())
        assert_equal(
            r_head.header(HeaderId.CONTENT_LENGTH).value(),
            Bytes.from_static("204800"),
        )

        # 10. Router mounting (ServeDir + ServeFile) and Content-Length on Body.Stream
        var router = Router()
        ServeDir(root).mount(router, "/static")
        ServeFile(root + "/README.md").mount(router, "/readme")
        var rsvc = router^.into_service()

        var r_mounted = rsvc.call(io, Request.get("/static/large.bin"), tok)
        assert_equal(r_mounted.status, StatusCode.OK)
        assert_true(r_mounted.body.is_stream())
        assert_equal(
            r_mounted.header(HeaderId.CONTENT_LENGTH).value(),
            Bytes.from_static("204800"),
        )
        var streamed = r_mounted.take_body().collect(io)
        assert_equal(len(streamed), 204800)

        var r_sf = rsvc.call(io, Request.get("/readme"), tok)
        assert_equal(r_sf.status, StatusCode.OK)
        assert_equal(
            r_sf.take_body().collect(io), Bytes.from_static("ReadMeExactCase")
        )
    finally:
        _cleanup_tree(base)


def test_sim_proactor_streaming_and_aborted_stream_strict_fds() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        create_dir(io, "/www")
        var f = File.create(io, "/www/big.bin")
        var payload = List[UInt8](capacity=150 * 1024)
        for i in range(150 * 1024):
            payload.append(UInt8((i * 7) & 0xFF))
        with f^.closing(io) as fh:
            _ = fh.write_all_at(io, Int64(0), Span(payload))

        var router = Router()
        ServeDir("/www", stream_threshold=16384, chunk_size=32768).mount(
            router, "/assets"
        )
        var svc = router^.into_service()
        var tok = StopToken()

        # 1. Full Body.Stream transfer under SimProactor
        var r1 = svc.call(io, Request.get("/assets/big.bin"), tok)
        assert_equal(r1.status, StatusCode.OK)
        assert_true(r1.body.is_stream())
        assert_equal(
            r1.header(HeaderId.CONTENT_LENGTH).value(),
            Bytes.from_static("153600"),
        )
        var got1 = r1.take_body().collect(io)
        assert_equal(got1.as_span(), Span(payload))

        # 2. Aborted Body.Stream: read 1 chunk, abort early -> producer wakes immediately and closes FD!
        var r2 = svc.call(io, Request.get("/assets/big.bin"), tok)
        assert_equal(r2.status, StatusCode.OK)
        assert_true(r2.body.is_stream())
        var body2 = r2.take_body()
        var stream_opt = body2.take_stream()
        assert_true(Bool(stream_opt))
        var stream = stream_opt.unsafe_take()
        var first_chunk = stream.next_chunk(io)
        assert_true(Bool(first_chunk))
        stream.abort()
        _ = stream^
        _ = body2^
        # Yield to let producer fiber complete cleanup and close its virtual FD.
        for _ in range(4):
            io.io_yield()

        # 3. Dropped unread Body.Stream (Body.__deinit__ triggers abort)
        var r3 = svc.call(io, Request.get("/assets/big.bin"), tok)
        assert_equal(r3.status, StatusCode.OK)
        _ = r3^
        for _ in range(4):
            io.io_yield()

        # 4. Drop RouterService before draining Body.Stream (ShardStreamTracker refcount keeps inner alive)
        var tmp_router = Router()
        ServeDir("/www", stream_threshold=16384, chunk_size=32768).mount(
            tmp_router, "/tmp_assets"
        )
        var tmp_svc = tmp_router^.into_service()
        var r4 = tmp_svc.call(io, Request.get("/tmp_assets/big.bin"), tok)
        _ = tmp_svc^
        var got4 = r4.take_body().collect(io)
        assert_equal(len(got4), 153600)
        for _ in range(4):
            io.io_yield()

        return True

    var res = sim_run(_entry, seed=9876, strict_fds=True)
    assert_true(res.value)
    assert_equal(res.open_fds, 0)
    assert_true(res.zero_leaks)


def test_static_if_range_rfc9110_validation() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        create_dir(io, "/ir")
        var f = File.create(io, "/ir/data.txt")
        with f^.closing(io) as fh:
            _ = fh.write_all_at(io, Int64(0), "0123456789abcdef".as_bytes())

        var router = Router()
        ServeDir("/ir").mount(router, "/files")
        var svc = router^.into_service()
        var tok = StopToken()

        # Baseline GET to fetch ETag and Last-Modified
        var base = svc.call(io, Request.get("/files/data.txt"), tok)
        assert_equal(base.status, StatusCode.OK)
        var etag = base.header(HeaderId.ETAG).value().copy()
        var last_mod = base.header(HeaderId.LAST_MODIFIED).value().copy()
        assert_equal(
            base.take_body().collect(io), Bytes.from_static("0123456789abcdef")
        )

        # 1. Strong ETag match -> 206 Partial Content
        var r_etag_ok = svc.call(
            io,
            Request.builder()
            .uri("/files/data.txt")
            .header(HeaderId.RANGE, "bytes=0-3")
            .header(HeaderId.IF_RANGE, etag.copy())
            .build(),
            tok,
        )
        assert_equal(r_etag_ok.status, StatusCode.PARTIAL_CONTENT)
        assert_equal(
            r_etag_ok.take_body().collect(io), Bytes.from_static("0123")
        )

        # 2. Weak ETag MUST NOT match If-Range (RFC 9110 §13.1.5) -> 200 OK full body
        var weak_etag = String("W/", String(unsafe_from_utf8=etag.as_span()))
        var r_weak = svc.call(
            io,
            Request.builder()
            .uri("/files/data.txt")
            .header(HeaderId.RANGE, "bytes=0-3")
            .header(HeaderId.IF_RANGE, Bytes.copy_from(weak_etag.as_bytes()))
            .build(),
            tok,
        )
        assert_equal(r_weak.status, StatusCode.OK)
        assert_equal(
            r_weak.take_body().collect(io),
            Bytes.from_static("0123456789abcdef"),
        )

        # 3. Mismatched ETag -> 200 OK full body
        var r_etag_miss = svc.call(
            io,
            Request.builder()
            .uri("/files/data.txt")
            .header(HeaderId.RANGE, "bytes=0-3")
            .header(HeaderId.IF_RANGE, '"mismatch"')
            .build(),
            tok,
        )
        assert_equal(r_etag_miss.status, StatusCode.OK)
        assert_equal(
            r_etag_miss.take_body().collect(io),
            Bytes.from_static("0123456789abcdef"),
        )

        # 4. Exact Last-Modified HTTP-date match -> 206 Partial Content
        var r_date_ok = svc.call(
            io,
            Request.builder()
            .uri("/files/data.txt")
            .header(HeaderId.RANGE, "bytes=4-7")
            .header(HeaderId.IF_RANGE, last_mod.copy())
            .build(),
            tok,
        )
        assert_equal(r_date_ok.status, StatusCode.PARTIAL_CONTENT)
        assert_equal(
            r_date_ok.take_body().collect(io), Bytes.from_static("4567")
        )

        # 5. Stale HTTP-date -> 200 OK full body
        var r_date_stale = svc.call(
            io,
            Request.builder()
            .uri("/files/data.txt")
            .header(HeaderId.RANGE, "bytes=4-7")
            .header(HeaderId.IF_RANGE, "Sun, 06 Nov 1994 08:49:37 GMT")
            .build(),
            tok,
        )
        assert_equal(r_date_stale.status, StatusCode.OK)
        assert_equal(
            r_date_stale.take_body().collect(io),
            Bytes.from_static("0123456789abcdef"),
        )

        return True

    var res = sim_run(_entry, seed=4321, strict_fds=True)
    assert_true(res.value)
    assert_equal(res.open_fds, 0)
    assert_true(res.zero_leaks)


def test_serve_dir_cached_root_and_strict_case_nested() raises:
    """Tests P2-6: cached canonicalized `root` (1 resolve across N requests) & exact `strict_case` without `read_dir`.
    """
    var base, root, _ = _setup_real_fixture()
    try:
        var io = EagerIo()
        var tok = StopToken()
        var svc = ServeDir(root)
        assert_equal(svc.root_resolve_count(), 0)

        for _ in range(10):
            var ok1 = svc.call(io, Request.get("/README.md"), tok)
            assert_equal(ok1.status, StatusCode.OK)
            _ = ok1.take_body().collect(io)

            var ok2 = svc.call(io, Request.get("/sub/hello.txt"), tok)
            assert_equal(ok2.status, StatusCode.OK)
            _ = ok2.take_body().collect(io)

        # Canonicalize ran exactly ONCE across 20 requests!
        assert_equal(svc.root_resolve_count(), 1)

        # Wrong-case file and wrong-case nested directory segment both rejected 404
        assert_equal(
            svc.call(io, Request.get("/readme.md"), tok).status,
            StatusCode.NOT_FOUND,
        )
        assert_equal(
            svc.call(io, Request.get("/SUB/hello.txt"), tok).status,
            StatusCode.NOT_FOUND,
        )
        assert_equal(
            svc.call(io, Request.get("/sub/HELLO.TXT"), tok).status,
            StatusCode.NOT_FOUND,
        )
        # Still 1 root canonicalize!
        assert_equal(svc.root_resolve_count(), 1)
    finally:
        _cleanup_tree(base)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
