"""Unit tests for `Form[T]`, `Multipart`, `MultipartParser`, and `UploadedFile` (`form_multipart.mojo`)."""

from std.collections import List
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import FiberIo, StopToken, sim_run
from perno.bytes import Bytes, BytesMut
from perno.spi import EagerIo
from perno.spi import SimProactor
from perno.service import Service
from perno.spi import File, OpenOptions, create_dir, read_dir, remove_file
from perno_http import (
    Body,
    BodyStream,
    HeaderId,
    Method,
    Request,
    Response,
    StatusCode,
    Uri,
)
from perno_web.error import Rejection, WebErrorCode
from perno_web.extract import RequestParts
from perno_web.form_multipart import (
    FORM_DEFAULT_MAX_BYTES,
    Form,
    FormParams,
    Multipart,
    MultipartConfig,
    MultipartEvent,
    MultipartParser,
    SpoolFile,
    UploadedFile,
    parse_multipart_boundary,
)
from perno_web.response import text_response
from perno_web.router import App


@fieldwise_init
struct LoginForm(Defaultable, Deinitable, Movable):
    var username: String
    var remember: Optional[Bool]
    var roles: List[String]
    var age: Int


def test_form_decoding_caps_and_validation() raises:
    def _login(var form: Form[LoginForm]) -> Response:
        var rem = form.value.remember.or_else(False)
        var out = String(
            form.value.username,
            ":",
            String(form.value.age),
            ":",
            ("1" if rem else "0"),
            ":",
            String(len(form.value.roles)),
        )
        return text_response(out)

    var app = App()
    app.post("/login", _login)
    var svc = app^.into_service()
    var io = EagerIo()
    var tok = StopToken()

    # Valid URL-encoded form with + and %XX UTF-8 and repeated list field
    var req = (
        Request.builder()
        .method("POST")
        .uri("/login")
        .header(
            HeaderId.CONTENT_TYPE,
            "application/x-www-form-urlencoded; charset=utf-8",
        )
        .body(
            "username=alice+bob%21&age=30&remember=true&roles=admin&roles=dev"
        )
        .build()
    )
    var resp = svc.call(io, req^, tok)
    assert_equal(resp.status, StatusCode.OK)
    assert_equal(
        resp.take_body().collect(io), Bytes.from_static("alice bob!:30:1:2")
    )

    # Dynamic FormParams
    var dyn = Form[FormParams].from_bytes("k=a+b&k=c%2Fd".as_bytes())
    assert_equal(len(dyn.value), 2)
    assert_equal(dyn.value.get("k"), Optional(String("a b")))
    assert_equal(len(dyn.value.get_all("k")), 2)
    assert_equal(dyn.value.get_all("k")[1], "c/d")

    # Wrong Content-Type -> 415
    var bad_ct = (
        Request.builder()
        .method("POST")
        .uri("/login")
        .header(HeaderId.CONTENT_TYPE, "application/json")
        .body("username=a&age=1")
        .build()
    )
    assert_equal(
        svc.call(io, bad_ct^, tok).status, StatusCode.UNSUPPORTED_MEDIA_TYPE
    )

    # Pre-checked Content-Length > 2 MiB -> 413
    var too_big = (
        Request.builder()
        .method("POST")
        .uri("/login")
        .header(HeaderId.CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            HeaderId.CONTENT_LENGTH,
            Bytes.copy_from(String(FORM_DEFAULT_MAX_BYTES + 1).as_bytes()),
        )
        .body("username=a&age=1")
        .build()
    )
    assert_equal(
        svc.call(io, too_big^, tok).status, StatusCode.PAYLOAD_TOO_LARGE
    )

    # Invalid %XX -> 400 INVALID_FORM
    var bad_pct = False
    try:
        _ = Form[FormParams].from_bytes("a=%ZZ".as_bytes())
    except err:
        bad_pct = err.code == WebErrorCode.INVALID_FORM
    assert_true(bad_pct)

    # Exceeding max_fields -> 400 INVALID_FORM
    var many = String()
    for i in range(10):
        if i > 0:
            many += "&"
        many += String("k", String(i), "=1")
    var too_many = False
    try:
        _ = Form[FormParams].from_bytes(many.as_bytes(), max_fields=5)
    except err:
        too_many = err.code == WebErrorCode.INVALID_FORM
    assert_true(too_many)


def test_multipart_boundary_rfc2046_validation() raises:
    assert_equal(
        parse_multipart_boundary(
            "multipart/form-data; boundary=----WebKitFormBoundary7MA4".as_bytes()
        ),
        "----WebKitFormBoundary7MA4",
    )
    assert_equal(
        parse_multipart_boundary(
            'multipart/form-data; charset=utf-8; boundary="abc-123"'.as_bytes()
        ),
        "abc-123",
    )

    # Wrong media type -> 415
    var wrong_mt = False
    try:
        _ = parse_multipart_boundary("text/plain; boundary=abc".as_bytes())
    except err:
        wrong_mt = err.status == StatusCode.UNSUPPORTED_MEDIA_TYPE
    assert_true(wrong_mt)

    # > 70 chars, trailing space, invalid char, missing boundary -> 400
    var long_b = String("multipart/form-data; boundary=")
    for _ in range(71):
        long_b += "a"
    for bad_ct in [
        "multipart/form-data",
        "multipart/form-data; boundary=",
        'multipart/form-data; boundary="abc "',
        "multipart/form-data; boundary=bad@char",
        "multipart/form-data; boundary=a; boundary=b",
        long_b,
    ]:
        var failed = False
        try:
            _ = parse_multipart_boundary(bad_ct.as_bytes())
        except err:
            failed = err.code == WebErrorCode.INVALID_MULTIPART
        assert_true(failed)


def _split_chunks(raw: Span[UInt8, _], chunk_size: Int) -> List[Bytes]:
    var out = List[Bytes]()
    var pos = 0
    while pos < len(raw):
        var take = chunk_size if pos + chunk_size <= len(raw) else (
            len(raw) - pos
        )
        out.append(Bytes.copy_from(raw.unsafe_subspan(offset=pos, length=take)))
        pos += take
    return out^


def test_multipart_streaming_arbitrary_splits_and_binary_false_boundary() raises:
    var body_str = String(
        "preamble ignored\r\n"
        "--BOUNDARY_123\r\n"
        'Content-Disposition: form-data; name="title"\r\n'
        "\r\n"
        "hello world\r\n"
        "--BOUNDARY_123\r\n"
        'Content-Disposition: form-data; name="skipped"\r\n'
        "\r\n"
        "this part is skipped without reading\r\n"
        "--BOUNDARY_123\r\n"
        'Content-Disposition: form-data; name="upload"; filename="bin.dat"\r\n'
        "Content-Type: application/octet-stream\r\n"
        "X-Custom: ok\r\n"
        "\r\n"
        "BIN_START\r\n--BOUNDARY_123_NOT_END\r\nBIN_END\r\n"
        "--BOUNDARY_123--\r\n"
        "epilogue ignored"
    )

    var io = EagerIo()
    # Test across chunk sizes 1, 3, 7, 19, 1024 (splitting inside headers, boundaries, CRLFs!)
    for csize in [1, 3, 7, 19, 1024]:
        var chunks = _split_chunks(body_str.as_bytes(), csize)
        var req = (
            Request.builder()
            .method("POST")
            .uri("/upload")
            .header(
                HeaderId.CONTENT_TYPE,
                "multipart/form-data; boundary=BOUNDARY_123",
            )
            .body(Body.stream(BodyStream.from_chunks(chunks^)))
            .build()
        )
        var parts, body = RequestParts.from_request(req^)
        var mp = Multipart.from_request(io, parts, body^)

        # Part 1: title
        var f1_opt = mp.next_field()
        assert_true(Bool(f1_opt))
        var f1 = f1_opt.unsafe_take()
        assert_equal(f1.name(), "title")
        assert_false(Bool(f1.filename()))
        assert_equal(f1.text(), "hello world")

        # Part 2: skipped (move straight to next_field without reading f2!)
        var f2_opt = mp.next_field()
        assert_true(Bool(f2_opt))
        var f2 = f2_opt.unsafe_take()
        assert_equal(f2.name(), "skipped")
        _ = f2^

        # Part 3: binary file with false "\r\n--BOUNDARY_123_NOT_END" inside payload!
        var f3_opt = mp.next_field()
        assert_true(Bool(f3_opt))
        var f3 = f3_opt.unsafe_take()
        assert_equal(f3.name(), "upload")
        assert_equal(f3.filename(), Optional(String("bin.dat")))
        assert_equal(
            f3.content_type(), Optional(String("application/octet-stream"))
        )
        assert_equal(len(f3.headers()), 3)
        var uploaded = f3^.into_uploaded_file()
        assert_equal(
            uploaded.data,
            Bytes.from_static("BIN_START\r\n--BOUNDARY_123_NOT_END\r\nBIN_END"),
        )

        # End of multipart
        assert_false(Bool(mp.next_field()))


def test_multipart_security_caps_and_handler() raises:
    var io = EagerIo()
    var boundary = "B"

    # 1. max_parts exceeded -> 400 INVALID_MULTIPART
    var two_parts = String(
        '--B\r\nContent-Disposition: form-data; name="a"\r\n\r\n1\r\n'
        '--B\r\nContent-Disposition: form-data; name="b"\r\n\r\n2\r\n'
        "--B--\r\n"
    )
    var p_parts = MultipartParser(boundary, MultipartConfig(max_parts=1))
    p_parts.feed(two_parts.as_bytes())
    p_parts.finish_eof()
    var hit_parts_cap = False
    try:
        while True:
            var ev = p_parts.next_event()
            if ev.kind == MultipartEvent.KIND_FINISHED:
                break
    except err:
        hit_parts_cap = err.code == WebErrorCode.INVALID_MULTIPART
    assert_true(hit_parts_cap)

    # 2. max_part_headers exceeded -> 400
    var many_hdrs = String(
        "--B\r\n"
        'Content-Disposition: form-data; name="a"\r\n'
        "X-1: 1\r\n"
        "X-2: 2\r\n"
        "\r\nv\r\n--B--\r\n"
    )
    var p_hdrs = MultipartParser(boundary, MultipartConfig(max_part_headers=2))
    p_hdrs.feed(many_hdrs.as_bytes())
    p_hdrs.finish_eof()
    var hit_hdr_cap = False
    try:
        _ = p_hdrs.next_event()
    except err:
        hit_hdr_cap = err.code == WebErrorCode.INVALID_MULTIPART
    assert_true(hit_hdr_cap)

    # 3. max_part_header_bytes exceeded -> 400
    var p_hbytes = MultipartParser(
        boundary, MultipartConfig(max_part_header_bytes=16)
    )
    p_hbytes.feed(many_hdrs.as_bytes())
    p_hbytes.finish_eof()
    var hit_hbytes_cap = False
    try:
        _ = p_hbytes.next_event()
    except err:
        hit_hbytes_cap = err.code == WebErrorCode.INVALID_MULTIPART
    assert_true(hit_hbytes_cap)

    # 4. max_field_bytes enforced for non-file field (413), exempt for file up to max_body_bytes
    var field_body = String(
        "--B\r\nContent-Disposition: form-data;"
        ' name="f"\r\n\r\n0123456789\r\n--B--\r\n'
    )
    var p_field = MultipartParser(boundary, MultipartConfig(max_field_bytes=5))
    p_field.feed(field_body.as_bytes())
    p_field.finish_eof()
    var hit_field_cap = False
    try:
        while True:
            var ev = p_field.next_event()
            if ev.kind == MultipartEvent.KIND_FINISHED:
                break
    except err:
        hit_field_cap = err.status == StatusCode.PAYLOAD_TOO_LARGE
    assert_true(hit_field_cap)

    var file_body = String(
        '--B\r\nContent-Disposition: form-data; name="f";'
        ' filename="x.bin"\r\n\r\n0123456789\r\n--B--\r\n'
    )
    var p_file = MultipartParser(
        boundary, MultipartConfig(max_body_bytes=1024, max_field_bytes=5)
    )
    p_file.feed(file_body.as_bytes())
    p_file.finish_eof()
    var got_file_bytes = 0
    while True:
        var ev = p_file.next_event()
        if ev.kind == MultipartEvent.KIND_PART_DATA:
            got_file_bytes += len(ev.data)
        elif ev.kind == MultipartEvent.KIND_FINISHED:
            break
    assert_equal(got_file_bytes, 10)

    # 5. Truncated multipart body -> 400 INVALID_MULTIPART
    var trunc = MultipartParser(boundary)
    trunc.feed(
        '--B\r\nContent-Disposition: form-data; name="a"\r\n\r\nhi'.as_bytes()
    )
    trunc.finish_eof()
    var hit_trunc = False
    try:
        while True:
            var ev = trunc.next_event()
            if ev.kind == MultipartEvent.KIND_FINISHED:
                break
    except err:
        hit_trunc = err.code == WebErrorCode.INVALID_MULTIPART
    assert_true(hit_trunc)

    # 6. Full Router handler integration with Multipart extractor
    def _upload_route(var mp_in: Multipart) raises -> Response:
        var mp = mp_in^
        var summary = String()
        while True:
            var f_opt = mp.next_field()
            if not f_opt:
                break
            var f = f_opt.unsafe_take()
            if summary.byte_length() > 0:
                summary += ";"
            var data_txt = f.text()
            summary += String(f.name(), "=", data_txt)
        return text_response(summary)

    var app = App()
    app.post("/upload", _upload_route)
    var svc = app^.into_service()
    var tok = StopToken()
    var req = (
        Request.builder()
        .method("POST")
        .uri("/upload")
        .header(HeaderId.CONTENT_TYPE, "multipart/form-data; boundary=B")
        .body(
            '--B\r\nContent-Disposition: form-data; name="x"\r\n\r\nok\r\n'
            '--B\r\nContent-Disposition: form-data; name="y";'
            ' filename="y.txt"\r\n\r\nyes\r\n--B--\r\n'
        )
        .build()
    )
    var resp = svc.call(io, req^, tok)
    assert_equal(resp.status, StatusCode.OK)
    assert_equal(resp.take_body().collect(io), Bytes.from_static("x=ok;y=yes"))


def test_multipart_disk_spool_sim_proactor_strict_fds() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        create_dir(io, "/spool")
        create_dir(io, "/persisted")

        # 1. Spool file exceeding disk_spool_threshold=16 -> O_EXCL unique file, read_at, read_all, persist_to, cleanup
        var big_payload = BytesMut(capacity=128)
        for i in range(128):
            big_payload.push(UInt8(ord("A") + (i % 26)))
        var payload_bytes = big_payload^.freeze()

        var wire = BytesMut()
        wire.extend(
            "--SP\r\nContent-Disposition: form-data;"
            ' name="small"\r\n\r\nhi\r\n--SP\r\nContent-Disposition: form-data;'
            ' name="big"; filename="data.bin"\r\nContent-Type:'
            " application/octet-stream\r\n\r\n".as_bytes()
        )
        wire.extend(payload_bytes.as_span())
        wire.extend("\r\n--SP--\r\n".as_bytes())

        var req1 = Request(
            Method.POST,
            Uri.parse(Bytes.from_static("/upload")),
            body=Body.full(wire^.freeze()),
        )
        req1.headers.append(
            HeaderId.CONTENT_TYPE, "multipart/form-data; boundary=SP"
        )
        var parts1, body1 = RequestParts.from_request(req1^)
        var cfg1 = MultipartConfig(
            max_body_bytes=4096,
            disk_spool_threshold=16,
            spool_dir=Optional(String("/spool")),
            max_disk_bytes=1024,
            max_open_spool_files=4,
        )
        var mp1 = Multipart.from_request_with_config(io, parts1, body1^, cfg1)
        var files1 = mp1.collect_files()
        assert_equal(len(files1), 2)
        assert_false(files1[0].is_spooled())
        assert_equal(files1[0].data, Bytes.from_static("hi"))
        assert_true(files1[1].is_spooled())
        assert_equal(files1[1].size(), Int64(128))

        # Verify async read_at + read_all
        var slice_buf = List[UInt8](capacity=10)
        slice_buf.resize(10, UInt8(0))
        var n_read = files1[1].read_at(io, UInt64(5), Span(slice_buf))
        assert_equal(n_read, 10)
        assert_equal(
            Span(slice_buf),
            payload_bytes.as_span().unsafe_subspan(offset=5, length=10),
        )
        var full_back = files1[1].read_all(io)
        assert_equal(full_back, payload_bytes)

        # Persist to /persisted/out.bin & verify temp spool dir is empty!
        files1[1].persist_to(io, "/persisted/out.bin")
        var entries_after_persist = read_dir(io, "/spool")
        assert_equal(len(entries_after_persist), 0)
        remove_file(io, "/persisted/out.bin")
        for i in range(len(files1)):
            files1[i].async_cleanup(io)

        # 2. Disk quota breach (max_disk_bytes=64) -> 413 DISK_SPOOL_LIMIT & ZERO leaked spool files/FDs!
        var wire2 = BytesMut()
        wire2.extend(
            '--SP\r\nContent-Disposition: form-data; name="f1";'
            ' filename="1.bin"\r\n\r\n'.as_bytes()
        )
        for _ in range(40):
            wire2.push(UInt8(ord("X")))
        wire2.extend(
            '\r\n--SP\r\nContent-Disposition: form-data; name="f2";'
            ' filename="2.bin"\r\n\r\n'.as_bytes()
        )
        for _ in range(40):
            wire2.push(UInt8(ord("Y")))
        wire2.extend("\r\n--SP--\r\n".as_bytes())

        var req2 = Request(
            Method.POST,
            Uri.parse(Bytes.from_static("/upload")),
            body=Body.full(wire2^.freeze()),
        )
        req2.headers.append(
            HeaderId.CONTENT_TYPE, "multipart/form-data; boundary=SP"
        )
        var parts2, body2 = RequestParts.from_request(req2^)
        var cfg2 = MultipartConfig(
            max_body_bytes=4096,
            disk_spool_threshold=16,
            spool_dir=Optional(String("/spool")),
            max_disk_bytes=64,
            max_open_spool_files=4,
        )
        var mp2 = Multipart.from_request_with_config(io, parts2, body2^, cfg2)
        var quota_hit = False
        var quota_code = WebErrorCode.INTERNAL
        try:
            _ = mp2.collect_files()
        except rej:
            quota_code = rej.code
            quota_hit = True
        assert_true(quota_hit)
        assert_equal(quota_code, WebErrorCode.DISK_SPOOL_LIMIT)
        # Explicit async_cleanup(io) MUST have removed BOTH f1 and partial f2!
        assert_equal(len(read_dir(io, "/spool")), 0)

        # 3. Mid-stream truncation/disconnect error after spooling part 1 -> 0 leaked FDs/files!
        var wire3 = BytesMut()
        wire3.extend(
            '--SP\r\nContent-Disposition: form-data; name="f1";'
            ' filename="1.bin"\r\n\r\n'.as_bytes()
        )
        for _ in range(40):
            wire3.push(UInt8(ord("Z")))
        wire3.extend(
            '\r\n--SP\r\nContent-Disposition: form-data; name="f2";'
            ' filename="2.bin"\r\n\r\ntruncated-without-end'.as_bytes()
        )
        var req3 = Request(
            Method.POST,
            Uri.parse(Bytes.from_static("/upload")),
            body=Body.full(wire3^.freeze()),
        )
        req3.headers.append(
            HeaderId.CONTENT_TYPE, "multipart/form-data; boundary=SP"
        )
        var parts3, body3 = RequestParts.from_request(req3^)
        var mp3 = Multipart.from_request_with_config(io, parts3, body3^, cfg1)
        var trunc_hit = False
        try:
            _ = mp3.collect_files()
        except:
            trunc_hit = True
        assert_true(trunc_hit)
        assert_equal(len(read_dir(io, "/spool")), 0)

        return True

    var res = sim_run(_entry, seed=501, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)


@fieldwise_init
struct _NonDefaultForm(Deinitable, Movable):
    """Non-Defaultable DTO verifying P2-19d `MaybeUninit[T]` Form[T] extraction.
    """

    var title: String
    var count: Int
    var tag: Optional[String]
    var labels: List[String]


def test_p2_non_defaultable_form_and_partial_cleanup() raises:
    """Tests P2-19d: `Form[T]` works on non-`Defaultable` structs and cleans up partial fields on error.
    """
    var ok = Form[_NonDefaultForm].from_bytes(
        "title=hello+world&count=7&labels=a&labels=b".as_bytes()
    )
    assert_equal(ok.value.title, "hello world")
    assert_equal(ok.value.count, 7)
    assert_false(Bool(ok.value.tag))
    assert_equal(len(ok.value.labels), 2)
    assert_equal(ok.value.labels[1], "b")

    # Duplicate key overwrite + optional present
    var ok2 = Form[_NonDefaultForm].from_bytes(
        "title=first&title=second&count=3&tag=v1".as_bytes()
    )
    assert_equal(ok2.value.title, "second")
    assert_equal(ok2.value.tag.value(), "v1")
    assert_equal(len(ok2.value.labels), 0)

    # Error after partial initialization (title initialized, count invalid) -> leak-free!
    var bad = False
    try:
        _ = Form[_NonDefaultForm].from_bytes(
            "title=partial&count=notanint".as_bytes()
        )
    except rej:
        bad = rej.code == WebErrorCode.INVALID_FORM
    assert_true(bad)


def test_p2_spool_file_error_orphan_cleanup_and_persist_to_overwrite() raises:
    """Tests P2-12 & P2-20d: `SpoolFile` cleans up orphaned temp files on handler error/drop and enforces consistent `persist_to` overwrite semantics.
    """

    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        create_dir(io, "/spool_orphan")
        create_dir(io, "/persist_dst")

        var wire = BytesMut()
        wire.extend(
            '--ORPH\r\nContent-Disposition: form-data; name="doc";'
            ' filename="big.bin"\r\n\r\n'.as_bytes()
        )
        for _ in range(96):
            wire.push(UInt8(ord("Q")))
        wire.extend("\r\n--ORPH--\r\n".as_bytes())
        var raw_wire = wire^.freeze()

        var cfg = MultipartConfig(
            disk_spool_threshold=16,
            spool_dir=Optional(String("/spool_orphan")),
            max_disk_bytes=4096,
            max_open_spool_files=4,
        )

        # 1. Handler extracts spooled UploadedFile and raises WITHOUT calling async_cleanup(io)
        def _failing_upload_handler(
            mut io_in: FiberIo[SimProactor],
            body_bytes: Bytes,
            c: MultipartConfig,
        ) raises:
            var req = Request(
                Method.POST,
                Uri.parse(Bytes.from_static("/upload")),
                body=Body.full(body_bytes.copy()),
            )
            req.headers.append(
                HeaderId.CONTENT_TYPE, "multipart/form-data; boundary=ORPH"
            )
            var parts, body = RequestParts.from_request(req^)
            var mp = Multipart.from_request_with_config(io_in, parts, body^, c)
            var files = mp.collect_files()
            assert_equal(len(files), 1)
            assert_true(files[0].is_spooled())
            # Deliberately raise without calling files[0].async_cleanup(io_in)!
            raise Rejection.bad_request("handler aborted after spool")

        var handler_errored = False
        try:
            _failing_upload_handler(io, raw_wire, cfg)
        except:
            handler_errored = True
        assert_true(handler_errored)
        # Orphan temp file MUST be unlinked and FDs closed!
        assert_equal(len(read_dir(io, "/spool_orphan")), 0)

        # 2. Consistent persist_to(..., overwrite=False/True) on BOTH same-FS rename AND dirfd-only copy fallback
        var existing_path = String("/persist_dst/target.bin")
        var f_ex = File.open_async(
            io, existing_path, OpenOptions.write_create().with_mode(0o600)
        )
        _ = f_ex.write_all_at(io, Int64(0), "OLD".as_bytes())
        f_ex^.close(io)

        # 2a. Same-FS rename path: overwrite=False MUST fail (consistent with cross-FS!)
        var req_a = Request(
            Method.POST,
            Uri.parse(Bytes.from_static("/upload")),
            body=Body.full(raw_wire.copy()),
        )
        req_a.headers.append(
            HeaderId.CONTENT_TYPE, "multipart/form-data; boundary=ORPH"
        )
        var pa, ba = RequestParts.from_request(req_a^)
        var mp_a = Multipart.from_request_with_config(io, pa, ba^, cfg)
        var fa = mp_a.collect_files()
        var blocked_same_fs = False
        try:
            fa[0].persist_to(io, existing_path)
        except:
            blocked_same_fs = True
        assert_true(blocked_same_fs)
        # overwrite=True succeeds and replaces destination
        fa[0].persist_to(io, existing_path, overwrite=True)
        assert_equal(len(read_dir(io, "/spool_orphan")), 0)

        # 2b. Dirfd-only fallback (no spool_dir -> forces cross-FS copy path):
        #     overwrite=False MUST fail, overwrite=True MUST succeed!
        var dir_f = File.open_dir(io, "/spool_orphan", no_follow=True)
        var cfg_dirfd = MultipartConfig(
            disk_spool_threshold=16,
            spool_dir=None,
            spool_dirfd=dir_f.fd,
            max_disk_bytes=4096,
            max_open_spool_files=4,
        )
        var req_b = Request(
            Method.POST,
            Uri.parse(Bytes.from_static("/upload")),
            body=Body.full(raw_wire.copy()),
        )
        req_b.headers.append(
            HeaderId.CONTENT_TYPE, "multipart/form-data; boundary=ORPH"
        )
        var pb, bb = RequestParts.from_request(req_b^)
        var mp_b = Multipart.from_request_with_config(io, pb, bb^, cfg_dirfd)
        var fb = mp_b.collect_files()
        var blocked_copy = False
        try:
            fb[0].persist_to(io, existing_path)
        except:
            blocked_copy = True
        assert_true(blocked_copy)
        fb[0].persist_to(io, existing_path, overwrite=True)
        dir_f^.close(io)
        assert_equal(len(read_dir(io, "/spool_orphan")), 0)

        # Clean up target file
        remove_file(io, existing_path)
        return True

    var res = sim_run(_entry, seed=502, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
