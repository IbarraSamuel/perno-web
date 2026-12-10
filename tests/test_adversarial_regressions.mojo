"""Regression tests for security-cap and protocol edge-case bugs found during adversarial probing."""

from std.collections import List
from std.os import remove, rmdir
from std.testing import TestSuite, assert_equal, assert_true

from perno import StopToken
from perno.bytes import Bytes
from perno.spi import EagerIo, File, OpenOptions, create_dir, random_u64
from perno.service import Service
from perno_http import (
    Body,
    BodyChannel,
    BodyStream,
    HeaderId,
    Request,
    Response,
    StatusCode,
)
from perno_web import (
    App,
    BodyLimitLayer,
    Json,
    Multipart,
    ServeDir,
)
from perno_web.response import text_response


@fieldwise_init
struct _SimpleJson(Defaultable, Deinitable, Movable):
    var ok: Bool


def _mp_sink(var mp_in: Multipart) raises -> Response:
    var mp = mp_in^
    var total = 0
    while True:
        var f_opt = mp.next_field()
        if not f_opt:
            break
        var f = f_opt.unsafe_take()
        total += len(f.bytes())
    return text_response(String(total))


def _json_sink(var j: Json[_SimpleJson]) -> Response:
    return text_response("ok")


def test_body_limit_layer_enforced_on_streaming_multipart() raises:
    """`BodyLimitLayer` must bound streaming `Multipart` bodies even without `Content-Length`.
    """
    var app = App()
    app.post("/mp", _mp_sink)
    var svc = app^.into_service() | BodyLimitLayer(50)
    var io = EagerIo()
    var tok = StopToken()

    var mp_payload = (
        '--b\r\nContent-Disposition: form-data; name="f"\r\n\r\n'
        "01234567890123456789012345678901234567890123456789"
        "\r\n--b--\r\n"
    )
    var chunks = List[Bytes]()
    chunks.append(Bytes.copy_from(mp_payload.as_bytes()))
    var req = (
        Request.builder()
        .method("POST")
        .uri("/mp")
        .header(HeaderId.CONTENT_TYPE, "multipart/form-data; boundary=b")
        .body(Body.stream(BodyStream.from_chunks(chunks^)))
        .build()
    )
    var resp = svc.call(io, req^, tok)
    assert_equal(resp.status, StatusCode.PAYLOAD_TOO_LARGE)


def test_overflowing_content_length_pre_rejected_without_reading_body() raises:
    """Overflowing `Content-Length` (> Int64.max) must be pre-rejected before reading `Body`.
    """
    var app = App()
    app.post("/j", _json_sink)
    var svc = app^.into_service()
    var io = EagerIo()
    var tok = StopToken()

    var tx, stream_body = BodyChannel.create(capacity=4)
    _ = tx.try_send_data(Bytes.from_static('{"ok":true}'))
    var req = (
        Request.builder()
        .method("POST")
        .uri("/j")
        .header(HeaderId.CONTENT_TYPE, "application/json")
        .header(HeaderId.CONTENT_LENGTH, "99999999999999999999999999999")
        .body(stream_body^)
        .build()
    )
    var resp = svc.call(io, req^, tok)
    var aborted = tx.is_closed() and tx.peer_stop_token().stop_requested()
    tx.close()
    assert_true(
        resp.status == StatusCode.PAYLOAD_TOO_LARGE
        or resp.status == StatusCode.BAD_REQUEST
    )
    assert_true(aborted)


def test_if_none_match_non_wildcard_star_prefix_does_not_match() raises:
    """`If-None-Match: *extra` is not `*` and must not return `304 Not Modified`.
    """
    var io = EagerIo()
    var base = String("/tmp/pw_reg_inm_", String(random_u64()))
    create_dir(io, base)
    try:
        var f = File.open(io, base + "/ten.txt", OpenOptions.write_create())
        with f^.closing(io) as fh:
            _ = fh.write_all_at(io, Int64(0), "0123456789".as_bytes())

        var svc = ServeDir(base)
        var req = (
            Request.builder()
            .uri("/ten.txt")
            .header(HeaderId.IF_NONE_MATCH, "*extra")
            .build()
        )
        var resp = svc.call(io, req^, StopToken())
        assert_equal(resp.status, StatusCode.OK)
        _ = resp.take_body().collect(io)
    finally:
        try:
            remove(base + "/ten.txt")
            rmdir(base)
        except:
            pass


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
