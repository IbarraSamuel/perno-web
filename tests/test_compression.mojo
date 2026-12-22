"""Unit & security tests for pure-Mojo DEFLATE/gzip/zlib, `CompressionLayer`, and `DecompressionLayer`."""

from std.collections import List
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import FiberIo, StopToken, sim_run
from perno.bytes import Bytes, BytesMut
from perno.spi import EagerIo
from perno.spi import SimProactor
from perno.service import Service
from perno_http import (
    Body,
    BodyStream,
    HeaderId,
    HeaderMap,
    Method,
    Request,
    Response,
    StatusCode,
)
from perno_compress import (
    BrotliDecoder,
    BrotliEncoder,
    ZstdDecoder,
    ZstdEncoder,
)
from perno_web.compression import (
    Adler32,
    CompressionLayer,
    Crc32,
    DecompressionLayer,
    DecompressionLimits,
    DeflateDecoder,
    DeflateEncoder,
    GzipDecoder,
    GzipEncoder,
    NoCompression,
    ZlibDecoder,
    ZlibEncoder,
    _CompStreamBufPool,
    adler32,
    crc32,
)
from perno_web.metrics import MetricsRegistry
from perno_web.error import WebErrorCode
from perno_web.extract import RawBytes
from perno_web.middleware import (
    BodyLimitLayer,
    LayeredMakeService,
    SecurityHeadersLayer,
)
from perno_web.router import App, Router


def _echo_bytes(var b: RawBytes) -> Bytes:
    return b.bytes.copy()


def _large_json() -> Response:
    var bm = BytesMut(capacity=1024)
    bm.extend('{"items":['.as_bytes())
    for i in range(40):
        if i > 0:
            bm.push(UInt8(ord(",")))
        bm.extend('{"name":"perno-web-item","ok":true}'.as_bytes())
    bm.extend("]}".as_bytes())
    var hdrs = HeaderMap()
    hdrs.append_validated(
        HeaderId.CONTENT_TYPE,
        Bytes(),
        Bytes.from_static("application/json; charset=utf-8"),
    )
    hdrs.append_validated(HeaderId.ETAG, Bytes(), Bytes.from_static('"abc123"'))
    hdrs.append_validated(HeaderId.VARY, Bytes(), Bytes.from_static("Origin"))
    return Response(
        status=StatusCode.OK, headers=hdrs^, body=Body.full(bm^.freeze())
    )


def _small_text() -> StaticString:
    return "hi"


def _png_image() -> Response:
    var data = List[UInt8]()
    data.resize(512, UInt8(0x42))
    var hdrs = HeaderMap()
    hdrs.append_validated(
        HeaderId.CONTENT_TYPE, Bytes(), Bytes.from_static("image/png")
    )
    return Response(
        status=StatusCode.OK,
        headers=hdrs^,
        body=Body.full(Bytes.copy_from(Span(data))),
    )


def _svg_image() -> Response:
    var bm = BytesMut(capacity=512)
    bm.extend('<svg xmlns="http://www.w3.org/2000/svg">'.as_bytes())
    for _ in range(20):
        bm.extend('<rect x="0" y="0" width="10" height="10"/>'.as_bytes())
    bm.extend("</svg>".as_bytes())
    var hdrs = HeaderMap()
    hdrs.append_validated(
        HeaderId.CONTENT_TYPE, Bytes(), Bytes.from_static("image/svg+xml")
    )
    return Response(
        status=StatusCode.OK, headers=hdrs^, body=Body.full(bm^.freeze())
    )


def _pre_encoded() -> Response:
    var data = List[UInt8]()
    data.resize(512, UInt8(0x61))
    var hdrs = HeaderMap()
    hdrs.append_validated(
        HeaderId.CONTENT_TYPE, Bytes(), Bytes.from_static("text/plain")
    )
    hdrs.append_validated(
        HeaderId.CONTENT_ENCODING, Bytes(), Bytes.from_static("br")
    )
    return Response(
        status=StatusCode.OK,
        headers=hdrs^,
        body=Body.full(Bytes.copy_from(Span(data))),
    )


def _stream_resp() -> Response:
    var chunks = List[Bytes]()
    chunks.append(Bytes.from_static("event: msg\ndata: hello\n\n"))
    var hdrs = HeaderMap()
    hdrs.append_validated(
        HeaderId.CONTENT_TYPE, Bytes(), Bytes.from_static("text/event-stream")
    )
    return Response(
        status=StatusCode.OK,
        headers=hdrs^,
        body=Body.stream(BodyStream.from_chunks(chunks^)),
    )


def _no_content() -> StatusCode:
    return StatusCode.NO_CONTENT


def test_crc32_and_adler32_vectors() raises:
    assert_equal(crc32(Bytes().as_span()), UInt32(0))
    assert_equal(crc32("123456789".as_bytes()), UInt32(0xCBF43926))

    # Incremental update across slicing-by-8 boundary
    var long_buf = List[UInt8](capacity=257)
    for i in range(257):
        long_buf.append(UInt8((i * 37 + 13) & 0xFF))
    var full_crc = crc32(Span(long_buf))
    var acc = Crc32()
    acc.update(Span(long_buf).unsafe_subspan(offset=0, length=5))
    acc.update(Span(long_buf).unsafe_subspan(offset=5, length=129))
    acc.update(Span(long_buf).unsafe_subspan(offset=134, length=123))
    assert_equal(acc.finalize(), full_crc)

    # Adler-32 vectors
    assert_equal(adler32(Bytes().as_span()), UInt32(1))
    assert_equal(adler32("Wikipedia".as_bytes()), UInt32(0x11E60398))

    var big_buf = List[UInt8]()
    big_buf.resize(12000, UInt8(0xAB))
    var a1 = adler32(Span(big_buf))
    var a_acc = Adler32()
    a_acc.update(Span(big_buf).unsafe_subspan(offset=0, length=6000))
    a_acc.update(Span(big_buf).unsafe_subspan(offset=6000, length=6000))
    assert_equal(a_acc.finalize(), a1)


def test_rfc1951_known_vectors_and_roundtrips() raises:
    # Empty stored block (BFINAL=1, BTYPE=00, LEN=0, NLEN=0xFFFF)
    var empty_deflate: List[UInt8] = [0x01, 0x00, 0x00, 0xFF, 0xFF]
    var dec0 = DeflateDecoder.decode(Span(empty_deflate))
    assert_equal(len(dec0), 0)

    # RFC 1951 fixed Huffman vector for "Hello"
    # Computed bit-exact: "Hello" = 0x48, 0x65, 0x6c, 0x6c, 0x6f
    # Fixed Huffman BFINAL=1, BTYPE=01 -> 0xF3, 0x48, 0xCD, 0xC9, 0xC9, 0x07, 0x00
    var hello_fixed: List[UInt8] = [0xF3, 0x48, 0xCD, 0xC9, 0xC9, 0x07, 0x00]
    var dec_hello = DeflateDecoder.decode(Span(hello_fixed))
    assert_equal(dec_hello, Bytes.from_static("Hello"))

    # Known gzip vector for "Hello, world!" (produced by standard RFC 1952 gzip)
    var hello_gz: List[UInt8] = [
        0x1F,
        0x8B,
        0x08,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x03,
        0xF3,
        0x48,
        0xCD,
        0xC9,
        0xC9,
        0xD7,
        0x51,
        0x28,
        0xCF,
        0x2F,
        0xCA,
        0x49,
        0x51,
        0x04,
        0x00,
        0xE6,
        0xC6,
        0xE6,
        0xEB,
        0x0D,
        0x00,
        0x00,
        0x00,
    ]
    var dec_gz = GzipDecoder.decode(Span(hello_gz))
    assert_equal(dec_gz, Bytes.from_static("Hello, world!"))

    # Known zlib vector for "Hello, world!"
    var hello_zlib: List[UInt8] = [
        0x78,
        0x9C,
        0xF3,
        0x48,
        0xCD,
        0xC9,
        0xC9,
        0xD7,
        0x51,
        0x28,
        0xCF,
        0x2F,
        0xCA,
        0x49,
        0x51,
        0x04,
        0x00,
        0x20,
        0x5E,
        0x04,
        0x8A,
    ]
    var dec_zlib = ZlibDecoder.decode(Span(hello_zlib))
    assert_equal(dec_zlib, Bytes.from_static("Hello, world!"))

    # Large multi-block roundtrip (> 64 KiB, exercising LZ77 window + dynamic Huffman + overlapping match)
    var large = List[UInt8](capacity=90000)
    var pat = "perno-web-deflate-lz77-pattern-0123456789ABCDEF!".as_bytes()
    for i in range(90000):
        large.append(pat[i % len(pat)])
    var unlim = DecompressionLimits(
        max_compressed_bytes=16 * 1024 * 1024,
        max_decompressed_bytes=16 * 1024 * 1024,
        max_expansion_ratio=0,
        min_ratio_exempt_bytes=4096,
        max_encoding_layers=2,
    )
    var comp_def = DeflateEncoder.encode(Span(large))
    assert_true(len(comp_def) < 2000)
    var decomp_def = DeflateDecoder.decode(comp_def.as_span(), unlim)
    assert_equal(decomp_def.as_span(), Span(large))

    var comp_gz = GzipEncoder.encode(Span(large))
    assert_equal(
        GzipDecoder.decode(comp_gz.as_span(), unlim).as_span(), Span(large)
    )

    var comp_zlib = ZlibEncoder.encode(Span(large))
    assert_equal(
        ZlibDecoder.decode(comp_zlib.as_span(), unlim).as_span(), Span(large)
    )

    # Incompressible pseudo-random payload -> falls back cleanly to stored blocks
    var rand_buf = List[UInt8](capacity=2048)
    var st: UInt32 = 0x12345678
    for _ in range(2048):
        st = st * UInt32(1664525) + UInt32(1013904223)
        rand_buf.append(UInt8((st >> UInt32(24)) & UInt32(0xFF)))
    var comp_rand = GzipEncoder.encode(Span(rand_buf))
    assert_equal(
        GzipDecoder.decode(comp_rand.as_span()).as_span(), Span(rand_buf)
    )


def test_gzip_optional_header_fields_and_corrupt_rejections() raises:
    # Build gzip with FEXTRA + FNAME + FCOMMENT + FHCRC
    var payload = "gzip-header-flags-test".as_bytes()
    var raw_def = DeflateEncoder.encode(payload)
    var gz = BytesMut(capacity=128)
    gz.push(0x1F)
    gz.push(0x8B)
    gz.push(0x08)
    gz.push(0x04 | 0x08 | 0x10 | 0x02)  # FEXTRA | FNAME | FCOMMENT | FHCRC
    for _ in range(6):
        gz.push(0)
    # FEXTRA: XLEN=3, 3 bytes
    gz.push(3)
    gz.push(0)
    gz.push(1)
    gz.push(2)
    gz.push(3)
    # FNAME
    gz.extend("test.txt".as_bytes())
    gz.push(0)
    # FCOMMENT
    gz.extend("comment".as_bytes())
    gz.push(0)
    # FHCRC: low 16 bits of CRC32 of header so far
    var hcrc = crc32(gz.as_span()) & UInt32(0xFFFF)
    gz.push(UInt8(hcrc & UInt32(0xFF)))
    gz.push(UInt8((hcrc >> UInt32(8)) & UInt32(0xFF)))
    gz.extend(raw_def.as_span())
    var sum = crc32(payload)
    gz.push(UInt8(sum & UInt32(0xFF)))
    gz.push(UInt8((sum >> UInt32(8)) & UInt32(0xFF)))
    gz.push(UInt8((sum >> UInt32(16)) & UInt32(0xFF)))
    gz.push(UInt8((sum >> UInt32(24)) & UInt32(0xFF)))
    var n = UInt32(len(payload))
    gz.push(UInt8(n & UInt32(0xFF)))
    gz.push(UInt8((n >> UInt32(8)) & UInt32(0xFF)))
    gz.push(UInt8((n >> UInt32(16)) & UInt32(0xFF)))
    gz.push(UInt8((n >> UInt32(24)) & UInt32(0xFF)))

    var gz_bytes = gz^.freeze()
    assert_equal(GzipDecoder.decode(gz_bytes.as_span()).as_span(), payload)

    # Corrupt CRC byte -> 400 CORRUPT_COMPRESSED_BODY
    var bad_crc = List[UInt8](capacity=len(gz_bytes))
    for i in range(len(gz_bytes)):
        bad_crc.append(gz_bytes[i])
    bad_crc[len(bad_crc) - 6] ^= 0xFF
    var got_corrupt = False
    try:
        _ = GzipDecoder.decode(Span(bad_crc))
    except rej:
        got_corrupt = (
            rej.status == StatusCode.BAD_REQUEST
            and rej.code == WebErrorCode.CORRUPT_COMPRESSED_BODY
        )
    assert_true(got_corrupt)


def test_compression_layer_negotiation_and_skip_rules() raises:
    var r = Router()
    r.get("/json", _large_json)
    r.get("/small", _small_text)
    r.get("/png", _png_image)
    r.get("/svg", _svg_image)
    r.get("/pre", _pre_encoded)
    r.get("/sse", _stream_resp)
    r.get("/204", _no_content)

    var svc = r^.into_service() | CompressionLayer()
    var io = EagerIo()
    var tok = StopToken()

    # 1. Accept-Encoding: gzip -> compresses JSON, sets Content-Encoding, Vary, Content-Length, weakens ETag
    var req1 = (
        Request.builder()
        .uri("/json")
        .header(HeaderId.ACCEPT_ENCODING, "deflate;q=0.5, gzip;q=0.9")
        .build()
    )
    var r1 = svc.call(io, req1^, tok)
    assert_equal(r1.status, StatusCode.OK)
    assert_equal(
        r1.header(HeaderId.CONTENT_ENCODING).value(),
        Bytes.from_static("gzip"),
    )
    assert_equal(
        r1.header(HeaderId.ETAG).value(),
        Bytes.from_static('W/"abc123"'),
    )
    var vary_vals = List[Bytes]()
    r1.headers.get_all_into(HeaderId.VARY, vary_vals)
    assert_equal(len(vary_vals), 2)
    var body1 = r1.take_body().collect(io)
    assert_equal(
        r1.header(HeaderId.CONTENT_LENGTH).value(),
        Bytes.copy_from(String(len(body1)).as_bytes()),
    )
    var dec1 = GzipDecoder.decode(body1.as_span())
    assert_true(len(dec1) > 1000)

    # 2. Accept-Encoding prefers deflate via q-value
    var req2 = (
        Request.builder()
        .uri("/json")
        .header(HeaderId.ACCEPT_ENCODING, "gzip;q=0.4, deflate;q=0.9")
        .build()
    )
    var r2 = svc.call(io, req2^, tok)
    assert_equal(
        r2.header(HeaderId.CONTENT_ENCODING).value(),
        Bytes.from_static("deflate"),
    )
    var body2 = r2.take_body().collect(io)
    assert_equal(ZlibDecoder.decode(body2.as_span()), dec1)

    # 3. gzip;q=0 disables gzip -> falls back to deflate if offered
    var req3 = (
        Request.builder()
        .uri("/json")
        .header(HeaderId.ACCEPT_ENCODING, "gzip;q=0, deflate;q=0.5")
        .build()
    )
    var r3 = svc.call(io, req3^, tok)
    assert_equal(
        r3.header(HeaderId.CONTENT_ENCODING).value(),
        Bytes.from_static("deflate"),
    )

    # 4. Skip rules: < 256 bytes, image/png, pre-encoded, stream, 204
    var req_small = (
        Request.builder()
        .uri("/small")
        .header(HeaderId.ACCEPT_ENCODING, "gzip")
        .build()
    )
    assert_false(
        svc.call(io, req_small^, tok).headers.contains(
            HeaderId.CONTENT_ENCODING
        )
    )

    var req_png = (
        Request.builder()
        .uri("/png")
        .header(HeaderId.ACCEPT_ENCODING, "gzip")
        .build()
    )
    assert_false(
        svc.call(io, req_png^, tok).headers.contains(HeaderId.CONTENT_ENCODING)
    )

    # image/svg+xml IS compressible
    var req_svg = (
        Request.builder()
        .uri("/svg")
        .header(HeaderId.ACCEPT_ENCODING, "gzip")
        .build()
    )
    assert_equal(
        svc.call(io, req_svg^, tok).header(HeaderId.CONTENT_ENCODING).value(),
        Bytes.from_static("gzip"),
    )

    var req_pre = (
        Request.builder()
        .uri("/pre")
        .header(HeaderId.ACCEPT_ENCODING, "gzip")
        .build()
    )
    assert_equal(
        svc.call(io, req_pre^, tok).header(HeaderId.CONTENT_ENCODING).value(),
        Bytes.from_static("br"),
    )

    var req_sse = (
        Request.builder()
        .uri("/sse")
        .header(HeaderId.ACCEPT_ENCODING, "gzip")
        .build()
    )
    var r_sse = svc.call(io, req_sse^, tok)
    assert_true(r_sse.body.is_stream())
    assert_false(r_sse.headers.contains(HeaderId.CONTENT_ENCODING))
    _ = r_sse.take_body().collect(io)

    var req_204 = (
        Request.builder()
        .uri("/204")
        .header(HeaderId.ACCEPT_ENCODING, "gzip")
        .build()
    )
    assert_false(
        svc.call(io, req_204^, tok).headers.contains(HeaderId.CONTENT_ENCODING)
    )


def test_decompression_layer_and_bomb_protection() raises:
    var r = Router()
    r.post("/echo", _echo_bytes)
    var svc = r^.into_service() | DecompressionLayer()
    var io = EagerIo()
    var tok = StopToken()

    # 1. Valid gzip request body -> decompressed, Content-Encoding stripped, Content-Length updated
    var payload = "hello-decompression-layer-payload!".as_bytes()
    var gz_body = GzipEncoder.encode(payload)
    var req1 = (
        Request.builder()
        .method("POST")
        .uri("/echo")
        .header(HeaderId.CONTENT_ENCODING, "gzip")
        .header(
            HeaderId.CONTENT_LENGTH,
            Bytes.copy_from(String(len(gz_body)).as_bytes()),
        )
        .body(Body.full(gz_body^))
        .build()
    )
    var resp1 = svc.call(io, req1^, tok)
    assert_equal(resp1.status, StatusCode.OK)
    assert_equal(resp1.take_body().collect(io).as_span(), payload)

    # 2. Multi-layer encoding (deflate, gzip -> outer gzip then inner deflate)
    var zl = ZlibEncoder.encode(payload)
    var gz_zl = GzipEncoder.encode(zl.as_span())
    var req_multi = (
        Request.builder()
        .method("POST")
        .uri("/echo")
        .header(HeaderId.CONTENT_ENCODING, "deflate, gzip")
        .body(Body.full(gz_zl^))
        .build()
    )
    var resp_multi = svc.call(io, req_multi^, tok)
    assert_equal(resp_multi.status, StatusCode.OK)
    assert_equal(resp_multi.take_body().collect(io).as_span(), payload)

    # 3. > max_encoding_layers (3 layers) -> 415 Unsupported Media Type
    var req_3 = (
        Request.builder()
        .method("POST")
        .uri("/echo")
        .header(HeaderId.CONTENT_ENCODING, "gzip, deflate, gzip")
        .body("x")
        .build()
    )
    assert_equal(
        svc.call(io, req_3^, tok).status, StatusCode.UNSUPPORTED_MEDIA_TYPE
    )

    # 4. Unknown encoding -> 415
    var req_unk = (
        Request.builder()
        .method("POST")
        .uri("/echo")
        .header(HeaderId.CONTENT_ENCODING, "lz4-unknown")
        .body("x")
        .build()
    )
    assert_equal(
        svc.call(io, req_unk^, tok).status, StatusCode.UNSUPPORTED_MEDIA_TYPE
    )

    # 5. >100x zero-filled bomb payload aborted early in RAM -> 413 DECOMPRESSION_LIMIT
    var zeros = List[UInt8]()
    zeros.resize(512 * 1024, UInt8(0))
    var bomb = GzipEncoder.encode(Span(zeros))
    assert_true(len(bomb) < 4096)  # >128x compression ratio!
    var req_bomb = (
        Request.builder()
        .method("POST")
        .uri("/echo")
        .header(HeaderId.CONTENT_ENCODING, "gzip")
        .body(Body.full(bomb^))
        .build()
    )
    var resp_bomb = svc.call(io, req_bomb^, tok)
    assert_equal(resp_bomb.status, StatusCode.PAYLOAD_TOO_LARGE)
    var err_body = resp_bomb.take_body().collect(io)
    assert_true(
        Bool(
            String(unsafe_from_utf8=err_body.as_span()).find(
                "decompression_limit"
            )
        )
    )

    # 6. Corrupt gzip body -> 400 Bad Request
    var req_bad = (
        Request.builder()
        .method("POST")
        .uri("/echo")
        .header(HeaderId.CONTENT_ENCODING, "gzip")
        .body("not-valid-gzip-bytes-at-all")
        .build()
    )
    assert_equal(svc.call(io, req_bad^, tok).status, StatusCode.BAD_REQUEST)


def test_compression_and_decompression_sim_proactor() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var app = App()
        app.post("/echo", _echo_bytes)
        var stack = DecompressionLayer() | CompressionLayer(
            min_compress_bytes=64
        )
        var mk = LayeredMakeService(app^.into_make_service(), stack^)
        var svc = mk.make_service(0)

        var raw = List[UInt8](capacity=512)
        for i in range(512):
            raw.append(UInt8(ord("A") + (i % 16)))
        var gz_in = GzipEncoder.encode(Span(raw))
        var req = (
            Request.builder()
            .method("POST")
            .uri("/echo")
            .header(HeaderId.CONTENT_ENCODING, "gzip")
            .header(HeaderId.ACCEPT_ENCODING, "deflate")
            .body(Body.full(gz_in^))
            .build()
        )
        var resp = svc.call(io, req^, StopToken())
        assert_equal(resp.status, StatusCode.OK)
        assert_equal(
            resp.header(HeaderId.CONTENT_ENCODING).value(),
            Bytes.from_static("deflate"),
        )
        var body = resp.take_body().collect(io)
        assert_equal(ZlibDecoder.decode(body.as_span()).as_span(), Span(raw))
        return True

    var res = sim_run(_entry, seed=42, strict_fds=True)
    assert_true(res.value)


def test_compression_vary_on_uncompressed_and_pooled_state_reuse() raises:
    var r = Router()
    r.get("/json", _large_json)
    r.get("/png", _png_image)
    var svc = r^.into_service() | CompressionLayer()
    var io = EagerIo()
    var tok = StopToken()

    # 1. No Accept-Encoding on compressible /json -> NOT compressed, MUST still emit Vary: Accept-Encoding (RFC 9110 §12.5.5)
    var r_plain = svc.call(io, Request.get("/json"), tok)
    assert_equal(r_plain.status, StatusCode.OK)
    assert_false(r_plain.headers.contains(HeaderId.CONTENT_ENCODING))
    var vary_plain = List[Bytes]()
    r_plain.headers.get_all_into(HeaderId.VARY, vary_plain)
    var has_ae = False
    for i in range(len(vary_plain)):
        if vary_plain[i] == Bytes.from_static("Accept-Encoding"):
            has_ae = True
    assert_true(has_ae)

    # 2. HEAD /json -> preserves Content-Length AND emits Vary: Accept-Encoding
    var r_head = svc.call(
        io, Request.builder().method("HEAD").uri("/json").build(), tok
    )
    assert_equal(r_head.status, StatusCode.OK)
    assert_true(r_head.headers.contains(HeaderId.CONTENT_LENGTH))
    var vary_head = List[Bytes]()
    r_head.headers.get_all_into(HeaderId.VARY, vary_head)
    var head_has_ae = False
    for i in range(len(vary_head)):
        if vary_head[i] == Bytes.from_static("Accept-Encoding"):
            head_has_ae = True
    assert_true(head_has_ae)

    # 3. Incompressible /png with no Accept-Encoding -> NO Vary: Accept-Encoding
    var r_png = svc.call(io, Request.get("/png"), tok)
    assert_false(r_png.headers.contains(HeaderId.VARY))

    # 4. Repeated compressions reuse pooled _DeflateEncoderState cleanly across gzip & deflate
    for i in range(20):
        var enc: StaticString = "gzip" if (i & 1) == 0 else "deflate"
        var req = (
            Request.builder()
            .uri("/json")
            .header(HeaderId.ACCEPT_ENCODING, enc)
            .build()
        )
        var resp = svc.call(io, req^, tok)
        assert_equal(resp.status, StatusCode.OK)
        var body = resp.take_body().collect(io)
        if (i & 1) == 0:
            assert_true(len(GzipDecoder.decode(body.as_span())) > 1000)
        else:
            assert_true(len(ZlibDecoder.decode(body.as_span())) > 1000)


def test_decompression_enforces_outer_body_limit_before_decompress() raises:
    var r = Router()
    r.post("/echo", _echo_bytes)
    var svc = r^.into_service() | DecompressionLayer() | BodyLimitLayer(64)
    var io = EagerIo()
    var tok = StopToken()

    # 128-byte payload compresses to < 50 bytes, but exceeds outer BodyLimitLayer(64) when decompressed -> 413!
    var raw_128 = List[UInt8](capacity=128)
    for _ in range(128):
        raw_128.append(UInt8(ord("A")))
    var gz_128 = GzipEncoder.encode(Span(raw_128))
    assert_true(len(gz_128) < 64)
    var req_big = (
        Request.builder()
        .method("POST")
        .uri("/echo")
        .header(HeaderId.CONTENT_ENCODING, "gzip")
        .body(Body.full(gz_128^))
        .build()
    )
    assert_equal(
        svc.call(io, req_big^, tok).status, StatusCode.PAYLOAD_TOO_LARGE
    )

    # 32-byte payload fits within BodyLimitLayer(64) -> 200 OK
    var raw_32 = "0123456789abcdef0123456789abcdef".as_bytes()
    var gz_32 = GzipEncoder.encode(raw_32)
    var req_ok = (
        Request.builder()
        .method("POST")
        .uri("/echo")
        .header(HeaderId.CONTENT_ENCODING, "gzip")
        .body(Body.full(gz_32^))
        .build()
    )
    var resp_ok = svc.call(io, req_ok^, tok)
    assert_equal(resp_ok.status, StatusCode.OK)
    assert_equal(resp_ok.take_body().collect(io).as_span(), raw_32)


def test_v02_zstd_brotli_breach_optout_and_streaming() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var metrics = MetricsRegistry()

        def _h_notransform() -> Response:
            var resp = _large_json()
            resp.headers.append_validated(
                HeaderId.CACHE_CONTROL,
                Bytes(),
                Bytes.from_static("private, no-transform"),
            )
            return resp^

        def _h_nocomp_ext() -> Response:
            var resp = _large_json()
            _ = resp.extensions.insert(NoCompression())
            return resp^

        def _h_stream() -> Response:
            var chunks = List[Bytes]()
            var c1 = BytesMut(capacity=512)
            for _ in range(16):
                c1.extend("streaming-perno-compress-payload-".as_bytes())
            chunks.append(c1^.freeze())
            chunks.append(
                Bytes.from_static("final-chunk-for-streaming-zstd-br!")
            )
            var hdrs = HeaderMap()
            hdrs.append_validated(
                HeaderId.CONTENT_TYPE,
                Bytes(),
                Bytes.from_static("text/plain; charset=utf-8"),
            )
            return Response(
                status=StatusCode.OK,
                headers=hdrs^,
                body=Body.stream(BodyStream.from_chunks(chunks^)),
            )

        var r = Router()
        r.get("/json", _large_json)
        r.get("/no-transform", _h_notransform)
        r.get("/no-comp-ext", _h_nocomp_ext)
        r.get("/stream", _h_stream)
        r.post("/echo", _echo_bytes)

        var app = App(r^)
        var comp_layer = CompressionLayer(
            min_compress_bytes=64, metrics=Optional(metrics.copy())
        )
        var decomp_layer = DecompressionLayer(
            max_compressed_bytes=4096,
            max_decompressed_bytes=2048,
            max_expansion_ratio=20,
            min_ratio_exempt_bytes=64,
            metrics=Optional(metrics.copy()),
        )
        var svc = comp_layer^.layer(decomp_layer^.layer(app^.into_service()))
        var tok = StopToken()

        # 1. zstd negotiation & decode round-trip
        var req_z = (
            Request.builder()
            .uri("/json")
            .header(HeaderId.ACCEPT_ENCODING, "zstd, br, gzip")
            .build()
        )
        var resp_z = svc.call(io, req_z^, tok)
        assert_equal(resp_z.status, StatusCode.OK)
        assert_equal(
            String(
                unsafe_from_utf8=resp_z.headers.get_span(
                    HeaderId.CONTENT_ENCODING
                ).value()
            ),
            "zstd",
        )
        var z_body = resp_z.take_body().collect(io)
        var z_dec = ZstdDecoder.decode(z_body.as_span())
        assert_true('{"items":[' in String(unsafe_from_utf8=z_dec.as_span()))

        # 2. brotli (br) negotiation & decode round-trip
        var req_b = (
            Request.builder()
            .uri("/json")
            .header(HeaderId.ACCEPT_ENCODING, "br, gzip")
            .build()
        )
        var resp_b = svc.call(io, req_b^, tok)
        assert_equal(resp_b.status, StatusCode.OK)
        assert_equal(
            String(
                unsafe_from_utf8=resp_b.headers.get_span(
                    HeaderId.CONTENT_ENCODING
                ).value()
            ),
            "br",
        )
        var b_body = resp_b.take_body().collect(io)
        var b_dec = BrotliDecoder.decode(b_body.as_span())
        assert_true('{"items":[' in String(unsafe_from_utf8=b_dec.as_span()))

        # 3. BREACH opt-out: Cache-Control: no-transform & NoCompression extension MUST skip compression!
        var req_nt = (
            Request.builder()
            .uri("/no-transform")
            .header(HeaderId.ACCEPT_ENCODING, "zstd, br, gzip")
            .build()
        )
        var resp_nt = svc.call(io, req_nt^, tok)
        assert_false(Bool(resp_nt.headers.get_span(HeaderId.CONTENT_ENCODING)))
        resp_nt.take_body().abort()

        var req_nc = (
            Request.builder()
            .uri("/no-comp-ext")
            .header(HeaderId.ACCEPT_ENCODING, "zstd, br, gzip")
            .build()
        )
        var resp_nc = svc.call(io, req_nc^, tok)
        assert_false(Bool(resp_nc.headers.get_span(HeaderId.CONTENT_ENCODING)))
        resp_nc.take_body().abort()

        # 4. Streaming Body.Stream compression with zstd & br
        var req_sz = (
            Request.builder()
            .uri("/stream")
            .header(HeaderId.ACCEPT_ENCODING, "zstd")
            .build()
        )
        var resp_sz = svc.call(io, req_sz^, tok)
        assert_equal(
            String(
                unsafe_from_utf8=resp_sz.headers.get_span(
                    HeaderId.CONTENT_ENCODING
                ).value()
            ),
            "zstd",
        )
        var sz_dec = ZstdDecoder.decode(
            resp_sz.take_body().collect(io).as_span()
        )
        assert_true(
            "final-chunk-for-streaming-zstd-br!"
            in String(unsafe_from_utf8=sz_dec.as_span())
        )

        var req_sb = (
            Request.builder()
            .uri("/stream")
            .header(HeaderId.ACCEPT_ENCODING, "br")
            .build()
        )
        var resp_sb = svc.call(io, req_sb^, tok)
        assert_equal(
            String(
                unsafe_from_utf8=resp_sb.headers.get_span(
                    HeaderId.CONTENT_ENCODING
                ).value()
            ),
            "br",
        )
        var sb_dec = BrotliDecoder.decode(
            resp_sb.take_body().collect(io).as_span()
        )
        assert_true(
            "final-chunk-for-streaming-zstd-br!"
            in String(unsafe_from_utf8=sb_dec.as_span())
        )

        # 5. zstd & br decompression bomb protection (413 + metrics bomb counter)
        var bomb_raw = List[UInt8](capacity=8192)
        bomb_raw.resize(8192, UInt8(0x41))
        var z_bomb = ZstdEncoder.encode(Span(bomb_raw))
        var req_zb = (
            Request.builder()
            .method("POST")
            .uri("/echo")
            .header(HeaderId.CONTENT_ENCODING, "zstd")
            .body(Body.full(z_bomb^))
            .build()
        )
        var resp_zb = svc.call(io, req_zb^, tok)
        assert_equal(resp_zb.status, StatusCode.PAYLOAD_TOO_LARGE)
        resp_zb.take_body().abort()

        var b_bomb = BrotliEncoder.encode(Span(bomb_raw))
        var req_bb = (
            Request.builder()
            .method("POST")
            .uri("/echo")
            .header(HeaderId.CONTENT_ENCODING, "br")
            .body(Body.full(b_bomb^))
            .build()
        )
        var resp_bb = svc.call(io, req_bb^, tok)
        assert_equal(resp_bb.status, StatusCode.PAYLOAD_TOO_LARGE)
        resp_bb.take_body().abort()

        var snap = metrics.snapshot()
        assert_true(snap.responses_compressed >= UInt64(4))
        assert_true(snap.decompression_bombs_blocked >= UInt64(2))

        svc.on_shard_shutdown(io)
        return True

    var res = sim_run(_entry, seed=503, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)


def test_p3_head_fallback_after_compression_layer() raises:
    """Regression for P3-4: `HEAD -> GET` preserves compressed `Content-Encoding`, `Content-Length`, `ETag`, and `Vary` matching `GET` while sending an empty body.
    """
    var r = Router()
    r.get("/json", _large_json)
    r.get("/small", _small_text)

    # Outer CompressionLayer with intermediate middleware between it and Router
    var svc = r^.into_service() | SecurityHeadersLayer() | CompressionLayer()
    var io = EagerIo()
    var tok = StopToken()

    # 1. HEAD vs GET parity across gzip, deflate, zstd, br
    var encs: List[StaticString] = ["gzip", "deflate", "zstd", "br"]
    for enc_name in encs:
        var get_req = (
            Request.builder()
            .method(Method.GET)
            .uri("/json")
            .header(HeaderId.ACCEPT_ENCODING, enc_name)
            .build()
        )
        var get_resp = svc.call(io, get_req^, tok)
        assert_equal(get_resp.status, StatusCode.OK)
        var get_ce = get_resp.header(HeaderId.CONTENT_ENCODING).value().copy()
        var get_cl = get_resp.header(HeaderId.CONTENT_LENGTH).value().copy()
        var get_etag = get_resp.header(HeaderId.ETAG).value().copy()
        var get_body = get_resp.take_body().collect(io)
        assert_equal(get_cl, Bytes.copy_from(String(len(get_body)).as_bytes()))

        var head_req = (
            Request.builder()
            .method(Method.HEAD)
            .uri("/json")
            .header(HeaderId.ACCEPT_ENCODING, enc_name)
            .build()
        )
        var head_resp = svc.call(io, head_req^, tok)
        assert_equal(head_resp.status, StatusCode.OK)
        assert_true(
            head_resp.body.is_empty(), "HEAD response body must be empty"
        )
        assert_equal(
            head_resp.header(HeaderId.CONTENT_ENCODING).value(),
            get_ce,
        )
        assert_equal(
            head_resp.header(HeaderId.CONTENT_LENGTH).value(),
            get_cl,
        )
        assert_equal(
            head_resp.header(HeaderId.ETAG).value(),
            get_etag,
        )
        assert_equal(get_etag, Bytes.from_static('W/"abc123"'))

        var vary_vals = List[Bytes]()
        head_resp.headers.get_all_into(HeaderId.VARY, vary_vals)
        var has_ae = False
        for i in range(len(vary_vals)):
            if vary_vals[i] == Bytes.from_static("Accept-Encoding"):
                has_ae = True
        assert_true(has_ae)

    # 2. HEAD without Accept-Encoding -> uncompressed Content-Length + Vary: Accept-Encoding + empty body
    var get_plain = svc.call(io, Request.get("/json"), tok)
    var plain_len = len(get_plain.take_body().collect(io))
    var head_plain = svc.call(
        io, Request.builder().method(Method.HEAD).uri("/json").build(), tok
    )
    assert_equal(head_plain.status, StatusCode.OK)
    assert_true(head_plain.body.is_empty())
    assert_false(head_plain.headers.contains(HeaderId.CONTENT_ENCODING))
    assert_equal(
        head_plain.header(HeaderId.CONTENT_LENGTH).value(),
        Bytes.copy_from(String(plain_len).as_bytes()),
    )

    # 3. HEAD on below-threshold /small -> uncompressed Content-Length=2, no Content-Encoding, empty body
    var head_small = svc.call(
        io,
        Request.builder()
        .method(Method.HEAD)
        .uri("/small")
        .header(HeaderId.ACCEPT_ENCODING, "gzip")
        .build(),
        tok,
    )
    assert_equal(head_small.status, StatusCode.OK)
    assert_true(head_small.body.is_empty())
    assert_false(head_small.headers.contains(HeaderId.CONTENT_ENCODING))
    assert_equal(
        head_small.header(HeaderId.CONTENT_LENGTH).value(),
        Bytes.from_static("2"),
    )

    # 4. Route-scoped Router.layer(CompressionLayer()) also preserves HEAD parity
    var r_scoped = Router()
    r_scoped.get("/json", _large_json)
    r_scoped.layer(CompressionLayer())
    var scoped_svc = r_scoped^.into_service()
    var s_get = scoped_svc.call(
        io,
        Request.builder()
        .method(Method.GET)
        .uri("/json")
        .header(HeaderId.ACCEPT_ENCODING, "gzip")
        .build(),
        tok,
    )
    var s_get_cl = s_get.header(HeaderId.CONTENT_LENGTH).value().copy()
    _ = s_get.take_body().collect(io)
    var s_head = scoped_svc.call(
        io,
        Request.builder()
        .method(Method.HEAD)
        .uri("/json")
        .header(HeaderId.ACCEPT_ENCODING, "gzip")
        .build(),
        tok,
    )
    assert_true(s_head.body.is_empty())
    assert_equal(
        s_head.header(HeaderId.CONTENT_ENCODING).value(),
        Bytes.from_static("gzip"),
    )
    assert_equal(s_head.header(HeaderId.CONTENT_LENGTH).value(), s_get_cl)

    # 5. HEAD on streaming GET route under SimProactor -> Content-Encoding + empty body + zero leaks
    def _stream_entry(mut sio: FiberIo[SimProactor]) raises -> Bool:
        def _h_text_stream() -> Response:
            var chunks = List[Bytes]()
            var c1 = BytesMut(capacity=512)
            for _ in range(16):
                c1.extend("head-streaming-compression-check-".as_bytes())
            chunks.append(c1^.freeze())
            var hdrs = HeaderMap()
            hdrs.append_validated(
                HeaderId.CONTENT_TYPE,
                Bytes(),
                Bytes.from_static("text/plain; charset=utf-8"),
            )
            return Response(
                status=StatusCode.OK,
                headers=hdrs^,
                body=Body.stream(BodyStream.from_chunks(chunks^)),
            )

        var rs = Router()
        rs.get("/stream", _h_text_stream)
        var ssvc = rs^.into_service() | CompressionLayer(min_compress_bytes=64)
        var sreq = (
            Request.builder()
            .method(Method.HEAD)
            .uri("/stream")
            .header(HeaderId.ACCEPT_ENCODING, "zstd")
            .build()
        )
        var sresp = ssvc.call(sio, sreq^, StopToken())
        assert_equal(sresp.status, StatusCode.OK)
        assert_true(sresp.body.is_empty())
        assert_equal(
            sresp.header(HeaderId.CONTENT_ENCODING).value(),
            Bytes.from_static("zstd"),
        )
        assert_false(sresp.headers.contains(HeaderId.CONTENT_LENGTH))
        ssvc.on_shard_shutdown(sio)
        return True

    var sim_res = sim_run(_stream_entry, seed=504, strict_fds=True)
    assert_true(sim_res.value)
    assert_true(sim_res.zero_leaks)


def test_p3_compress_stream_buf_pool_reuse() raises:
    """Tests P3-4: shard-local `_CompStreamBufPool` reuses 16 KiB slabs across chunks and streams without unbounded retention.
    """
    # 1. Direct unit test: acquire -> split_to/freeze -> release -> reclaim reuse
    var pool = _CompStreamBufPool(
        slab_size=16384, max_slabs=4, max_retained_bytes=32768
    )
    var b1 = pool.acquire()
    assert_equal(pool.alloc_count, UInt64(1))
    assert_equal(pool.reuse_count, UInt64(0))
    assert_true(b1.capacity() >= 16384)
    b1.extend("hello-pooled-compression-chunk".as_bytes())
    var frozen = b1.split_to(len(b1)).freeze()
    # Release while consumer still holds `frozen`, then consumer drops `frozen`
    pool.release(b1^)
    assert_equal(pool.pooled_len(), 1)
    _ = frozen^

    # Next acquire MUST reclaim the exact same slab (no new allocation)
    var b2 = pool.acquire()
    assert_equal(pool.alloc_count, UInt64(1))
    assert_equal(pool.reuse_count, UInt64(1))
    assert_true(b2.spare_capacity() >= 16384)

    # Oversized slab (> max_retained_bytes) is dropped instead of retained
    b2.reserve(40000)
    assert_true(b2.capacity() > 32768)
    pool.release(b2^)
    assert_equal(pool.pooled_len(), 0)

    # 2. Multi-stream CompressionService under SimProactor reuses pooled 16 KiB slabs
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        def _h_multi_chunk_stream() -> Response:
            var chunks = List[Bytes]()
            for _ in range(12):
                var bm = BytesMut(capacity=2048)
                for _ in range(64):
                    bm.extend(
                        "streaming-pooled-16k-slab-reuse-payload!".as_bytes()
                    )
                chunks.append(bm^.freeze())
            var hdrs = HeaderMap()
            hdrs.append_validated(
                HeaderId.CONTENT_TYPE,
                Bytes(),
                Bytes.from_static("text/plain; charset=utf-8"),
            )
            return Response(
                status=StatusCode.OK,
                headers=hdrs^,
                body=Body.stream(BodyStream.from_chunks(chunks^)),
            )

        var r = Router()
        r.get("/stream", _h_multi_chunk_stream)
        var svc = r^.into_service() | CompressionLayer(min_compress_bytes=64)
        var tok = StopToken()

        for _ in range(10):
            var req = (
                Request.builder()
                .uri("/stream")
                .header(HeaderId.ACCEPT_ENCODING, "gzip")
                .build()
            )
            var resp = svc.call(io, req^, tok)
            assert_equal(resp.status, StatusCode.OK)
            assert_equal(
                resp.header(HeaderId.CONTENT_ENCODING).value(),
                Bytes.from_static("gzip"),
            )
            var body = resp.take_body().collect(io)
            var dec = GzipDecoder.decode(body.as_span())
            assert_equal(len(dec), 12 * 64 * 40)
            _ = dec^
            _ = body^
            _ = resp^

        var p = svc._buf_pool.as_mut_ptr()
        assert_true(
            p[].alloc_count <= UInt64(2),
            (
                "streaming pool should stabilize at <= 2 16 KiB slabs across 10"
                " sequential streams"
            ),
        )
        assert_true(
            p[].reuse_count >= UInt64(8),
            "streaming pool must reuse slabs across steady-state streams",
        )
        assert_true(p[].pooled_len() >= 1)

        svc.on_shard_shutdown(io)
        return True

    var res = sim_run(_entry, seed=505, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
