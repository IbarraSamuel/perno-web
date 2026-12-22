"""Unit tests for `FromRequestParts`/`FromRequest` extractors, `State`/`ShardState`, and pure-Mojo RFC 8259 JSON."""

from std.collections import Array, Dict, List
from std.memory import bitcast
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno.bytes import Bytes, BytesMut
from perno import StopToken
from perno.spi import Send
from perno import SockAddr
from perno.spi import EagerIo
from perno.service import Service
from perno_http import (
    ArcConnectionInfo,
    Body,
    BodyStream,
    HeaderId,
    HttpError,
    HttpErrorCode,
    Method,
    Request,
    Response,
    StatusCode,
    Uri,
)
from perno_web.error import IntoResponse, Rejection, WebError, WebErrorCode
from perno_web.extract import (
    ConnInfo,
    Extension,
    Headers,
    Path,
    Query,
    QueryParams,
    RawBytes,
    ShardState,
    State,
    Text,
    WebLimitsConfig,
    percent_decode_span,
)
from perno_web.form_multipart import Form
from perno_web.json import (
    JSON_DEFAULT_MAX_BYTES,
    JSON_DEFAULT_MAX_DEPTH,
    Json,
    JsonCodec,
    JsonReader,
    JsonWriter,
)
from perno_web.router import App, Router
from perno_web.scratch import ResponseScratchPool


@fieldwise_init
struct SharedCfg(Copyable, Deinitable, Movable, Send):
    var app_name: StaticString


struct LocalCounter(Deinitable, Movable):
    var shard_id: Int
    var hits: Int

    def __init__(out self, shard_id: Int):
        self.shard_id = shard_id
        self.hits = 0


@fieldwise_init
struct SearchQuery(Defaultable, Deinitable, Movable):
    var q: String
    var page: Optional[Int]
    var active: Optional[Bool]


@fieldwise_init
struct UserPath(Defaultable, Deinitable, Movable):
    var org: String
    var id: Int


@fieldwise_init
struct InnerItem(Defaultable, Deinitable, Movable):
    var name: String
    var score: Float64


@fieldwise_init
struct PayloadDto(Defaultable, Deinitable, Movable):
    var id: Int64
    var active: Bool
    var title: String
    var note: Optional[String]
    var tags: List[String]
    var item: InnerItem


@fieldwise_init
struct StaticOutDto(Defaultable, Deinitable, Movable):
    var ok: Bool
    var service: StaticString
    var count: Int


@fieldwise_init
struct CustomCodecVal(Defaultable, Deinitable, JsonCodec, Movable):
    var x: Int

    def write_json(self, mut w: JsonWriter):
        w.begin_object()
        w.key("custom_x")
        w.write_int(self.x * 2)
        w.end_object()

    @staticmethod
    def read_json[
        origin: ImmOrigin
    ](mut r: JsonReader[origin], depth: Int) raises Rejection -> Self:
        _ = depth
        r.consume_byte(UInt8(ord("{")))
        var k = r.read_string()
        if k != "custom_x":
            raise Rejection.bad_request("expected custom_x")
        r.consume_byte(UInt8(ord(":")))
        var v = Int(r.read_i64())
        r.consume_byte(UInt8(ord("}")))
        return Self(v)


@fieldwise_init
struct ExtTag(Copyable, Deinitable, Movable, Send):
    var val: Int


def _state_handler(
    var st: State[SharedCfg], var sh: ShardState[LocalCounter]
) -> String:
    sh.get_mut().hits += 1
    return (
        String(st.value.app_name)
        + ":s"
        + String(sh.get().shard_id)
        + ":"
        + String(sh.get().hits)
    )


def _search_handler(var p: Path[UserPath], var q: Query[SearchQuery]) -> String:
    var pg = q.value.page.or_else(1)
    var act = q.value.active.or_else(False)
    return (
        p.value.org
        + "/"
        + String(p.value.id)
        + "?q="
        + q.value.q
        + "&page="
        + String(pg)
        + "&active="
        + ("1" if act else "0")
    )


def _ext_conn_handler(var ext: Extension[ExtTag], var ci: ConnInfo) -> String:
    _ = ci.info.is_tls()
    return "ext=" + String(ext.value.val)


def _raw_handler(var rb: RawBytes) -> Bytes:
    return rb.bytes.copy()


def _text_handler(var t: Text) -> String:
    return t.text


def _json_echo_handler(var body: Json[PayloadDto]) -> Json[PayloadDto]:
    return body^


def _json_static_handler() -> Json[StaticOutDto]:
    return Json(StaticOutDto(True, "perno-web", 7))


def test_state_and_shard_state_make_service() raises:
    var app = App()
    app.with_state(SharedCfg("demo"))

    def _mk_shard(sid: Int) -> LocalCounter:
        return LocalCounter(sid)

    app.with_shard_state[LocalCounter](_mk_shard)
    app.get("/st", _state_handler)

    var make = app^.into_make_service()
    var svc0 = make.make_service(0)
    var svc1 = make.make_service(1)
    var io = EagerIo()
    var tok = StopToken()

    var r0a = svc0.call(io, Request.get("/st"), tok)
    assert_equal(r0a.take_body().collect(io), Bytes.from_static("demo:s0:1"))
    var r0b = svc0.call(io, Request.get("/st"), tok)
    assert_equal(r0b.take_body().collect(io), Bytes.from_static("demo:s0:2"))

    # Shard 1 has independent !Send counter
    var r1a = svc1.call(io, Request.get("/st"), tok)
    assert_equal(r1a.take_body().collect(io), Bytes.from_static("demo:s1:1"))


def test_path_and_query_extractors() raises:
    var app = App()
    app.get("/orgs/{org}/users/{id}", _search_handler)
    var svc = app^.into_service()
    var io = EagerIo()
    var tok = StopToken()

    var req = Request.get(
        "/orgs/hello%20world/users/42?q=mojo+web%21&page=3&active=true"
    )
    var resp = svc.call(io, req^, tok)
    assert_equal(resp.status, StatusCode.OK)
    assert_equal(
        resp.take_body().collect(io),
        Bytes.from_static("hello world/42?q=mojo web!&page=3&active=1"),
    )

    # Missing required query field `q` -> 400
    var bad_q = svc.call(io, Request.get("/orgs/a/users/1?page=2"), tok)
    assert_equal(bad_q.status, StatusCode.BAD_REQUEST)

    # Invalid integer in Path -> 400
    var bad_p = svc.call(io, Request.get("/orgs/a/users/abc?q=hi"), tok)
    assert_equal(bad_p.status, StatusCode.BAD_REQUEST)

    # Invalid integer in Query -> 400
    var bad_qi = svc.call(
        io, Request.get("/orgs/a/users/1?q=hi&page=nope"), tok
    )
    assert_equal(bad_qi.status, StatusCode.BAD_REQUEST)

    # Invalid percent-encoding -> Rejection (400)
    var saw_pct_rej = False
    try:
        _ = percent_decode_span(
            "%ZZ".as_bytes(), True, WebErrorCode.INVALID_QUERY
        )
    except err:
        saw_pct_rej = err.status == StatusCode.BAD_REQUEST
    assert_true(saw_pct_rej)


def test_extension_and_conn_info() raises:
    var app = App()
    app.get("/meta", _ext_conn_handler)
    var svc = app^.into_service()
    var io = EagerIo()
    var tok = StopToken()

    var ci = ArcConnectionInfo.create(
        SockAddr.loopback(12345), SockAddr.loopback(8080)
    )
    var req = (
        Request.builder()
        .uri("/meta")
        .extension(ExtTag(99))
        .connection_info(ci^)
        .build()
    )
    var resp = svc.call(io, req^, tok)
    assert_equal(resp.status, StatusCode.OK)
    assert_equal(resp.take_body().collect(io), Bytes.from_static("ext=99"))

    # Missing extension -> 500
    var missing = svc.call(io, Request.get("/meta"), tok)
    assert_equal(missing.status, StatusCode.INTERNAL_SERVER_ERROR)


def test_raw_bytes_text_and_body_limits() raises:
    var app = App()
    app.post("/raw", _raw_handler)
    app.post("/text", _text_handler)
    var svc = app^.into_service()
    var io = EagerIo()
    var tok = StopToken()

    # Valid UTF-8 text
    var ok_req = Request.post("/text", Body.from_static("hello-utf8"))
    var ok_resp = svc.call(io, ok_req^, tok)
    assert_equal(ok_resp.status, StatusCode.OK)
    assert_equal(
        ok_resp.take_body().collect(io), Bytes.from_static("hello-utf8")
    )

    # Invalid UTF-8 rejected in Text -> 400
    var bad_utf8 = BytesMut(capacity=4)
    bad_utf8.push(0xFF)
    bad_utf8.push(0xFE)
    var bad_req = Request.post("/text", Body.full(bad_utf8^.freeze()))
    var bad_resp = svc.call(io, bad_req^, tok)
    assert_equal(bad_resp.status, StatusCode.BAD_REQUEST)

    # Content-Length exceeding default 4 MiB pre-rejected -> 413
    var chunks = List[Bytes]()
    chunks.append(Bytes.from_static("small"))
    var big_req = (
        Request.builder()
        .method("POST")
        .uri("/raw")
        .header(HeaderId.CONTENT_LENGTH, "10485760")
        .body(Body.stream(BodyStream.from_chunks(chunks^)))
        .build()
    )
    var big_resp = svc.call(io, big_req^, tok)
    assert_equal(big_resp.status, StatusCode.PAYLOAD_TOO_LARGE)


def test_json_roundtrip_surrogates_depth_and_ct() raises:
    var app = App()
    app.post("/json", _json_echo_handler)
    app.get("/static-json", _json_static_handler)
    var svc = app^.into_service()
    var io = EagerIo()
    var tok = StopToken()

    # 1. Complex nested struct + Optional + List + UTF-16 surrogate pair
    var payload = (
        '{"id":-42,"active":true,"title":"hi \\uD83D\\uDE00 \\"q\\"\\\\",'
        '"note":null,"tags":["a","b"],"item":{"name":"x","score":3.5}}'
    )
    var req = (
        Request.builder()
        .method("POST")
        .uri("/json")
        .header(
            HeaderId.CONTENT_TYPE, "application/problem+json; charset=utf-8"
        )
        .body(Body.full(Bytes.copy_from(payload.as_bytes())))
        .build()
    )
    var resp = svc.call(io, req^, tok)
    assert_equal(resp.status, StatusCode.OK)
    assert_equal(
        resp.header(HeaderId.CONTENT_TYPE).value(),
        Bytes.from_static("application/json; charset=utf-8"),
    )
    var resp_bytes = resp.take_body().collect(io)
    var parsed = Json[PayloadDto].from_bytes(resp_bytes.as_span())
    assert_equal(parsed.value.id, Int64(-42))
    assert_true(parsed.value.active)
    assert_equal(parsed.value.title, 'hi 😀 "q"\\')
    assert_false(Bool(parsed.value.note))
    assert_equal(len(parsed.value.tags), 2)
    assert_equal(parsed.value.tags[1], "b")
    assert_equal(parsed.value.item.name, "x")
    assert_equal(parsed.value.item.score, 3.5)

    # 2. Pooled StaticString DTO matches standalone
    var sresp = svc.call(io, Request.get("/static-json"), tok)
    assert_equal(sresp.status, StatusCode.OK)
    assert_equal(
        sresp.take_body().collect(io),
        Bytes.from_static('{"ok":true,"service":"perno-web","count":7}'),
    )

    # 3. Missing / wrong Content-Type -> 415 Unsupported Media Type
    var wrong_ct = (
        Request.builder()
        .method("POST")
        .uri("/json")
        .header(HeaderId.CONTENT_TYPE, "text/plain")
        .body('{"id":1}')
        .build()
    )
    assert_equal(
        svc.call(io, wrong_ct^, tok).status, StatusCode.UNSUPPORTED_MEDIA_TYPE
    )

    # 4. Missing required field -> 422 Unprocessable Content
    var missing_fld = (
        Request.builder()
        .method("POST")
        .uri("/json")
        .header(HeaderId.CONTENT_TYPE, "application/json")
        .body('{"id":1}')
        .build()
    )
    assert_equal(
        svc.call(io, missing_fld^, tok).status,
        StatusCode.UNPROCESSABLE_CONTENT,
    )

    # 5. Depth > 64 rejected -> 400
    var deep = String()
    for _ in range(70):
        deep += "["
    deep += "1"
    for _ in range(70):
        deep += "]"
    var threw = False
    try:
        _ = Json[Int].from_bytes(deep.as_bytes(), JSON_DEFAULT_MAX_DEPTH)
    except err:
        threw = err.code == WebErrorCode.INVALID_JSON
    assert_true(threw)

    # 6. Invalid RFC 8259 numbers / trailing data / unpaired surrogate
    for bad in [
        "01",
        ".5",
        "1e",
        "123 trailing",
        '"\\uD800"',
        '"raw\nctrl"',
    ]:
        var failed = False
        try:
            _ = Json[String].from_bytes(bad.as_bytes())
        except:
            failed = True
        assert_true(failed)

    # 7. Custom JsonCodec
    var c = Json[CustomCodecVal].from_bytes('{"custom_x":21}'.as_bytes())
    assert_equal(c.value.x, 21)
    var pool = ResponseScratchPool(
        slab_size=ResponseScratchPool.DEFAULT_SLAB_SIZE
    )
    var cr = c^.into_response_pooled(pool)
    assert_equal(
        cr.take_body().collect(io), Bytes.from_static('{"custom_x":42}')
    )


enum _JsonRole(Copyable, Deinitable, Equatable, Movable):
    case Admin
    case Member
    case Guest


enum _SingleVariantEnum(Copyable, Deinitable, Equatable, Movable):
    case Only


@fieldwise_init
struct _NonDefaultInner(Deinitable, Movable):
    var label: String
    var score: Float64


@fieldwise_init
struct _NonDefaultDto(Deinitable, Movable):
    var title: String
    var role: _JsonRole
    var inner: _NonDefaultInner
    var fixed: Array[String, 2]
    var pair: Tuple[Int, String, Bool]
    var meta: Dict[String, Int]
    var opt_note: Optional[String]
    var opt_inner: Optional[_NonDefaultInner]


@fieldwise_init
struct _DepthProbeDto(Deinitable, Movable):
    var ok: Int


@fieldwise_init
struct _BigFormDto(Defaultable, Deinitable, Movable):
    var blob: String


@fieldwise_init
struct _WideScalarQuery(Defaultable, Deinitable, Movable):
    var i32: Optional[Int32]
    var u16: Optional[UInt16]
    var f32: Optional[Float32]


def test_json_web_limits_non_defaultable_extended_reflection_and_diagnostics() raises:
    # 1. Non-Defaultable DTO + Dict + Array + Tuple + fieldless enum + omitted Optional
    var raw = (
        '{"title":"a long title with \\"quotes\\" and \\\\ slash and \\n'
        " newline"
        ' exceeding 32 bytes for SIMD escape",'
        '"role":"Member",'
        '"inner":{"label":"first","label":"second","score":1.7976931348623157e308},'
        '"fixed":["alpha","beta"],'
        '"pair":[7,"seven",true],'
        '"meta":{"x":10,"y":20},'
        '"ignored_unknown":{"nested":[1,2,{"deep":"skipped"}]}}'
    )
    var parsed = Json[_NonDefaultDto].from_bytes(raw.as_bytes())
    assert_equal(parsed.value.role == _JsonRole.Member, True)
    assert_equal(parsed.value.inner.label, "second")
    assert_equal(parsed.value.inner.score, 1.7976931348623157e308)
    assert_equal(parsed.value.fixed[0], "alpha")
    assert_equal(parsed.value.fixed[1], "beta")
    assert_equal(parsed.value.pair[0], 7)
    assert_equal(parsed.value.pair[1], "seven")
    assert_true(parsed.value.pair[2])
    assert_equal(parsed.value.meta["x"], 10)
    assert_equal(parsed.value.meta["y"], 20)
    assert_false(Bool(parsed.value.opt_note))
    assert_false(Bool(parsed.value.opt_inner))

    # Single-variant fieldless enum (size_of == 0 or 1) + Optional[NonDefaultable] present & null
    var sv = Json[_SingleVariantEnum].from_bytes('"Only"'.as_bytes())
    assert_true(sv.value == _SingleVariantEnum.Only)
    var sv_buf = BytesMut(capacity=16)
    sv.write_into_buf(sv_buf)
    assert_equal(sv_buf.as_span(), '"Only"'.as_bytes())

    var raw_opt_present = (
        '{"title":"ok","role":"Guest","inner":{"label":"a","score":1.5},'
        '"fixed":["x","y"],"pair":[1,"p",false],"meta":{},'
        '"opt_note":null,"opt_inner":{"label":"nested","score":2.25}}'
    )
    var p_opt = Json[_NonDefaultDto].from_bytes(raw_opt_present.as_bytes())
    assert_false(Bool(p_opt.value.opt_note))
    assert_true(Bool(p_opt.value.opt_inner))
    assert_equal(p_opt.value.opt_inner.value().label, "nested")

    # Partial-init error cleanup for Array[String, 2] & Tuple[String, Int] (0 leaks under ASan/LSan)
    var saw_arr_err = False
    try:
        _ = Json[Array[String, 2]].from_bytes(
            '["heap-string-element-0-must-not-leak-on-error", 123]'.as_bytes()
        )
    except rej:
        saw_arr_err = "[1]" in rej.detail
    assert_true(saw_arr_err)

    var saw_tup_err = False
    try:
        _ = Json[Tuple[String, Int]].from_bytes(
            '["heap-tuple-elem-0-must-not-leak-on-error", "bad-int"]'.as_bytes()
        )
    except rej:
        saw_tup_err = "[1]" in rej.detail
    assert_true(saw_tup_err)

    # Serialize back with SIMD escaping + Dragonbox + reflection and re-parse!
    var out_buf = BytesMut(capacity=512)
    parsed.write_into_buf(out_buf)
    var reparsed = Json[_NonDefaultDto].from_bytes(out_buf.as_span())
    assert_equal(reparsed.value.title, parsed.value.title)
    assert_equal(reparsed.value.role == _JsonRole.Member, True)
    assert_equal(
        bitcast[DType.uint64](reparsed.value.inner.score),
        bitcast[DType.uint64](1.7976931348623157e308),
    )
    assert_equal(reparsed.value.fixed[1], "beta")
    assert_equal(reparsed.value.pair[1], "seven")

    # 2. Partial-init failure cleanup (heap String initialized before error -> 0 leaks under ASan/LSan)
    var partial_bad = (
        '{"title":"a heap allocated string that must be destroyed cleanly!",'
        '"role":"UnknownRole"}'
    )
    var saw_enum_err = False
    try:
        _ = Json[_NonDefaultDto].from_bytes(partial_bad.as_bytes())
    except rej:
        saw_enum_err = (
            rej.status == StatusCode.UNPROCESSABLE_CONTENT
            and "field 'role'" in rej.detail
            and "line 1" in rej.detail
        )
    assert_true(saw_enum_err)

    # 3. Cold-path line:col and nested field-path diagnostics (never leaked in HTTP body)
    var multiline_bad = (
        '{\n  "title": "ok",\n  "role": "Admin",\n  "inner": {\n    "label":'
        ' "x",\n    "score": "not-a-float"\n  }\n}'
    )
    var saw_diag = False
    try:
        _ = Json[_NonDefaultDto].from_bytes(multiline_bad.as_bytes())
    except rej:
        saw_diag = (
            "field 'inner.score'" in rej.detail and "line 6" in rej.detail
        )
        var http_resp = rej^.into_response()
        var io = EagerIo()
        var body_s = String(
            from_utf8_lossy=http_resp.take_body().collect(io).as_span()
        )
        assert_false("line 6" in body_s)
        assert_false("inner.score" in body_s)
    assert_true(saw_diag)

    # 4. Eisel-Lemire + Dragonbox float edge cases (subnormals, -0.0, exact midpoints, overflow)
    for f_in in [
        "0.0",
        "-0.0",
        "0.1",
        "0.3",
        "5e-324",
        "2.2250738585072014e-308",
        "1.7976931348623157e308",
        "9007199254740993",
        "9007199254740995",
        "4503599627370496.5",
        "4503599627370497.5",
        "2.5e-324",
        "2.5000000000000000000000001e-324",
        "7.5e-324",
    ]:
        var jf = Json[Float64].from_bytes(f_in.as_bytes())
        var bm = BytesMut(capacity=32)
        jf.write_into_buf(bm)
        var jf2 = Json[Float64].from_bytes(bm.as_span())
        assert_equal(
            bitcast[DType.uint64](jf.value), bitcast[DType.uint64](jf2.value)
        )
    # Exact halfway tie-to-even verification:
    assert_equal(
        bitcast[DType.uint64](
            Json[Float64].from_bytes("4503599627370496.5".as_bytes()).value
        ),
        UInt64(0x4330000000000000),  # 2^52 (even)
    )
    assert_equal(
        bitcast[DType.uint64](
            Json[Float64].from_bytes("4503599627370497.5".as_bytes()).value
        ),
        UInt64(0x4330000000000002),  # 2^52 + 2 (even)
    )
    assert_equal(
        bitcast[DType.uint64](
            Json[Float64].from_bytes("2.47e-324".as_bytes()).value
        ),
        UInt64(0),  # < 0.5 * 2^-1074 -> 0
    )
    assert_equal(
        bitcast[DType.uint64](
            Json[Float64].from_bytes("2.5e-324".as_bytes()).value
        ),
        UInt64(1),  # > 0.5 * 2^-1074 -> min subnormal (5e-324)
    )
    assert_equal(
        bitcast[DType.uint64](
            Json[Float64].from_bytes("7.5e-324".as_bytes()).value
        ),
        UInt64(2),  # > 1.5 * 2^-1074 -> 2 * min subnormal
    )
    assert_equal(
        bitcast[DType.uint64](
            Json[Float64].from_bytes("2.2250738585072011e-308".as_bytes()).value
        ),
        UInt64(0x000FFFFFFFFFFFFF),  # max subnormal
    )
    assert_equal(
        bitcast[DType.uint64](
            Json[Float64].from_bytes("2.2250738585072012e-308".as_bytes()).value
        ),
        UInt64(0x0010000000000000),  # min normal
    )

    var saw_f64_ovf = False
    try:
        _ = Json[Float64].from_bytes("1e309".as_bytes())
    except:
        saw_f64_ovf = True
    assert_true(saw_f64_ovf)

    var saw_f32_ovf = False
    try:
        _ = Json[Float32].from_bytes("1e100".as_bytes())
    except:
        saw_f32_ovf = True
    assert_true(saw_f32_ovf)

    # 5. WebLimitsConfig propagation: custom json_max_bytes/form_max_bytes > 2 MiB AND custom json_max_depth
    def _echo_str_json(var j: Json[String]) -> String:
        return String(j.value.byte_length())

    def _echo_depth(var j: Json[_DepthProbeDto]) -> String:
        return String(j.value.ok)

    def _echo_big_form(var f: Form[_BigFormDto]) -> String:
        return String(f.value.blob.byte_length())

    def _echo_q(var q: Query[_WideScalarQuery]) -> String:
        return String(
            q.value.i32.or_else(Int32(0)),
            ":",
            q.value.u16.or_else(UInt16(0)),
            ":",
            Int(q.value.f32.or_else(Float32(0.0)) * 10.0),
        )

    def _echo_f(var f: Form[_WideScalarQuery]) -> String:
        return String(
            f.value.i32.or_else(Int32(0)),
            ":",
            f.value.u16.or_else(UInt16(0)),
        )

    var app = App()
    app.with_limits(
        WebLimitsConfig(
            max_body_bytes=3 * 1024 * 1024,
            json_max_bytes=3 * 1024 * 1024,
            json_max_depth=3,
            form_max_bytes=3 * 1024 * 1024,
            form_max_fields=2,
        )
    )
    app.post("/big-json", _echo_str_json)
    app.post("/depth-json", _echo_depth)
    app.post("/big-form", _echo_big_form)
    app.get("/wq", _echo_q)
    app.post("/wf", _echo_f)
    var svc = app^.into_service()
    var io = EagerIo()
    var tok = StopToken()

    # > 2 MiB JSON payload succeeds because WebLimitsConfig raised json_max_bytes to 3 MiB!
    var big_payload = BytesMut(capacity=2_200_000)
    big_payload.push(UInt8(ord('"')))
    for _ in range(2_150_000):
        big_payload.push(UInt8(ord("a")))
    big_payload.push(UInt8(ord('"')))
    var req_big = (
        Request.builder()
        .method("POST")
        .uri("/big-json")
        .header(HeaderId.CONTENT_TYPE, "application/json")
        .body(Body.full(big_payload^.freeze()))
        .build()
    )
    var resp_big = svc.call(io, req_big^, tok)
    assert_equal(resp_big.status, StatusCode.OK)
    assert_equal(resp_big.take_body().collect(io), Bytes.from_static("2150000"))

    # > 2 MiB Form payload succeeds because WebLimitsConfig raised form_max_bytes to 3 MiB!
    var big_form = BytesMut(capacity=2_200_000)
    big_form.extend("blob=".as_bytes())
    for _ in range(2_150_000):
        big_form.push(UInt8(ord("b")))
    var req_big_form = (
        Request.builder()
        .method("POST")
        .uri("/big-form")
        .header(HeaderId.CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body.full(big_form^.freeze()))
        .build()
    )
    var resp_big_form = svc.call(io, req_big_form^, tok)
    assert_equal(resp_big_form.status, StatusCode.OK)
    assert_equal(
        resp_big_form.take_body().collect(io), Bytes.from_static("2150000")
    )

    # Depth 3 succeeds, depth 4 rejected when json_max_depth=3 is propagated via RequestParts
    var req_depth_ok = (
        Request.builder()
        .method("POST")
        .uri("/depth-json")
        .header(HeaderId.CONTENT_TYPE, "application/json")
        .body('{"ok":7,"skip":[[1]]}')
        .build()
    )
    var resp_depth_ok = svc.call(io, req_depth_ok^, tok)
    assert_equal(resp_depth_ok.status, StatusCode.OK)
    assert_equal(resp_depth_ok.take_body().collect(io), Bytes.from_static("7"))

    var req_deep = (
        Request.builder()
        .method("POST")
        .uri("/depth-json")
        .header(HeaderId.CONTENT_TYPE, "application/json")
        .body('{"ok":7,"skip":[[[1]]]}')
        .build()
    )
    var resp_deep = svc.call(io, req_deep^, tok)
    assert_equal(resp_deep.status, StatusCode.BAD_REQUEST)
    assert_true(
        "json max depth exceeded"
        in String(from_utf8_lossy=resp_deep.take_body().collect(io).as_span())
    )

    # Generalized Optional[Int32/UInt16/Float32] in Query and Form + form_max_fields=2
    var r_wq = svc.call(io, Request.get("/wq?i32=-12&u16=65000&f32=2.5"), tok)
    assert_equal(r_wq.status, StatusCode.OK)
    assert_equal(
        r_wq.take_body().collect(io), Bytes.from_static("-12:65000:25")
    )

    var req_wf_ok = (
        Request.builder()
        .method("POST")
        .uri("/wf")
        .header(HeaderId.CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body("i32=-5&u16=99")
        .build()
    )
    var r_wf_ok = svc.call(io, req_wf_ok^, tok)
    assert_equal(r_wf_ok.status, StatusCode.OK)
    assert_equal(r_wf_ok.take_body().collect(io), Bytes.from_static("-5:99"))

    var req_wf_too_many = (
        Request.builder()
        .method("POST")
        .uri("/wf")
        .header(HeaderId.CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body("a=1&b=2&c=3")
        .build()
    )
    assert_equal(
        svc.call(io, req_wf_too_many^, tok).status, StatusCode.BAD_REQUEST
    )


@fieldwise_init
struct _NonDefaultPath(Deinitable, Movable):
    var org: String
    var id: Int


@fieldwise_init
struct _NonDefaultQuery(Deinitable, Movable):
    var q: String
    var page: Int
    var tag: Optional[String]


def test_p2_non_defaultable_path_and_query_extractors() raises:
    """Tests P2-19d: `Path[T]` and `Query[T]` accept non-`Defaultable` structs via `MaybeUninit[T]`.
    """

    def _h(
        var p: Path[_NonDefaultPath], var q: Query[_NonDefaultQuery]
    ) -> String:
        var tag_s = q.value.tag.or_else("none")
        return String(
            p.value.org,
            ":",
            p.value.id,
            ":",
            q.value.q,
            ":",
            q.value.page,
            ":",
            tag_s,
        )

    var r = Router()
    r.get("/orgs/{org}/items/{id}", _h)
    var svc = r^.into_service()
    var io = EagerIo()
    var tok = StopToken()

    var ok = svc.call(
        io, Request.get("/orgs/modular/items/99?q=mojo&page=2&tag=v1"), tok
    )
    assert_equal(ok.status, StatusCode.OK)
    assert_equal(
        ok.take_body().collect(io), Bytes.from_static("modular:99:mojo:2:v1")
    )

    # Omitted optional + duplicate query key overwrite
    var ok2 = svc.call(
        io, Request.get("/orgs/acme/items/5?q=first&q=second&page=1"), tok
    )
    assert_equal(ok2.status, StatusCode.OK)
    assert_equal(
        ok2.take_body().collect(io), Bytes.from_static("acme:5:second:1:none")
    )

    # Error after partial init (org initialized, id invalid; q initialized, page invalid) -> leak-free!
    assert_equal(
        svc.call(
            io, Request.get("/orgs/modular/items/bad?q=x&page=1"), tok
        ).status,
        StatusCode.BAD_REQUEST,
    )
    assert_equal(
        svc.call(
            io, Request.get("/orgs/modular/items/1?q=x&page=bad"), tok
        ).status,
        StatusCode.BAD_REQUEST,
    )


def test_p2_web_error_from_http_error_all_34_codes() raises:
    """Tests P2-14 & P2-19d: accurate `WebError.from_http_error` mapping across all 35 `HttpErrorCode` values & `WebErrorCode` enum.
    """
    var c_enum: WebErrorCode = .bad_request
    assert_equal(c_enum, WebErrorCode.BAD_REQUEST)
    assert_equal(c_enum.name(), "BAD_REQUEST")
    assert_equal(c_enum.slug(), "bad_request")

    var expected_status = List[UInt16]()
    # 0 OK
    expected_status.append(200)
    # 1..2 INVALID_METHOD, INVALID_URI
    expected_status.append(400)
    expected_status.append(400)
    # 3 INVALID_VERSION -> 505
    expected_status.append(505)
    # 4 INVALID_STATUS -> 502
    expected_status.append(502)
    # 5..9 INVALID_HEADER_*, *_CONTENT_LENGTH, SMUGGLING_CL_TE -> 400
    for _ in range(5):
        expected_status.append(400)
    # 10 UNSUPPORTED_TRANSFER_ENCODING -> 501
    expected_status.append(501)
    # 11..12 HEADER_TOO_LARGE, TOO_MANY_HEADERS -> 431
    expected_status.append(431)
    expected_status.append(431)
    # 13 URI_TOO_LONG -> 414
    expected_status.append(414)
    # 14 INCOMPLETE -> 400
    expected_status.append(400)
    # 15 BODY_TOO_LARGE -> 413
    expected_status.append(413)
    # 16 EXPECTATION_FAILED -> 417
    expected_status.append(417)
    # 17..20 PROTOCOL/FLOW_CONTROL/FRAME_SIZE/COMPRESSION -> 400
    for _ in range(4):
        expected_status.append(400)
    # 21 ENHANCE_YOUR_CALM -> 429
    expected_status.append(429)
    # 22 STREAM_CLOSED -> 400
    expected_status.append(400)
    # 23 REFUSED_STREAM -> 503
    expected_status.append(503)
    # 24..25 CANCEL, TIMEOUT -> 408
    expected_status.append(408)
    expected_status.append(408)
    # 26 STOPPED -> 503
    expected_status.append(503)
    # 27 IO -> 500
    expected_status.append(500)
    # 28..29 TLS, TOO_MANY_REDIRECTS -> 502
    expected_status.append(502)
    expected_status.append(502)
    # 30 NON_REPLAYABLE_REDIRECT_BODY -> 400
    expected_status.append(400)
    # 31 POOL_EXHAUSTED -> 503
    expected_status.append(503)
    # 32 CONNECTION_CLOSED -> 502
    expected_status.append(502)
    # 33..34 INVALID_CONFIG, INTERNAL_ERROR -> 500
    expected_status.append(500)
    expected_status.append(500)

    assert_equal(len(expected_status), 35)
    for raw_code in range(35):
        var herr = HttpError(code=HttpErrorCode(Int32(raw_code)), message="m")
        var werr = WebError.from_http_error(herr)
        assert_equal(
            werr.status.as_u16(),
            expected_status[raw_code],
            String("mismatch for HttpErrorCode ", raw_code),
        )
        var rej = Rejection.from_http_error(herr)
        assert_equal(rej.status.as_u16(), expected_status[raw_code])


def test_p2_json_unescape_direct_string() raises:
    """Tests P2-19d: direct-to-`String` `JsonReader._unescape_string` (escapes, UTF-8, surrogate pairs).
    """
    var raw = '"hello\\n\\t\\"world\\"\\/\\\\\\u0041\\u00e9\\uD83D\\uDE00"'
    var parsed = Json[String].from_bytes(raw.as_bytes())
    assert_equal(parsed.value, 'hello\n\t"world"/\\Aé😀')


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
