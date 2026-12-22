"""Comprehensive test suite for the optional `perno_web_mojn` companion package.

Covers:
1. `_BytesMutSink` / `write_mojn_to_bytes_mut` / `write_mojn_pretty_to_bytes_mut`
   and generic `ByteBufferSink` dispatch (including `String` `__extension`).
2. `Mojn[T]` with `@json_attr` schemas (camelCase, rename, alias, default, skip,
   deny_unknown_fields, flatten).
3. Tagged `union`, fieldless `enum`, and `OneOf[...]` round-trips.
4. Safe dynamic `MojnDoc` + `MojnView` non-trapping accessors (`as_*`,
   `try_as_*`, `string_span`, `try_as_str`, `take`, `try_take`) & RFC 6901
   `query_pointer` (including `~0`/`~1` unescaping and strict index errors).
5. Custom codecs (`JsonBytes`, `JsonInlineStr`, `JsonRaw`) using
   `JsonSerializable` / `JsonDeserializable` + `JsonDecoder.read_string_into`.
6. `WebLimitsConfig` (`json_max_bytes`, `json_max_depth`), `Content-Type` (`415`),
   and `JsonErrorKind` -> `Rejection` HTTP status mapping (`422` missing_field,
   `413` limit_exceeded, `400` syntax/utf8/depth/type/range/unknown_field).
7. Deterministic `SimProactor` DST seeding (`fill_hash_seed` via `io_fill_random`).
8. Hard `alloc_spy == 0` steady-state verification (direct pooled round-trips
   AND live loopback HTTP/1.1 keep-alive routed `Mojn[T]` requests).
9. Multi-shard concurrent TSan/ASan/LSan verification (`num_p_shards=2`).
10. Static safety lint guard verifying zero `mmap_file`, `parse_json_file`,
    trapping `Kind` casts, `.as_str()`, `Mode.trusted`, or `mojn` leakage into
    core `perno_web/`.
"""

from std.atomic import Atomic, Ordering
from std.collections import Array, Dict, List, Span
from std.memory import MutOpaquePointer, MutPointer, Pointer
from std.os import listdir
from std.os.path import isdir
from std.reflection import reflect
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from mojn import Mode, write_json_to_sink
from perno import (
    Duration,
    FiberIo,
    RuntimeConfig,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    sim_run,
)
from perno.bytes import Bytes, BytesMut
from perno.spi import Send
from perno.spi import EagerIo, Io, IoGroup
from perno.spi import SimProactor
from perno.sched import RuntimeApp
from perno.service import Service
from perno.spi import Proactor, Runtime, with_default_runtime
from perno.sys.thread import Thread
from perno_http import (
    Body,
    BodyStream,
    ClientBuilder,
    DateCache,
    HeaderId,
    HeaderMap,
    HttpServer,
    Method,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    Uri,
)
from perno_web import (
    App,
    BodyLimitLayer,
    RequestIdLayer,
    RequestParts,
    Router,
    SecurityHeadersLayer,
    TimeoutLayer,
    WebContext,
    WebError,
    WebErrorCode,
)
from perno_web.extract import _TypeStateSlot, _type_fnv1a_64
from perno_web.auth import (
    JwtKeyRing,
    JwtSigner,
    JwtValidationConfig,
    VerifiedJwt,
)
from perno_web.openapi import OpenApiBuilder, OpenApiInfo
from perno_web.spi import (
    ResponseScratchPool,
    SchemaRegistry,
    TestClient,
    WebIo,
    WebLimitsConfig,
    serve_listener,
)
from perno_web_mojn.schema import register_mojn_schema
from perno_web_mojn import (
    CaseStyle,
    JsonBytes,
    JsonError,
    JsonErrorKind,
    JsonInlineStr,
    JsonRaw,
    KindTag,
    Mojn,
    MojnDoc,
    MojnJwtClaims,
    MojnNdjson,
    MojnNdjsonReader,
    MojnNdjsonResponse,
    MojnNdjsonSender,
    MojnNdjsonStream,
    MojnPretty,
    OneOf,
    ParseLimits,
    Result,
    decode_jwt_claims,
    fill_hash_seed,
    json_attr,
    map_json_error_to_rejection,
    write_mojn_pretty_to_bytes_mut,
    write_mojn_to_bytes_mut,
)
from tests.support.alloc_spy_guard import AllocSpy


# ===-----------------------------------------------------------------------===#
# Schema Fixtures
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _MetaFlatten(Copyable, Deinitable, Equatable, Movable):
    var region: String
    var tier: Int


@__annotation(json_attr.camel_case, json_attr.deny_unknown_fields)
@fieldwise_init
struct _AttrUser(Copyable, Deinitable, Equatable, Movable):
    @__annotation(json_attr.alias("uid"))
    var user_id: Int
    var display_name: String

    @__annotation(json_attr.default(True))
    var is_active: Bool

    @__annotation(json_attr.skip_if_none)
    var internal_note: Optional[String]

    @__annotation(json_attr.flatten)
    var meta: _MetaFlatten


enum _AccountRole(Copyable, Deinitable, Equatable, Movable):
    case Admin
    case Member
    case Guest


@fieldwise_init
struct _CreatedEvent(Copyable, Deinitable, Equatable, Movable):
    var id: Int
    var name: String


@fieldwise_init
struct _DeletedEvent(Copyable, Deinitable, Equatable, Movable):
    var id: Int
    var reason: String


@__annotation(json_attr.tag("type"), json_attr.content("data"))
union _AuditEvent(Copyable, Deinitable, Movable):
    case created(_CreatedEvent)
    case deleted(_DeletedEvent)


@fieldwise_init
struct _EventEnvelope(Copyable, Deinitable, Movable):
    var role: _AccountRole
    var event: _AuditEvent
    var target: OneOf[Int, String]


@fieldwise_init
struct _CodecPayload(Copyable, Deinitable, Equatable, Movable):
    var token: JsonInlineStr[64]
    var blob: JsonBytes
    var extra: JsonRaw


@fieldwise_init
struct _StrictDto(Copyable, Deinitable, Equatable, Movable):
    var id: Int32
    var name: String


@__annotation(json_attr.deny_unknown_fields)
@fieldwise_init
struct _StrictDenyDto(Copyable, Deinitable, Equatable, Movable):
    var id: Int


@fieldwise_init
struct _ZeroAllocDto(Copyable, Deinitable, Equatable, Movable):
    var id: Int64
    var score: Float64
    var active: Bool
    var trace_id: JsonInlineStr[64]
    var extra: JsonRaw


# ===-----------------------------------------------------------------------===#
# Handlers
# ===-----------------------------------------------------------------------===#


def _handle_attr_user(var body: Mojn[_AttrUser]) -> Mojn[_AttrUser]:
    return Mojn(body^.into_value())


def _handle_pretty_user(var body: Mojn[_AttrUser]) -> MojnPretty[_AttrUser, 2]:
    return MojnPretty[_AttrUser, 2](body^.into_value())


def _handle_event_envelope(
    var body: Mojn[_EventEnvelope],
) -> Mojn[_EventEnvelope]:
    return Mojn(body^.into_value())


def _handle_codec_payload(
    var body: Mojn[_CodecPayload],
) -> Mojn[_CodecPayload]:
    return Mojn(body^.into_value())


def _handle_strict_dto(var body: Mojn[_StrictDto]) -> Mojn[_StrictDto]:
    return Mojn(body^.into_value())


def _handle_strict_deny(var body: Mojn[_StrictDenyDto]) -> Mojn[_StrictDenyDto]:
    return Mojn(body^.into_value())


def _handle_doc_echo(var doc: MojnDoc) -> MojnDoc:
    return doc^


def _handle_doc_pointer(var doc: MojnDoc) -> String:
    var res = doc.try_query_pointer("/items/1/label")
    if res.is_err():
        res^.forget()
        return "missing"
    var view = res^.unsafe_take_value()
    if case .some(sp) = view.string_span():
        return String(sp)
    if case .some(s) = view.as_string():
        return s.copy()
    return "non-string"


def _handle_zero_alloc(var body: Mojn[_ZeroAllocDto]) -> Mojn[_ZeroAllocDto]:
    var v = body^.into_value()
    v.id += Int64(1)
    return Mojn(v^)


# ===-----------------------------------------------------------------------===#
# Helper to Build JSON Requests
# ===-----------------------------------------------------------------------===#


def _json_post(
    path: StaticString,
    payload: StringSpan,
    content_type: StaticString = "application/json",
) raises -> Request:
    var hdrs = HeaderMap()
    if content_type.byte_length() > 0:
        hdrs.append_validated(
            HeaderId.CONTENT_TYPE, Bytes(), Bytes.from_static(content_type)
        )
    return Request(
        method=Method.POST,
        uri=Uri.parse(Bytes.from_static(path)),
        headers=hdrs^,
        body=Body.full(Bytes.copy_from(payload.as_bytes())),
    )


# ===-----------------------------------------------------------------------===#
# 1. Sink & Generic ByteBufferSink Dispatch
# ===-----------------------------------------------------------------------===#


def test_sink_and_generic_byte_buffer_sink() raises:
    var dto = _StrictDto(42, 'hello-world-escaping-"quotes"-and-\nnewline')
    var bm = BytesMut(capacity=8)  # deliberately tiny to force growth
    write_mojn_to_bytes_mut(dto, bm)
    assert_equal(
        String(unsafe_from_utf8=bm.as_span()),
        '{"id":42,"name":"hello-world-escaping-\\"quotes\\"-and-\\nnewline"}',
    )

    var pretty_bm = BytesMut(capacity=16)
    write_mojn_pretty_to_bytes_mut(dto, pretty_bm, indent=2)
    var pretty_str = String(unsafe_from_utf8=pretty_bm.as_span())
    assert_true("\n" in pretty_str)
    assert_true('"id": 42' in pretty_str)

    # Verify mojn's __extension String(ByteBufferSink) resolves via generic dispatch
    var s_out = String(capacity_bytes=64)
    write_json_to_sink(dto, s_out)
    assert_equal(
        s_out,
        '{"id":42,"name":"hello-world-escaping-\\"quotes\\"-and-\\nnewline"}',
    )


# ===-----------------------------------------------------------------------===#
# 2. json_attr Schemas & MojnPretty
# ===-----------------------------------------------------------------------===#


def test_mojn_json_attr_schemas() raises:
    var app = App()
    app.post("/users", _handle_attr_user)
    app.post("/users/pretty", _handle_pretty_user)
    var client = TestClient.from_app(app^)

    # Uses alias "uid", omits defaulted "isActive", flattens region/tier
    var resp = client.send(
        _json_post(
            "/users",
            '{"uid":7,"displayName":"Ada","region":"us-west","tier":2}',
        )
    )
    assert_equal(resp.status, StatusCode.OK)
    assert_equal(
        resp.header_str(HeaderId.CONTENT_TYPE).or_else(""),
        "application/json; charset=utf-8",
    )
    var text = resp.text()
    assert_true('"userId":7' in text)
    assert_true('"displayName":"Ada"' in text)
    assert_true('"isActive":true' in text)
    assert_true('"region":"us-west"' in text)
    assert_true('"tier":2' in text)
    assert_false("internalNote" in text)

    # MojnPretty response
    var pretty_resp = client.send(
        _json_post(
            "/users/pretty",
            (
                '{"userId":9,"displayName":"Grace","isActive":false,'
                '"region":"eu-west","tier":1}'
            ),
            content_type="application/problem+json; charset=utf-8",
        )
    )
    assert_equal(pretty_resp.status, StatusCode.OK)
    var ptext = pretty_resp.text()
    assert_true("\n" in ptext)
    assert_true('"userId": 9' in ptext)

    # deny_unknown_fields -> 400 Bad Request
    var bad_unknown = client.send(
        _json_post(
            "/users",
            '{"userId":1,"displayName":"X","region":"us","tier":1,"extra":99}',
        )
    )
    assert_equal(bad_unknown.status, StatusCode.BAD_REQUEST)


# ===-----------------------------------------------------------------------===#
# 3. Tagged union, enum, and OneOf
# ===-----------------------------------------------------------------------===#


def test_mojn_tagged_union_and_one_of() raises:
    var app = App()
    app.post("/events", _handle_event_envelope)
    var client = TestClient.from_app(app^)

    var r1 = client.send(
        _json_post(
            "/events",
            (
                '{"role":"Admin","event":{"type":"created","data":{"id":10,'
                '"name":"alpha"}},"target":123}'
            ),
        )
    )
    assert_equal(r1.status, StatusCode.OK)
    var b1 = r1.text()
    assert_true('"role":"Admin"' in b1)
    assert_true('"type":"created"' in b1)
    assert_true('"target":123' in b1)

    var r2 = client.send(
        _json_post(
            "/events",
            (
                '{"role":"Guest","event":{"type":"deleted","data":{"id":10,'
                '"reason":"expired"}},"target":"node-7"}'
            ),
        )
    )
    assert_equal(r2.status, StatusCode.OK)
    var b2 = r2.text()
    assert_true('"role":"Guest"' in b2)
    assert_true('"type":"deleted"' in b2)
    assert_true('"target":"node-7"' in b2)


# ===-----------------------------------------------------------------------===#
# 4. Safe Dynamic MojnDoc & RFC 6901 query_pointer
# ===-----------------------------------------------------------------------===#


def _expect_res_err[
    T: Movable & Deinitable
](var res: Result[T]) raises -> JsonError:
    if res.is_err():
        return res^.unsafe_take_error()
    res^.forget()
    raise Error("expected Result.err, got Result.ok")


def test_mojn_doc_and_rfc6901_query_pointer() raises:
    var payload = (
        '{"user":{"name":"Alice","age":34,"ratio":2.5,"ok":true,"nil":null,'
        '"escaped":"line1\\nline2"},'
        '"items":[{"label":"first"},{"label":"second"}],'
        '"meta":{"a/b":"slash-key","m~n":"tilde-key","~1":"order-check"}}'
    )
    var doc = MojnDoc.from_bytes(payload.as_bytes())
    assert_true(Bool(doc))
    assert_equal(doc.kind(), KindTag.object)
    assert_equal(len(doc), 3)
    assert_true("user" in doc)
    assert_false("nonexistent" in doc)

    # Non-trapping accessors on valid nodes
    var u = doc["user"]
    assert_equal(String(u["name"].string_span().value()), "Alice")
    assert_equal(u["name"].try_as_str().take(), "Alice")
    assert_equal(u["age"].as_int64().or_else(-1), Int64(34))
    assert_equal(u["age"].as_uint64().or_else(0), UInt64(34))
    assert_equal(u["ratio"].as_float64().or_else(0.0), 2.5)
    assert_equal(u["ok"].as_bool().or_else(False), True)
    assert_true(u["nil"].is_null())
    assert_equal(u["escaped"].as_string().or_else(""), "line1\nline2")
    # Escaped string in Mode.strict cannot borrow zero-copy -> safely None/Err (NEVER traps!)
    assert_false(Bool(u["escaped"].string_span()))
    _ = _expect_res_err(u["escaped"].try_as_str())

    # Non-trapping accessors on missing & mismatched nodes (NEVER abort!)
    var miss = doc["does_not_exist"]["deep"][0]
    assert_true(miss.is_missing())
    assert_false(Bool(miss))
    assert_false(Bool(miss.as_int64()))
    assert_false(Bool(miss.as_bool()))
    assert_false(Bool(miss.as_string()))
    assert_false(Bool(miss.as_array()))
    assert_false(Bool(miss.as_object()))
    _ = _expect_res_err(miss.try_as_int64())
    _ = _expect_res_err(u["name"].try_as_int64())
    _ = _expect_res_err(u["age"].try_as_bool())
    _ = _expect_res_err(u["age"].try_as_array())
    _ = _expect_res_err(u["age"].try_as_object())

    # Safe iteration (items, keys, items_span, array)
    var key_count = 0
    for _ in doc.keys():
        key_count += 1
    assert_equal(key_count, 3)

    var item_count = 0
    for entry in doc["user"].items_span():
        _ = entry[0]
        _ = entry[1]
        item_count += 1
    assert_equal(item_count, 6)

    var arr = doc["items"].as_array().value()
    assert_equal(len(arr), 2)
    assert_equal(String(arr[0]["label"].string_span().value()), "first")

    # RFC 6901 JSON Pointer
    assert_equal(doc.query_pointer("").kind(), KindTag.object)
    assert_equal(
        String(doc.query_pointer("/user/name").string_span().value()), "Alice"
    )
    assert_equal(doc.query_pointer_as[Int64]("/user/age"), Int64(34))
    assert_equal(
        String(doc.query_pointer("/items/1/label").string_span().value()),
        "second",
    )
    assert_equal(
        String(doc.query_pointer("/meta/a~1b").string_span().value()),
        "slash-key",
    )
    assert_equal(
        String(doc.query_pointer("/meta/m~0n").string_span().value()),
        "tilde-key",
    )
    # RFC 6901 §4: ~1 decoded BEFORE ~0 -> "~01" becomes "~1" (not "/")
    assert_equal(
        String(doc.query_pointer("/meta/~01").string_span().value()),
        "order-check",
    )

    # Invalid JSON Pointers & not-found errors
    assert_equal(
        _expect_res_err(doc.try_query_pointer("user/name")).kind,
        JsonErrorKind.invalid_pointer,
    )
    assert_equal(
        _expect_res_err(doc.try_query_pointer("/meta/a~2b")).kind,
        JsonErrorKind.invalid_pointer,
    )
    assert_equal(
        _expect_res_err(doc.try_query_pointer("/meta/a~")).kind,
        JsonErrorKind.invalid_pointer,
    )
    assert_equal(
        _expect_res_err(doc.try_query_pointer("/items/01")).kind,
        JsonErrorKind.pointer_not_found,
    )
    assert_equal(
        _expect_res_err(doc.try_query_pointer("/items/5")).kind,
        JsonErrorKind.pointer_not_found,
    )

    # Full App + TestClient route using MojnDoc as extractor & pooled response
    var app = App()
    app.post("/doc/echo", _handle_doc_echo)
    app.post("/doc/ptr", _handle_doc_pointer)
    var client = TestClient.from_app(app^)

    var echo_resp = client.send(_json_post("/doc/echo", payload))
    assert_equal(echo_resp.status, StatusCode.OK)
    assert_equal(
        echo_resp.header_str(HeaderId.CONTENT_TYPE).or_else(""),
        "application/json; charset=utf-8",
    )
    var reparsed = MojnDoc.from_bytes(echo_resp.body.as_span())
    assert_equal(
        String(reparsed.query_pointer("/meta/a~1b").string_span().value()),
        "slash-key",
    )

    var ptr_resp = client.send(_json_post("/doc/ptr", payload))
    assert_equal(ptr_resp.status, StatusCode.OK)
    assert_equal(ptr_resp.text(), "second")


# ===-----------------------------------------------------------------------===#
# 5. Custom Codecs (`JsonBytes`, `JsonInlineStr`, `JsonRaw`)
# ===-----------------------------------------------------------------------===#


def test_custom_codecs_json_bytes_inline_str_and_raw() raises:
    var app = App()
    app.post("/codecs", _handle_codec_payload)
    var client = TestClient.from_app(app^)

    # 48-byte token (> 23B String SSO) + Base64 "hello mojn" ("aGVsbG8gbW9qbg==") + raw nested JSON
    var tok_48 = "req-0123456789abcdef-0123456789abcdef-0123456789"
    var body = String(
        '{"token":"',
        tok_48,
        '","blob":"aGVsbG8gbW9qbg==","extra":{"k":[1,true,null,"ok"]}}',
    )
    var resp = client.send(_json_post("/codecs", StringSpan(body)))
    assert_equal(resp.status, StatusCode.OK)
    var parsed = (
        Mojn[_CodecPayload].from_bytes(resp.body.as_span()).into_value()
    )
    assert_equal(parsed.token.string_span(), tok_48)
    assert_equal(parsed.blob.data, Bytes.from_static("hello mojn"))
    assert_equal(
        parsed.extra.raw, Bytes.from_static('{"k":[1,true,null,"ok"]}')
    )

    # Large JsonBytes (> 384 raw bytes -> > 512 Base64 chars, tests heap fallback)
    var big_raw = BytesMut(capacity=600)
    for i in range(600):
        big_raw.push(UInt8(i & 0xFF))
    var big_payload = _CodecPayload(
        JsonInlineStr[64].from_str("short-tok"),
        JsonBytes(big_raw^.freeze()),
        JsonRaw.from_str("[10,20,30]"),
    )
    var wire = BytesMut(capacity=1024)
    write_mojn_to_bytes_mut(big_payload, wire)
    var roundtripped = (
        Mojn[_CodecPayload].from_bytes(wire.as_span()).into_value()
    )
    assert_true(roundtripped == big_payload)

    # Overflowing JsonInlineStr[64] -> 400 Bad Request
    var too_long_tok = (
        "0123456789012345678901234567890123456789012345678901234567890123456789"
    )
    var r_overflow = client.send(
        _json_post(
            "/codecs",
            String('{"token":"', too_long_tok, '","blob":"","extra":null}'),
        )
    )
    assert_equal(r_overflow.status, StatusCode.BAD_REQUEST)

    # Invalid Base64 -> 400 Bad Request
    var r_bad_b64 = client.send(
        _json_post(
            "/codecs",
            '{"token":"ok","blob":"not-valid-base64!!!","extra":null}',
        )
    )
    assert_equal(r_bad_b64.status, StatusCode.BAD_REQUEST)

    # Invalid JsonRaw.from_str -> JsonError
    var raw_failed = False
    try:
        _ = JsonRaw.from_str("{invalid")
    except:
        raw_failed = True
    assert_true(raw_failed)


# ===-----------------------------------------------------------------------===#
# 6. WebLimitsConfig, Content-Type & Rejection Status Mapping
# ===-----------------------------------------------------------------------===#


def test_limits_content_type_and_rejection_status_mapping() raises:
    var app = App()
    app.with_limits(
        WebLimitsConfig(
            max_body_bytes=256,
            json_max_bytes=128,
            json_max_depth=4,
        )
    )
    app.post("/strict", _handle_strict_dto)
    app.post("/deny", _handle_strict_deny)
    app.post("/doc", _handle_doc_echo)
    var client = TestClient.from_app(app^)

    # 415 Unsupported Media Type (missing or non-json Content-Type)
    assert_equal(
        client.send(
            _json_post("/strict", '{"id":1,"name":"a"}', content_type="")
        ).status,
        StatusCode.UNSUPPORTED_MEDIA_TYPE,
    )
    assert_equal(
        client.send(
            _json_post(
                "/strict", '{"id":1,"name":"a"}', content_type="text/plain"
            )
        ).status,
        StatusCode.UNSUPPORTED_MEDIA_TYPE,
    )
    assert_equal(
        client.send(
            _json_post("/doc", '{"a":1}', content_type="text/plain")
        ).status,
        StatusCode.UNSUPPORTED_MEDIA_TYPE,
    )

    # 422 Unprocessable Content on missing required field
    assert_equal(
        client.send(_json_post("/strict", '{"id":1}')).status,
        StatusCode.UNPROCESSABLE_CONTENT,
    )

    # 400 Bad Request on syntax, type_mismatch, range_overflow, unknown_field, empty
    assert_equal(
        client.send(_json_post("/strict", "")).status,
        StatusCode.BAD_REQUEST,
    )
    assert_equal(
        client.send(_json_post("/strict", '{"id":1,')).status,
        StatusCode.BAD_REQUEST,
    )
    assert_equal(
        client.send(_json_post("/strict", '{"id":"oops","name":"a"}')).status,
        StatusCode.BAD_REQUEST,
    )
    assert_equal(
        client.send(
            _json_post("/strict", '{"id":999999999999,"name":"a"}')
        ).status,
        StatusCode.BAD_REQUEST,
    )
    assert_equal(
        client.send(_json_post("/deny", '{"id":1,"extra":2}')).status,
        StatusCode.BAD_REQUEST,
    )

    # 400 Bad Request on invalid UTF-8
    var bad_utf8 = List[UInt8]()
    bad_utf8.append(UInt8(ord("{")))
    bad_utf8.append(UInt8(ord('"')))
    bad_utf8.append(UInt8(ord("a")))
    bad_utf8.append(UInt8(ord('"')))
    bad_utf8.append(UInt8(ord(":")))
    bad_utf8.append(UInt8(ord('"')))
    bad_utf8.append(UInt8(0xFF))
    bad_utf8.append(UInt8(0xFE))
    bad_utf8.append(UInt8(ord('"')))
    bad_utf8.append(UInt8(ord("}")))
    var utf8_hdrs = HeaderMap()
    utf8_hdrs.append_validated(
        HeaderId.CONTENT_TYPE, Bytes(), Bytes.from_static("application/json")
    )
    var utf8_req = Request(
        method=Method.POST,
        uri=Uri.parse(Bytes.from_static("/doc")),
        headers=utf8_hdrs^,
        body=Body.full(Bytes.copy_from(Span(bad_utf8))),
    )
    assert_equal(client.send(utf8_req^).status, StatusCode.BAD_REQUEST)

    # 413 Payload Too Large (> json_max_bytes = 128) on both Mojn[T] and MojnDoc
    var big = String('{"id":1,"name":"')
    for _ in range(140):
        big.write("x")
    big.write('"}')
    assert_equal(
        client.send(_json_post("/strict", StringSpan(big))).status,
        StatusCode.PAYLOAD_TOO_LARGE,
    )
    assert_equal(
        client.send(_json_post("/doc", StringSpan(big))).status,
        StatusCode.PAYLOAD_TOO_LARGE,
    )

    # 400 Bad Request on max_depth exceeded (json_max_depth = 4) on both Mojn[T] and MojnDoc
    assert_equal(
        client.send(_json_post("/doc", "[[[[[1]]]]]")).status,
        StatusCode.BAD_REQUEST,
    )
    assert_equal(
        client.send(_json_post("/doc", "[[[1]]]")).status,
        StatusCode.OK,
    )
    assert_equal(
        client.send(
            _json_post("/strict", '{"id":1,"name":"a","skip":[[[[[1]]]]]}')
        ).status,
        StatusCode.BAD_REQUEST,
    )

    # Direct map_json_error_to_rejection table check
    var r_missing = map_json_error_to_rejection(
        JsonError.missing_field("missing 'x'")
    )
    assert_equal(r_missing.status, StatusCode.UNPROCESSABLE_CONTENT)
    assert_equal(r_missing.code, WebErrorCode.INVALID_JSON)
    assert_equal(r_missing.detail, "missing 'x'")

    var r_limit = map_json_error_to_rejection(
        JsonError.limit_exceeded("too big")
    )
    assert_equal(r_limit.status, StatusCode.PAYLOAD_TOO_LARGE)
    assert_equal(r_limit.code, WebErrorCode.PAYLOAD_TOO_LARGE)


# ===-----------------------------------------------------------------------===#
# 7. SimProactor DST Deterministic Seeding & Round-Trip
# ===-----------------------------------------------------------------------===#


struct _SrvArg[S: Service & Copyable & Deinitable](Deinitable, Movable):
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


def _srv_entry[
    P: Proactor,
    S: Service & Copyable & Deinitable,
](mut io: FiberIo[P], var a: _SrvArg[S]) raises:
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


def test_sim_proactor_dst_deterministic_hash_seed() raises:
    def _sample_seed(mut io: FiberIo[SimProactor]) raises -> UInt64:
        var s = fill_hash_seed(io)
        assert_true(s != UInt64(0))
        # Also run a real SimProactor loopback Mojn[T] + MojnDoc round-trip
        var app = App()
        app.post("/strict", _handle_strict_dto)
        app.post("/doc/ptr", _handle_doc_pointer)
        var svc = (
            app^.into_service() | RequestIdLayer() | SecurityHeadersLayer()
        )
        var dc = DateCache()
        var listener = TcpListener.bind(io, SockAddr.localhost(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var tok = stop_src.token()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _SrvArg(
                listener^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                tok,
            ),
            _srv_entry[SimProactor, type_of(svc)],
            usable_stack_bytes=256 * 1024,
        )
        try:
            var cli = ClientBuilder().http1_only().build_local(io)
            with cli^.closing(io) as c:
                var h1 = HeaderMap()
                h1.append_validated(
                    HeaderId.CONTENT_TYPE,
                    Bytes(),
                    Bytes.from_static("application/json"),
                )
                var u1 = Uri.parse(
                    Bytes.copy_from(
                        String(
                            "http://127.0.0.1:", addr.port(), "/strict"
                        ).as_bytes()
                    )
                )
                var r1 = c.send(
                    io,
                    Request(
                        method=Method.POST,
                        uri=u1^,
                        headers=h1^,
                        body=Body.full(
                            Bytes.from_static('{"id":77,"name":"dst"}')
                        ),
                    ),
                )
                assert_equal(r1.status, StatusCode.OK)
                assert_equal(
                    r1.take_body().collect(io),
                    Bytes.from_static('{"id":77,"name":"dst"}'),
                )

                var h2 = HeaderMap()
                h2.append_validated(
                    HeaderId.CONTENT_TYPE,
                    Bytes(),
                    Bytes.from_static("application/json"),
                )
                var u2 = Uri.parse(
                    Bytes.copy_from(
                        String(
                            "http://127.0.0.1:", addr.port(), "/doc/ptr"
                        ).as_bytes()
                    )
                )
                var r2 = c.send(
                    io,
                    Request(
                        method=Method.POST,
                        uri=u2^,
                        headers=h2^,
                        body=Body.full(
                            Bytes.from_static(
                                '{"items":[{"label":"x"},{"label":"dst-ok"}]}'
                            )
                        ),
                    ),
                )
                assert_equal(r2.status, StatusCode.OK)
                assert_equal(
                    r2.take_body().collect(io), Bytes.from_static("dst-ok")
                )
        except err:
            _ = stop_src.request_stop(io.worker())
            _ = grp^.wait_all(io)
            raise err^

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = tok^
        _ = svc^
        _ = dc^
        return s

    var s1 = sim_run(_sample_seed, seed=424242, strict_fds=True).into_value()
    var s2 = sim_run(_sample_seed, seed=424242, strict_fds=True).into_value()
    var s3 = sim_run(_sample_seed, seed=999999, strict_fds=True).into_value()
    assert_equal(s1, s2, "SimProactor DST seed must be 100% deterministic")
    assert_true(s1 != s3, "Different DST seeds must yield different hash seeds")


# ===-----------------------------------------------------------------------===#
# 8. Hard alloc_spy == 0 (Direct Pooled Round-Trip + Live Loopback H1.1)
# ===-----------------------------------------------------------------------===#


struct _LoopbackAllocApp(RuntimeApp):
    comptime Result = Bool
    var spy_ptr: MutPointer[AllocSpy, MutUnsafeUntrackedOrigin]

    def __init__(
        out self, spy_ptr: MutPointer[AllocSpy, MutUnsafeUntrackedOrigin]
    ):
        self.spy_ptr = spy_ptr

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        var spy_ptr = self.spy_ptr

        def _entry(mut io: FiberIo[P]) raises {var spy_ptr} -> Bool:
            var app = App()
            app.post("/echo", _handle_zero_alloc)
            var svc = (
                app^.into_service()
                | RequestIdLayer()
                | SecurityHeadersLayer()
                | BodyLimitLayer(65536)
            )
            var dc = DateCache()
            var listener = TcpListener.bind(io, SockAddr.loopback(0))
            var addr = listener.local_addr()
            var stop_src = StopSource()
            var tok = stop_src.token()
            var grp = IoGroup.for_io(io)
            grp.spawn(
                io,
                _SrvArg(
                    listener^,
                    Pointer(to=svc).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                    Pointer(to=dc).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                    tok,
                ),
                _srv_entry[P, type_of(svc)],
                usable_stack_bytes=256 * 1024,
            )

            try:
                var cli = ClientBuilder().http1_only().build_local(io)
                with cli^.closing(io) as c:
                    var uri = Uri.parse(
                        Bytes.copy_from(
                            String(
                                "http://127.0.0.1:", addr.port(), "/echo"
                            ).as_bytes()
                        )
                    )
                    var payload = Bytes.from_static(
                        '{"id":41,"score":3.14159,"active":true,'
                        '"trace_id":"trace-0123456789abcdef-0123456789abcdef-0123",'
                        '"extra":null}'
                    )
                    var hdr_template = HeaderMap()
                    hdr_template.append_validated(
                        HeaderId.CONTENT_TYPE,
                        Bytes(),
                        Bytes.from_static("application/json"),
                    )

                    # Warmup (32 rounds)
                    for _ in range(32):
                        var resp = c.send(
                            io,
                            Request(
                                method=Method.POST,
                                uri=uri.copy(),
                                headers=hdr_template.copy(),
                                body=Body.full(payload.copy()),
                            ),
                        )
                        assert_equal(resp.status, StatusCode.OK)
                        _ = resp.take_body().collect(io)

                    if spy_ptr[].active:
                        spy_ptr[].reset()

                    # Steady-state 200 rounds: MUST hit 0 allocs!
                    for _ in range(200):
                        var resp = c.send(
                            io,
                            Request(
                                method=Method.POST,
                                uri=uri.copy(),
                                headers=hdr_template.copy(),
                                body=Body.full(payload.copy()),
                            ),
                        )
                        assert_equal(resp.status, StatusCode.OK)
                        var rb = resp.take_body().collect(io)
                        _ = rb^
                        _ = resp^

                    if spy_ptr[].active:
                        var cnt = spy_ptr[].count()
                        var tcnt = spy_ptr[].thread_count()
                        if cnt != UInt64(0) or tcnt != UInt64(0):
                            spy_ptr[].dump_recent()
                        assert_equal(
                            cnt,
                            UInt64(0),
                            "Loopback Mojn[T] steady-state must hit 0 allocs",
                        )
                        assert_equal(
                            tcnt,
                            UInt64(0),
                            (
                                "Loopback Mojn[T] steady-state must hit 0"
                                " thread allocs"
                            ),
                        )
                    _ = uri^
                    _ = hdr_template^
            except err:
                _ = stop_src.request_stop(io.worker())
                _ = grp^.wait_all(io)
                raise err^

            _ = stop_src.request_stop(io.worker())
            _ = grp^.wait_all(io)
            _ = tok^
            _ = svc^
            _ = dc^
            return True

        return rt.run_fiber(_entry)


def test_alloc_spy_zero_alloc_steady_state() raises:
    var spy = AllocSpy()
    var pool = ResponseScratchPool()
    var payload = (
        '{"id":9876543210,"score":2.718281828,"active":true,'
        '"trace_id":"trace-0123456789abcdef-0123456789abcdef-0123",'
        '"extra":null}'
    )
    var doc = MojnDoc.from_bytes(
        '{"a":{"b":{"c":[1,2,3,"zero-alloc-doc-ser"]}}}'.as_bytes()
    )
    var b64_bytes = JsonBytes.from_static("hello-mojn-stack-b64")
    var out_buf = BytesMut(capacity=1024)

    # Warmup
    for _ in range(32):
        var m = Mojn[_ZeroAllocDto].from_bytes(payload.as_bytes())
        var resp = m^.into_response_pooled(pool)
        _ = resp^
        out_buf.clear()
        doc.write_into_buf(out_buf)
        out_buf.clear()
        write_mojn_to_bytes_mut(b64_bytes, out_buf)

    if spy.active:
        spy.reset()

    for _ in range(200):
        var m = Mojn[_ZeroAllocDto].from_bytes(payload.as_bytes())
        assert_equal(m.value.id, Int64(9876543210))
        assert_equal(len(m.value.trace_id), 44)
        var resp = m^.into_response_pooled(pool)
        assert_equal(resp.status, StatusCode.OK)
        _ = resp^

        # MojnDoc pooled write_to_sink (inline 64-frame stack + _BytesMutSink)
        out_buf.clear()
        doc.write_into_buf(out_buf)

        # JsonBytes small stack-buffered Base64 serialize
        out_buf.clear()
        write_mojn_to_bytes_mut(b64_bytes, out_buf)

    if spy.active:
        var cnt = spy.count()
        var tcnt = spy.thread_count()
        if cnt != UInt64(0) or tcnt != UInt64(0):
            spy.dump_recent()
        assert_equal(
            cnt,
            UInt64(0),
            (
                "Direct Mojn[T] + MojnDoc + JsonBytes steady-state must hit 0"
                " allocs"
            ),
        )
        assert_equal(
            tcnt,
            UInt64(0),
            "Direct Mojn[T] steady-state must hit 0 thread allocs",
        )

    _ = doc^
    _ = out_buf^
    _ = pool^

    # Live loopback HTTP/1.1 keep-alive routed Mojn[T] zero-alloc verification
    var app = _LoopbackAllocApp(
        Pointer(to=spy).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    )
    assert_true(with_default_runtime(app, RuntimeConfig(num_p_shards=1)))


# ===-----------------------------------------------------------------------===#
# 9. Multi-Shard TSan/ASan/LSan Concurrent Verification
# ===-----------------------------------------------------------------------===#


struct _TsanWorkerArg(not Movable):
    var worker_id: Int
    var ok_count: Atomic[Int]

    def __init__(out self, worker_id: Int):
        self.worker_id = worker_id
        self.ok_count = Atomic[Int](0)


def _tsan_worker_entry(
    arg_opaque: MutOpaquePointer[MutUnsafeUntrackedOrigin],
) -> MutOpaquePointer[MutUnsafeUntrackedOrigin]:
    var arg = arg_opaque.unsafe_bitcast[_TsanWorkerArg]()
    var io = EagerIo()
    var pool = ResponseScratchPool()
    try:
        for i in range(32):
            var idx = arg[].worker_id * 100 + i
            var raw = String(
                '{"id":',
                idx,
                ',"score":1.5,"active":true,"trace_id":"shard-trace-0123456789abcdef-0123456789","extra":{"w":',
                arg[].worker_id,
                "}}",
            )
            var seed = fill_hash_seed(io)
            var limits = ParseLimits.web(
                max_depth=32, max_bytes=4096, hash_seed=seed
            )
            var m = Mojn[_ZeroAllocDto].from_bytes(
                raw.as_bytes(), limits=limits
            )
            if m.value.id != Int64(idx):
                break
            var resp = m^.into_response_pooled(pool)
            if resp.status != StatusCode.OK:
                break
            var doc = MojnDoc.from_bytes(raw.as_bytes(), limits=limits)
            if doc.query_pointer_as[Int64]("/id") != Int64(idx):
                break
            var dresp = doc^.into_response_pooled(pool)
            if dresp.status != StatusCode.OK:
                break
            _ = resp^
            _ = dresp^
            _ = arg[].ok_count.fetch_add[ordering=Ordering.relaxed](1)
    except:
        pass
    _ = pool^
    return MutOpaquePointer[MutUnsafeUntrackedOrigin].unsafe_dangling()


def test_multithreaded_tsan_concurrent_requests() raises:
    var a0 = _TsanWorkerArg(0)
    var a1 = _TsanWorkerArg(1)
    var a2 = _TsanWorkerArg(2)
    var a3 = _TsanWorkerArg(3)
    var t0 = Thread.spawn(
        _tsan_worker_entry,
        Pointer(to=a0)
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
    )
    var t1 = Thread.spawn(
        _tsan_worker_entry,
        Pointer(to=a1)
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
    )
    var t2 = Thread.spawn(
        _tsan_worker_entry,
        Pointer(to=a2)
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
    )
    var t3 = Thread.spawn(
        _tsan_worker_entry,
        Pointer(to=a3)
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
    )
    _ = t0.join()
    _ = t1.join()
    _ = t2.join()
    _ = t3.join()
    assert_equal(a0.ok_count.load[ordering=Ordering.acquire](), 32)
    assert_equal(a1.ok_count.load[ordering=Ordering.acquire](), 32)
    assert_equal(a2.ok_count.load[ordering=Ordering.acquire](), 32)
    assert_equal(a3.ok_count.load[ordering=Ordering.acquire](), 32)


# ===-----------------------------------------------------------------------===#
# 10. Static Safety Lint Guard (Zero mmap_file / Trapping Casts / Core Leak)
# ===-----------------------------------------------------------------------===#


def _collect_mojo_files(dir_path: String, mut out: List[String]) raises:
    var entries = listdir(dir_path)
    for entry in entries:
        var full = String(dir_path, "/", entry)
        if isdir(full):
            _collect_mojo_files(full, out)
        elif entry.endswith(".mojo"):
            out.append(full^)


def _strip_comments_and_docstrings(src: String) -> String:
    var out = String(capacity_bytes=src.byte_length())
    var in_doc = False
    var q3 = '"""'
    for raw_line in src.splitlines():
        var line = String(raw_line)
        var stripped = line.strip()
        if stripped.startswith(q3):
            var rest = stripped[byte=3:]
            if q3 not in rest:
                in_doc = not in_doc
            continue
        if in_doc:
            if q3 in stripped:
                in_doc = False
            continue
        if stripped.startswith("#"):
            continue
        out.write(line, "\n")
    return out^


def test_perno_web_mojn_safety_lint_guard() raises:
    # 1. Verify perno_web_mojn/perno_web_mojn contains ZERO forbidden patterns
    var mojn_files = List[String]()
    _collect_mojo_files("perno_web_mojn/perno_web_mojn", mojn_files)
    assert_true(
        len(mojn_files) >= 5,
        "expected >= 5 source files in perno_web_mojn/perno_web_mojn",
    )

    var forbidden = List[String]()
    forbidden.append("mmap_file")
    forbidden.append("parse_json_file")
    forbidden.append("JsonFile")
    forbidden.append("MappedFile")
    forbidden.append("Json[Kind.")
    forbidden.append("[Kind.")
    forbidden.append(".as_str(")
    forbidden.append("def as_str(")
    forbidden.append("Mode.trusted")
    forbidden.append("_dynamic_shuffle")
    forbidden.append("_libc_errno")

    for i in range(len(mojn_files)):
        var path = mojn_files[i]
        var content: String
        with open(path, "r") as f:
            content = f.read()
        var code_only = _strip_comments_and_docstrings(content)
        for j in range(len(forbidden)):
            var pat = forbidden[j]
            assert_false(
                pat in code_only,
                String(
                    "Forbidden pattern '",
                    pat,
                    "' found in ",
                    path,
                ),
            )

    # 2. Verify core perno_web/ has ZERO mojn imports
    var core_files = List[String]()
    _collect_mojo_files("perno_web", core_files)
    assert_true(len(core_files) >= 10, "expected >= 10 core perno_web files")
    for i in range(len(core_files)):
        var path = core_files[i]
        var content: String
        with open(path, "r") as f:
            content = f.read()
        var code_only = _strip_comments_and_docstrings(content)
        assert_false(
            "from mojn" in code_only or "import mojn" in code_only,
            String("Core perno_web leaked mojn import in ", path),
        )
        assert_false(
            "perno_web_mojn" in code_only,
            String("Core perno_web leaked perno_web_mojn import in ", path),
        )


# ===-----------------------------------------------------------------------===#
# 11. Wave 4B: OpenAPI 3.1, MojnNdjson Streaming/DST/alloc_spy, & MojnJwtClaims
# ===-----------------------------------------------------------------------===#


@__annotation(json_attr.kebab_case)
enum _OapiRole(Copyable, Equatable, Movable, Writable):
    case super_admin
    case service_bot


@__annotation(json_attr.tag("kind"), json_attr.content("data"))
union _OapiEvent(Copyable, Movable):
    case ping()
    case metric(Int64)


@__annotation(json_attr.camel_case, json_attr.deny_unknown_fields)
@fieldwise_init
struct _OapiMojnDto(Movable):
    @__annotation(json_attr.rename("order_code"), json_attr.alias("code"))
    var serial_code: String
    var blob_payload: JsonBytes
    var trace_id: JsonInlineStr[32]
    var raw_ext: JsonRaw
    var target: OneOf[Int64, String]
    var role: _OapiRole
    var event: _OapiEvent

    @__annotation(json_attr.default(True))
    var is_active: Bool

    @__annotation(json_attr.skip)
    var internal_secret: String


@fieldwise_init
struct _OapiTreeNode(Movable):
    var label: String
    var children: List[_OapiTreeNode]


@__annotation(json_attr.camel_case)
@fieldwise_init
struct _OidcMojnClaims(Movable):
    var sub: String
    var tenant_id: String
    var aud: OneOf[String, List[String]]
    var exp: Int64


def _oapi_order_handler(
    var body: Mojn[_OapiMojnDto],
) -> MojnPretty[_OapiMojnDto, 2]:
    return MojnPretty[_OapiMojnDto, 2](body^.into_value())


def _oapi_tree_handler(
    var body: Mojn[_OapiTreeNode],
) -> Mojn[_OapiTreeNode]:
    return Mojn(body^.into_value())


def _oapi_generic_oneof_handler(
    var body: Mojn[OneOf[Int64, _OapiTreeNode]],
) -> Mojn[OneOf[Int64, _OapiTreeNode]]:
    return Mojn(body^.into_value())


def _oapi_doc_handler(var doc: MojnDoc) -> MojnDoc:
    return doc^


def _oapi_ndjson_batch_handler(
    var batch: MojnNdjson[_StrictDto],
) -> MojnNdjson[_StrictDto]:
    return batch^


def _oapi_ndjson_reader_handler(
    var reader: MojnNdjsonReader[_StrictDto],
) -> String:
    var count = 0
    try:
        while True:
            var item = reader.next()
            if not item:
                break
            count += 1
    except:
        return "err"
    return String(count)


def _oapi_jwt_handler(var auth: MojnJwtClaims[_OidcMojnClaims]) -> String:
    var c = auth^.into_claims()
    var aud_kind = "str" if c.aud.isa[String]() else "list"
    return String(c.sub, "|", c.tenant_id, "|", aud_kind)


def test_openapi_31_mojn_schema_and_codecs() raises:
    var app = App()
    app.post("/orders", _oapi_order_handler)
    app.post("/tree", _oapi_tree_handler)
    app.post("/oneof", _oapi_generic_oneof_handler)
    app.post("/doc", _oapi_doc_handler)
    app.post("/ndjson/batch", _oapi_ndjson_batch_handler)
    app.post("/ndjson/stream", _oapi_ndjson_reader_handler)
    app.get("/me", _oapi_jwt_handler)

    var spec = OpenApiBuilder.from_app(
        app, OpenApiInfo("Mojn Companion API", "0.2.0")
    )
    var doc = MojnDoc.from_bytes(spec.json_bytes())
    assert_equal(doc["openapi"].as_string().value(), "3.1.0")
    assert_equal(doc["info"]["title"].as_string().value(), "Mojn Companion API")

    # Verify wire-accurate json_attr.*, custom JsonSchemaOverride codecs, OneOf, enum, tagged union
    var dto_ref = (
        doc["paths"]["/orders"]["post"]["requestBody"]["content"][
            "application/json"
        ]["schema"]["$ref"]
        .as_string()
        .value()
    )
    assert_true(dto_ref.startswith("#/components/schemas/"))
    var dto_key = String(dto_ref[byte=21:])
    var dto_s = doc["components"]["schemas"][dto_key]
    assert_false(dto_s["additionalProperties"].as_bool().value())
    assert_true("order_code" in dto_s["properties"])
    assert_equal(
        dto_s["properties"]["order_code"]["x-aliases"][0].as_string().value(),
        "code",
    )
    assert_equal(
        dto_s["properties"]["blobPayload"]["contentEncoding"]
        .as_string()
        .value(),
        "base64",
    )
    assert_equal(
        dto_s["properties"]["traceId"]["maxLength"].as_int64().value(),
        Int64(32),
    )
    assert_equal(len(dto_s["properties"]["rawExt"]), 0)
    assert_equal(len(dto_s["properties"]["target"]["oneOf"]), 2)
    assert_equal(
        dto_s["properties"]["role"]["enum"][0].as_string().value(),
        "super-admin",
    )
    assert_equal(
        dto_s["properties"]["event"]["discriminator"]["propertyName"]
        .as_string()
        .value(),
        "kind",
    )
    assert_true(dto_s["properties"]["isActive"]["default"].as_bool().value())
    assert_false("internalSecret" in dto_s["properties"])
    assert_false("internal_secret" in dto_s["properties"])

    # Verify recursive struct `$defs`/`$ref` resolves cleanly under `#/components/schemas/<Key>/$defs/`
    var tree_ref = (
        doc["paths"]["/tree"]["post"]["requestBody"]["content"][
            "application/json"
        ]["schema"]["$ref"]
        .as_string()
        .value()
    )
    assert_true(tree_ref.startswith("#/components/schemas/"))
    var tree_key = String(tree_ref[byte=21:])
    var tree_s = doc["components"]["schemas"][tree_key]
    var inner_ref = tree_s["$ref"].as_string().value()
    assert_true(
        inner_ref.startswith(
            String("#/components/schemas/", tree_key, "/$defs/")
        )
    )
    assert_true(len(tree_s["$defs"]) >= 1)

    # Verify generic component key sanitization is idempotent (no dot-truncation)
    # and `$defs` prefix resolves cleanly for `Mojn[OneOf[Int64, _OapiTreeNode]]`
    var oneof_req_ref = (
        doc["paths"]["/oneof"]["post"]["requestBody"]["content"][
            "application/json"
        ]["schema"]["$ref"]
        .as_string()
        .value()
    )
    var oneof_resp_ref = (
        doc["paths"]["/oneof"]["post"]["responses"]["200"]["content"][
            "application/json; charset=utf-8"
        ]["schema"]["$ref"]
        .as_string()
        .value()
    )
    assert_equal(oneof_req_ref, oneof_resp_ref)
    assert_true(oneof_req_ref.startswith("#/components/schemas/"))
    var oneof_key = String(oneof_req_ref[byte=21:])
    assert_false("." in oneof_key)
    assert_true(oneof_key in doc["components"]["schemas"])
    var oneof_s = doc["components"]["schemas"][oneof_key]
    assert_equal(len(oneof_s["oneOf"]), 2)
    assert_true(len(oneof_s["$defs"]) >= 1)

    # Verify MojnDoc -> open `{}` schema
    var doc_req_s = doc["paths"]["/doc"]["post"]["requestBody"]["content"][
        "application/json"
    ]["schema"]
    assert_equal(len(doc_req_s), 0)

    # Verify MojnNdjson[T] & MojnNdjsonReader[T] emit `application/x-ndjson`
    var nd_schema = doc["paths"]["/ndjson/batch"]["post"]["requestBody"][
        "content"
    ]["application/x-ndjson"]["schema"]
    assert_equal(nd_schema["type"].as_string().value(), "array")
    assert_true(
        nd_schema["items"]["$ref"]
        .as_string()
        .value()
        .startswith("#/components/schemas/")
    )
    var ndr_schema = doc["paths"]["/ndjson/stream"]["post"]["requestBody"][
        "content"
    ]["application/x-ndjson"]["schema"]
    assert_equal(ndr_schema["type"].as_string().value(), "array")

    # Verify MojnJwtClaims[T] registers Bearer security scheme
    assert_equal(
        doc["components"]["securitySchemes"]["bearerAuth"]["scheme"]
        .as_string()
        .value(),
        "bearer",
    )


def _ndjson_stream_echo_handler(
    mut ctx: WebContext[WebIo],
) raises WebError -> MojnNdjsonResponse:
    var reader: MojnNdjsonReader[_StrictDto]
    try:
        reader = ctx.extract_body[MojnNdjsonReader[_StrictDto]]()
    except rej:
        raise WebError.simple(rej.code, rej.message)

    var count = 0
    var base_id: Int32 = 0
    try:
        while True:
            var item = reader.next()
            if not item:
                break
            var v = item.unsafe_take()
            if count == 0:
                base_id = v.id
            count += 1
    except rej:
        raise WebError.simple(rej.code, rej.message)

    def _produce(
        mut wio: WebIo, mut tx: MojnNdjsonSender[_StrictDto]
    ) raises {var count, var base_id}:
        for i in range(count):
            try:
                wio.io_sleep_ns(UInt64(2_000_000))
                var dto = _StrictDto(base_id + Int32(100 + i), String("ok"))
                tx.send(wio, dto)
            except:
                break

    return MojnNdjsonResponse.spawn_ctx[_StrictDto](ctx, _produce)


def test_mojn_ndjson_streaming_dst_timeout_and_alloc_spy() raises:
    # 1. SimProactor DST: batch, streaming reader + BodyChannel spawn_ctx under TimeoutLayer,
    #    mid-stream client abort + shard shutdown drain, multi-chunk pre-'\n' 413, 415, and line-2 diagnostics!
    def _dst_entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var limits = WebLimitsConfig()
        limits.ndjson_max_line_bytes = 64
        limits.ndjson_max_items = 10
        limits.ndjson_max_total_bytes = 4096

        var app = App()
        app.with_limits(limits)
        app.post("/nd/batch", _oapi_ndjson_batch_handler)
        app.post_ctx("/nd/stream", _ndjson_stream_echo_handler)
        var svc = TimeoutLayer(Duration.secs(5)).layer(app^.into_service())
        var tok = StopToken()

        # 1a. Materialized MojnNdjson[T] with \r\n, empty lines, and final line without \n
        var h1 = HeaderMap()
        h1.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/x-ndjson"),
        )
        var r1 = svc.call(
            io,
            Request(
                method=Method.POST,
                uri=Uri.parse(Bytes.from_static("/nd/batch")),
                headers=h1^,
                body=Body.full(
                    Bytes.from_static(
                        '{"id":1,"name":"a"}\r\n\n{"id":2,"name":"b"}'
                    )
                ),
            ),
            tok,
        )
        assert_equal(r1.status, StatusCode.OK)
        assert_equal(
            r1.take_body().collect(io),
            Bytes.from_static('{"id":1,"name":"a"}\n{"id":2,"name":"b"}\n'),
        )

        # 1b. Streaming MojnNdjsonReader + MojnNdjsonResponse.spawn_ctx through TimeoutLayer
        #     (TimeoutLayer's stack frame pops BEFORE consumer drains BodyChannel -> zero stack-UAF!)
        var h2 = HeaderMap()
        h2.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/ndjson; charset=utf-8"),
        )
        var r2 = svc.call(
            io,
            Request(
                method=Method.POST,
                uri=Uri.parse(Bytes.from_static("/nd/stream")),
                headers=h2^,
                body=Body.full(
                    Bytes.from_static(
                        '{"id":7,"name":"x"}\n{"id":8,"name":"y"}\n'
                    )
                ),
            ),
            tok,
        )
        assert_equal(r2.status, StatusCode.OK)
        assert_equal(
            r2.take_body().collect(io),
            Bytes.from_static(
                '{"id":107,"name":"ok"}\n{"id":108,"name":"ok"}\n'
            ),
        )

        # 1c. Mid-stream client disconnect (abort body early) + clean shard shutdown drain
        var h2b = HeaderMap()
        h2b.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/x-ndjson"),
        )
        var r2b = svc.call(
            io,
            Request(
                method=Method.POST,
                uri=Uri.parse(Bytes.from_static("/nd/stream")),
                headers=h2b^,
                body=Body.full(
                    Bytes.from_static(
                        '{"id":1,"name":"a"}\n{"id":2,"name":"b"}\n{"id":3,"name":"c"}\n'
                    )
                ),
            ),
            tok,
        )
        assert_equal(r2b.status, StatusCode.OK)
        r2b.take_body().abort()

        # 1d. Multi-chunk split-line streaming decode + pre-'\n' 413 Payload Too Large
        #     BEFORE '\n' arrives + ndjson_max_items 413
        var split_chunks = List[Bytes]()
        split_chunks.append(Bytes.from_static('{"id":'))
        split_chunks.append(Bytes.from_static('55,"name":'))
        split_chunks.append(Bytes.from_static('"split"}\n'))
        var h_split = HeaderMap()
        h_split.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/jsonl"),
        )
        var r_split = svc.call(
            io,
            Request(
                method=Method.POST,
                uri=Uri.parse(Bytes.from_static("/nd/batch")),
                headers=h_split^,
                body=Body.stream(BodyStream.from_chunks(split_chunks^)),
            ),
            tok,
        )
        assert_equal(r_split.status, StatusCode.OK)
        assert_equal(
            r_split.take_body().collect(io),
            Bytes.from_static('{"id":55,"name":"split"}\n'),
        )

        # Multi-chunk pre-'\n' 413: chunk1 (40B no '\n') + chunk2 (40B no '\n') > 64B cap
        var over_chunks = List[Bytes]()
        over_chunks.append(
            Bytes.from_static('{"id":1,"name":"012345678901234567890123')
        )
        over_chunks.append(
            Bytes.from_static("4567890123456789012345678901234567890123")
        )
        over_chunks.append(Bytes.from_static('"}\n'))
        var h3 = HeaderMap()
        h3.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/x-ndjson"),
        )
        var r3 = svc.call(
            io,
            Request(
                method=Method.POST,
                uri=Uri.parse(Bytes.from_static("/nd/batch")),
                headers=h3^,
                body=Body.stream(BodyStream.from_chunks(over_chunks^)),
            ),
            tok,
        )
        assert_equal(r3.status, StatusCode.PAYLOAD_TOO_LARGE)
        _ = r3.take_body().collect(io)

        # Exceeding ndjson_max_items (10) -> 413 Payload Too Large
        var many_lines = String()
        for i in range(11):
            many_lines.write('{"id":', i, ',"name":"n"}\n')
        var h3_items = HeaderMap()
        h3_items.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/x-ndjson"),
        )
        var r3_items = svc.call(
            io,
            Request(
                method=Method.POST,
                uri=Uri.parse(Bytes.from_static("/nd/batch")),
                headers=h3_items^,
                body=Body.full(Bytes.copy_from(many_lines.as_bytes())),
            ),
            tok,
        )
        assert_equal(r3_items.status, StatusCode.PAYLOAD_TOO_LARGE)
        _ = r3_items.take_body().collect(io)

        # 1e. 415 Unsupported Media Type on non-NDJSON Content-Type
        var h4 = HeaderMap()
        h4.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/json"),
        )
        var r4 = svc.call(
            io,
            Request(
                method=Method.POST,
                uri=Uri.parse(Bytes.from_static("/nd/batch")),
                headers=h4^,
                body=Body.full(Bytes.from_static('{"id":1,"name":"a"}')),
            ),
            tok,
        )
        assert_equal(r4.status, StatusCode.UNSUPPORTED_MEDIA_TYPE)
        _ = r4.take_body().collect(io)

        # 1f. Malformed line 2 -> 400 with "ndjson line 2:" diagnostic
        var h5 = HeaderMap()
        h5.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/x-ndjson"),
        )
        var r5 = svc.call(
            io,
            Request(
                method=Method.POST,
                uri=Uri.parse(Bytes.from_static("/nd/batch")),
                headers=h5^,
                body=Body.full(
                    Bytes.from_static('{"id":1,"name":"ok"}\n{bad}\n')
                ),
            ),
            tok,
        )
        assert_equal(r5.status, StatusCode.BAD_REQUEST)
        _ = r5.take_body().collect(io)

        # Verify Rejection.detail carries 1-based "ndjson line 2:" diagnostic directly
        var h5_direct = HeaderMap()
        h5_direct.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/x-ndjson"),
        )
        var parts_5, body_5 = RequestParts.from_request(
            Request(
                method=Method.POST,
                uri=Uri.parse(Bytes.from_static("/nd/batch")),
                headers=h5_direct^,
                body=Body.full(
                    Bytes.from_static('{"id":1,"name":"ok"}\n{bad}\n')
                ),
            )
        )
        var saw_line2 = False
        try:
            _ = MojnNdjson[_StrictDto].from_request(io, parts_5, body_5^)
        except rej:
            saw_line2 = (
                rej.status == StatusCode.BAD_REQUEST
                and "ndjson line 2:" in rej.detail
            )
        assert_true(
            saw_line2, "expected 400 Rejection.detail with 'ndjson line 2:'"
        )

        svc.on_shard_shutdown(io)
        _ = svc^
        _ = tok^
        return True

    assert_true(sim_run(_dst_entry, seed=202602, strict_fds=True).into_value())

    # 2. Steady-state alloc_spy == 0 for MojnNdjson[T] pooled response serialization
    var spy = AllocSpy()
    var pool = ResponseScratchPool()
    var item = _ZeroAllocDto(
        id=42,
        score=1.5,
        active=True,
        trace_id=JsonInlineStr[64].from_str(
            "ndjson-trace-0123456789abcdef-0123456789"
        ),
        extra=JsonRaw(),
    )
    var nd_buf = BytesMut(capacity=1024)
    for _ in range(16):
        nd_buf.clear()
        write_mojn_to_bytes_mut(item, nd_buf)
        nd_buf.push(UInt8(0x0A))
        var slab = pool.acquire_slab(1024)
        write_mojn_to_bytes_mut(item, slab[])
        slab[].push(UInt8(0x0A))
        var frame = slab[].split_to(len(slab[])).freeze()
        _ = frame^

    if spy.active:
        spy.reset()
    for _ in range(128):
        var slab = pool.acquire_slab(1024)
        write_mojn_to_bytes_mut(item, slab[])
        slab[].push(UInt8(0x0A))
        var frame = slab[].split_to(len(slab[])).freeze()
        assert_true(len(frame) > 10)
        _ = frame^
    if spy.active:
        var cnt = spy.count()
        var tcnt = spy.thread_count()
        if cnt != UInt64(0) or tcnt != UInt64(0):
            spy.dump_recent()
        assert_equal(
            cnt, UInt64(0), "MojnNdjson pooled frame must hit 0 allocs"
        )
        assert_equal(
            tcnt, UInt64(0), "MojnNdjson pooled frame must hit 0 thread allocs"
        )

    # Also verify MojnNdjson[T].into_response_pooled(pool) hits 0 allocs in steady state
    var batch_items = List[MojnNdjson[_ZeroAllocDto]](capacity=16)
    for _ in range(16):
        var ls = List[_ZeroAllocDto](capacity=2)
        ls.append(item.copy())
        ls.append(item.copy())
        batch_items.append(MojnNdjson[_ZeroAllocDto](ls^))
    # Warmup pooled response path
    var warm_ls = List[_ZeroAllocDto](capacity=2)
    warm_ls.append(item.copy())
    var warm_resp = MojnNdjson[_ZeroAllocDto](warm_ls^).into_response_pooled(
        pool
    )
    _ = warm_resp^
    if spy.active:
        spy.reset()
    for _ in range(16):
        var b = batch_items.pop()
        var resp = b^.into_response_pooled(pool)
        assert_equal(resp.status, StatusCode.OK)
        _ = resp^
    if spy.active:
        var cnt2 = spy.count()
        var tcnt2 = spy.thread_count()
        if cnt2 != UInt64(0) or tcnt2 != UInt64(0):
            spy.dump_recent()
        assert_equal(
            cnt2, UInt64(0), "MojnNdjson.into_response_pooled must hit 0 allocs"
        )
        assert_equal(
            tcnt2,
            UInt64(0),
            "MojnNdjson.into_response_pooled must hit 0 thread allocs",
        )
    _ = batch_items^
    _ = nd_buf^
    _ = pool^


def test_mojn_jwt_claims_oneof_aud_and_json_attr() raises:
    var secret = "super-secret-mojn-jwt-hs256-key-32b"
    var val_cfg = JwtValidationConfig(allow_hs256=True, require_exp=False)
    var ring = JwtKeyRing.hs256(secret.as_bytes(), kid="k1", config=val_cfg)
    var signer = JwtSigner.hs256(secret.as_bytes(), kid="k1")

    var app = App()
    app.with_state(ring.copy())
    app.get("/me", _oapi_jwt_handler)
    var client = TestClient(app^.into_service())

    # 1. Single-string `aud` + camelCase `tenantId`
    var tok_str = signer.sign_claims_json(
        '{"sub":"u-1","tenantId":"acme","aud":"api-v1","exp":4102444800}'
        .as_bytes()
    )
    var h1 = HeaderMap()
    h1.append_validated(
        HeaderId.AUTHORIZATION,
        Bytes(),
        Bytes.copy_from(String("Bearer ", tok_str).as_bytes()),
    )
    var r1 = client.get("/me", headers=h1^)
    assert_equal(r1.status, StatusCode.OK)
    assert_equal(r1.text(), "u-1|acme|str")

    # 2. Array `aud` (`OneOf[String, List[String]]`)
    var tok_arr = signer.sign_claims_json(
        '{"sub":"u-2","tenantId":"globex","aud":["svc-a","svc-b"],"exp":4102444800}'
        .as_bytes()
    )
    var h2 = HeaderMap()
    h2.append_validated(
        HeaderId.AUTHORIZATION,
        Bytes(),
        Bytes.copy_from(String("Bearer ", tok_arr).as_bytes()),
    )
    var r2 = client.get("/me", headers=h2^)
    assert_equal(r2.status, StatusCode.OK)
    assert_equal(r2.text(), "u-2|globex|list")

    # 3. Missing required claim (`tenantId`) -> 401 UNAUTHORIZED + WWW-Authenticate: Bearer
    var tok_missing = signer.sign_claims_json(
        '{"sub":"u-3","aud":"api-v1","exp":4102444800}'.as_bytes()
    )
    var h3 = HeaderMap()
    h3.append_validated(
        HeaderId.AUTHORIZATION,
        Bytes(),
        Bytes.copy_from(String("Bearer ", tok_missing).as_bytes()),
    )
    var r3 = client.get("/me", headers=h3^)
    assert_equal(r3.status, StatusCode.UNAUTHORIZED)
    assert_equal(
        String(
            unsafe_from_utf8=r3.headers.get_span(
                HeaderId.WWW_AUTHENTICATE
            ).value()
        ),
        "Bearer",
    )

    # 4. Tampered signature -> 401 UNAUTHORIZED rejected by VerifiedJwt before mojn decode
    var tampered = String(tok_str, "x")
    var h4 = HeaderMap()
    h4.append_validated(
        HeaderId.AUTHORIZATION,
        Bytes(),
        Bytes.copy_from(String("Bearer ", tampered).as_bytes()),
    )
    var r4 = client.get("/me", headers=h4^)
    assert_equal(r4.status, StatusCode.UNAUTHORIZED)
    assert_equal(
        String(
            unsafe_from_utf8=r4.headers.get_span(
                HeaderId.WWW_AUTHENTICATE
            ).value()
        ),
        "Bearer",
    )

    # 5. EdDSA (Ed25519) signed JWT verified by core JwtKeyRing + direct decode_jwt_claims
    var ed_seed = Array[UInt8, 32](fill=UInt8(0x42))
    var ed_signer = JwtSigner.eddsa(Span(ed_seed), kid="ed-1")
    var ed_pub = ed_signer.ed25519_public_key_bytes()
    var ed_ring = JwtKeyRing.eddsa(
        ed_pub,
        kid="ed-1",
        config=JwtValidationConfig(allow_eddsa=True, require_exp=False),
    )
    var ed_tok = ed_signer.sign_claims_json(
        '{"sub":"ed-u","tenantId":"ed-org","aud":["x","y"],"exp":4102444800}'
        .as_bytes()
    )
    var verified = ed_ring.verify_token(ed_tok.as_bytes(), Int64(1_700_000_000))
    var decoded_ed = decode_jwt_claims[_OidcMojnClaims](verified)
    assert_equal(decoded_ed.sub, "ed-u")
    assert_equal(decoded_ed.tenant_id, "ed-org")
    assert_true(decoded_ed.aud.isa[List[String]]())


def _noop_mojn_state_drop(p: MutOpaquePointer[MutUnsafeUntrackedOrigin]):
    _ = p


def test_mojn_jwt_claims_layered_routes_and_fail_closed() raises:
    """Regression for P0-2: MojnJwtClaims enforces exp/nbf/iat behind Router.layer, App.layer, nested sub.layer, and fails closed without clock.
    """

    def _dst_entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var p = io.proactor_ptr()
        var target_secs: Int64 = 1_700_000_500
        p[].set_wall_clock_skew_ns(
            target_secs * Int64(1_000_000_000) - p[].wall_now_ns()
        )

        var secret = "mojn-layered-jwt-hs256-secret-key-32-bytes!!"
        var val_cfg = JwtValidationConfig(
            allow_hs256=True,
            require_exp=True,
            validate_nbf=True,
            validate_iat=True,
            leeway_secs=5,
        )
        var ring = JwtKeyRing.hs256(secret.as_bytes(), kid="k1", config=val_cfg)
        var signer = JwtSigner.hs256(secret.as_bytes(), kid="k1")

        # 1. Router.layer(...) route
        var base_router = Router()
        base_router.get("/router-me", _oapi_jwt_handler)
        base_router.layer(SecurityHeadersLayer())

        # 2. Nested sub-router with sub.layer(...)
        var sub_router = Router()
        sub_router.get("/sub-me", _oapi_jwt_handler)
        sub_router.layer(SecurityHeadersLayer())

        # 3. App with nested sub-router + App.layer(...)
        var app = App(base_router^)
        app.with_state(ring.copy())
        app.nest("/v1", sub_router^)
        app.get("/app-me", _oapi_jwt_handler)
        app.layer(RequestIdLayer())

        var svc = app^.into_service()
        var tok = StopToken()

        var valid_tok = signer.sign_claims_json(
            (
                '{"sub":"u-1","tenantId":"acme","aud":["svc-a","svc-b"],'
                '"exp":1700000600,"nbf":1700000000,"iat":1700000400}'
            ).as_bytes()
        )
        var expired_tok = signer.sign_claims_json(
            (
                '{"sub":"u-1","tenantId":"acme","aud":"api-v1",'
                '"exp":1700000400,"nbf":1700000000,"iat":1700000300}'
            ).as_bytes()
        )
        var future_iat_tok = signer.sign_claims_json(
            (
                '{"sub":"u-1","tenantId":"acme","aud":"api-v1",'
                '"exp":1700000900,"nbf":1700000000,"iat":1700000600}'
            ).as_bytes()
        )

        var paths: Array[StaticString, 3] = [
            "/router-me",
            "/v1/sub-me",
            "/app-me",
        ]

        for i in range(3):
            var req_ok = Request(
                Method.GET, Uri.parse(Bytes.from_static(paths[i]))
            )
            req_ok.headers.append(
                HeaderId.AUTHORIZATION,
                Bytes.copy_from(String("Bearer ", valid_tok).as_bytes()),
            )
            var resp_ok = svc.call(io, req_ok^, tok)
            assert_equal(resp_ok.status, StatusCode.OK)
            assert_true(Bool(resp_ok.headers.get("x-request-id")))
            assert_equal(
                String(
                    unsafe_from_utf8=resp_ok.take_body().collect(io).as_span()
                ),
                "u-1|acme|list",
            )

            var req_exp = Request(
                Method.GET, Uri.parse(Bytes.from_static(paths[i]))
            )
            req_exp.headers.append(
                HeaderId.AUTHORIZATION,
                Bytes.copy_from(String("Bearer ", expired_tok).as_bytes()),
            )
            var resp_exp = svc.call(io, req_exp^, tok)
            assert_equal(resp_exp.status, StatusCode.UNAUTHORIZED)
            assert_true(
                Bool(resp_exp.headers.get_span(HeaderId.WWW_AUTHENTICATE))
            )
            resp_exp.take_body().abort()

            var req_iat = Request(
                Method.GET, Uri.parse(Bytes.from_static(paths[i]))
            )
            req_iat.headers.append(
                HeaderId.AUTHORIZATION,
                Bytes.copy_from(String("Bearer ", future_iat_tok).as_bytes()),
            )
            var resp_iat = svc.call(io, req_iat^, tok)
            assert_equal(resp_iat.status, StatusCode.UNAUTHORIZED)
            resp_iat.take_body().abort()

        # Advance virtual wall clock past exp + leeway (110s -> t=1_700_000_610)
        io.io_sleep_ns(UInt64(110) * UInt64(1_000_000_000))
        for i in range(3):
            var req_late = Request(
                Method.GET, Uri.parse(Bytes.from_static(paths[i]))
            )
            req_late.headers.append(
                HeaderId.AUTHORIZATION,
                Bytes.copy_from(String("Bearer ", valid_tok).as_bytes()),
            )
            var resp_late = svc.call(io, req_late^, tok)
            assert_equal(resp_late.status, StatusCode.UNAUTHORIZED)
            assert_true(
                Bool(resp_late.headers.get_span(HeaderId.WWW_AUTHENTICATE))
            )
            resp_late.take_body().abort()

        svc.on_shard_shutdown(io)
        return True

    assert_true(sim_run(_dst_entry, seed=202603, strict_fds=True).into_value())

    # Fail-closed check when RequestParts._io is None and _wall_now_ns == 0
    var secret2 = "mojn-fail-closed-jwt-hs256-secret-key-32b!"
    var ring2 = JwtKeyRing.hs256(
        secret2.as_bytes(),
        kid="k1",
        config=JwtValidationConfig(allow_hs256=True, require_exp=True),
    )
    var signer2 = JwtSigner.hs256(secret2.as_bytes(), kid="k1")
    var expired2 = signer2.sign_claims_json(
        '{"sub":"u-1","tenantId":"acme","aud":"api-v1","exp":1700000400}'
        .as_bytes()
    )
    comptime tname = reflect[JwtKeyRing].name()
    comptime thash = _type_fnv1a_64(tname)
    var slots = List[_TypeStateSlot]()
    slots.append(
        _TypeStateSlot(
            Pointer(to=ring2)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            thash,
            tname,
            _noop_mojn_state_drop,
        )
    )
    var req_no_io = Request(Method.GET, Uri.parse(Bytes.from_static("/me")))
    req_no_io.headers.append(
        HeaderId.AUTHORIZATION,
        Bytes.copy_from(String("Bearer ", expired2).as_bytes()),
    )
    var parts_no_io, body_no_io = RequestParts.from_request(req_no_io^)
    body_no_io^.abort()
    parts_no_io._app_states = Optional(
        Pointer(to=slots)
        .unsafe_mut_cast[False]()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
    )
    var fail_closed = False
    var fail_status = StatusCode.OK
    var fail_code = WebErrorCode.BAD_REQUEST
    try:
        _ = MojnJwtClaims[_OidcMojnClaims].from_request_parts(parts_no_io)
    except rej:
        fail_status = rej.status
        fail_code = rej.code
        fail_closed = True
    assert_true(fail_closed)
    assert_equal(fail_status, StatusCode.INTERNAL_SERVER_ERROR)
    assert_equal(fail_code, WebErrorCode.INTERNAL)
    _ = slots^
    _ = ring2^


def test_p2_mojn_schema_collision_disambiguation() raises:
    """Tests P2-17: `register_mojn_schema` disambiguates colliding short struct names via `SchemaRegistry.resolve_component_key`.
    """
    var reg = SchemaRegistry()
    # Pre-register a distinct module's type sharing the same short name `_OidcMojnClaims`
    var foreign_key = reg.resolve_component_key("other_mod._OidcMojnClaims")
    _ = reg.register_component_schema(
        StringSpan(foreign_key), '{"type":"object"}'.as_bytes()
    )
    var ref_str = register_mojn_schema[_OidcMojnClaims](reg)
    assert_equal(foreign_key, "_OidcMojnClaims")
    assert_true(ref_str != '{"$ref":"#/components/schemas/_OidcMojnClaims"}')
    assert_equal(reg.schema_count(), 2)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
