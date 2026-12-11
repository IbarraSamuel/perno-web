"""Optional Companion Example (`pixi run -e mojn test-mojn-examples`): `perno_web_mojn` 0.2.0 showcasing `Mojn[T]`, `json_attr`, tagged `__union`, `OneOf`, `MojnPretty`, safe `MojnDoc` + RFC 6901 `query_pointer`, custom `JsonSchemaOverride` codecs, OpenAPI 3.1, `MojnNdjson`, and `MojnJwtClaims`."""

from std.testing import assert_equal, assert_false, assert_true

from perno.bytes import Bytes
from perno_http import (
    Body,
    HeaderId,
    HeaderMap,
    Method,
    Request,
    StatusCode,
    Uri,
)
from perno_web import App
from perno_web.auth import JwtKeyRing, JwtSigner, JwtValidationConfig
from perno_web.openapi import OpenApiBuilder, OpenApiInfo
from perno_web.spi import TestClient, WebLimitsConfig
from perno_web_mojn import (
    JsonBytes,
    JsonInlineStr,
    JsonRaw,
    Mojn,
    MojnDoc,
    MojnJwtClaims,
    MojnNdjson,
    MojnPretty,
    OneOf,
    json_attr,
)


@fieldwise_init
struct RegionMeta(Copyable, Deinitable, Equatable, Movable):
    var region: String
    var tier: Int


@__annotation(json_attr.camel_case, json_attr.deny_unknown_fields)
@fieldwise_init
struct AccountDto(Copyable, Deinitable, Equatable, Movable):
    @__annotation(json_attr.alias("uid"))
    var user_id: Int
    var display_name: String

    @__annotation(json_attr.default(True))
    var is_active: Bool

    @__annotation(json_attr.skip_if_none)
    var note: Optional[String]

    @__annotation(json_attr.flatten)
    var meta: RegionMeta


__enum Role(Copyable, Deinitable, Equatable, Movable):
    case Admin
    case Member


@fieldwise_init
struct CreatedPayload(Copyable, Deinitable, Equatable, Movable):
    var id: Int
    var label: String


@fieldwise_init
struct DeletedPayload(Copyable, Deinitable, Equatable, Movable):
    var id: Int
    var reason: String


@__annotation(json_attr.tag("type"), json_attr.content("data"))
__union AuditEvent(Copyable, Deinitable, Movable):
    case created(CreatedPayload)
    case deleted(DeletedPayload)


@fieldwise_init
struct EventEnvelope(Copyable, Deinitable, Movable):
    var role: Role
    var event: AuditEvent
    var target: OneOf[Int, String]


@fieldwise_init
struct CodecMessage(Copyable, Deinitable, Equatable, Movable):
    var trace_id: JsonInlineStr[64]
    var blob: JsonBytes
    var extra: JsonRaw


@__annotation(json_attr.camel_case)
@fieldwise_init
struct OidcClaims(Movable):
    var sub: String
    var tenant_id: String
    var aud: OneOf[String, List[String]]


def _upsert_account(var body: Mojn[AccountDto]) -> Mojn[AccountDto]:
    return Mojn(body^.into_value())


def _pretty_account(var body: Mojn[AccountDto]) -> MojnPretty[AccountDto, 2]:
    return MojnPretty[AccountDto, 2](body^.into_value())


def _echo_event(var body: Mojn[EventEnvelope]) -> Mojn[EventEnvelope]:
    return Mojn(body^.into_value())


def _echo_codecs(var body: Mojn[CodecMessage]) -> Mojn[CodecMessage]:
    return Mojn(body^.into_value())


def _echo_ndjson(var batch: MojnNdjson[RegionMeta]) -> MojnNdjson[RegionMeta]:
    return batch^


def _me_claims(var auth: MojnJwtClaims[OidcClaims]) -> String:
    var c = auth^.into_claims()
    var aud_kind = "str" if c.aud.isa[String]() else "list"
    return String(c.sub, "|", c.tenant_id, "|", aud_kind)


def _query_doc(var doc: MojnDoc) raises -> String:
    var age = doc.query_pointer_as[Int64]("/user/age")
    var slash_val = String(
        doc.query_pointer("/meta/a~1b").string_span().value()
    )
    # Non-trapping access on missing path returns `None` instead of aborting.
    var missing_str = doc["does_not_exist"]["deep"].as_string().or_else("none")
    return String(age, "|", slash_val, "|", missing_str)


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


def main() raises:
    var jwt_secret = "mojn-companion-example-hs256-secret-32b"
    var ring = JwtKeyRing.hs256(
        jwt_secret.as_bytes(),
        kid="ex-1",
        config=JwtValidationConfig(allow_hs256=True, require_exp=False),
    )
    var signer = JwtSigner.hs256(jwt_secret.as_bytes(), kid="ex-1")

    var app = App()
    app.with_state(ring^)
    app.with_limits(
        WebLimitsConfig(
            max_body_bytes=4096,
            json_max_bytes=2048,
            json_max_depth=16,
        )
    )
    app.post("/accounts", _upsert_account)
    app.post("/accounts/pretty", _pretty_account)
    app.post("/events", _echo_event)
    app.post("/codecs", _echo_codecs)
    app.post("/doc/query", _query_doc)
    app.post("/ndjson/batch", _echo_ndjson)
    app.get("/me", _me_claims)

    # Generate startup-only OpenAPI 3.1 spec with wire-accurate `mojn` schemas & codecs
    var spec = OpenApiBuilder.from_app(
        app, OpenApiInfo("Mojn Companion API", "0.2.0")
    )
    var spec_doc = MojnDoc.from_bytes(spec.json_bytes())
    assert_equal(spec_doc["openapi"].as_string().value(), "3.1.0")
    var codec_ref = (
        spec_doc["paths"]["/codecs"]["post"]["requestBody"]["content"][
            "application/json"
        ]["schema"]["$ref"]
        .as_string()
        .value()
    )
    var codec_key = String(codec_ref[byte=21:])
    assert_equal(
        spec_doc["components"]["schemas"][codec_key]["properties"]["trace_id"][
            "maxLength"
        ]
        .as_int64()
        .value(),
        Int64(64),
    )
    assert_equal(
        spec_doc["components"]["schemas"][codec_key]["properties"]["blob"][
            "contentEncoding"
        ]
        .as_string()
        .value(),
        "base64",
    )
    assert_equal(
        spec_doc["components"]["securitySchemes"]["bearerAuth"]["scheme"]
        .as_string()
        .value(),
        "bearer",
    )

    var client = TestClient.from_app(app^)

    # 1. Mojn[T] with camelCase, alias("uid"), default(True), skip_if_none, flatten
    var r_acc = client.send(
        _json_post(
            "/accounts",
            '{"uid":7,"displayName":"Ada","region":"us-west","tier":2}',
        )
    )
    r_acc.assert_status(StatusCode.OK)
    var acc_txt = r_acc.text()
    assert_true('"userId":7' in acc_txt)
    assert_true('"isActive":true' in acc_txt)
    assert_true('"region":"us-west"' in acc_txt)
    assert_false("note" in acc_txt)

    # 2. MojnPretty[T, 2]
    var r_pretty = client.send(
        _json_post(
            "/accounts/pretty",
            (
                '{"userId":9,"displayName":"Grace","isActive":false,'
                '"region":"eu-west","tier":1}'
            ),
        )
    )
    r_pretty.assert_status(StatusCode.OK)
    assert_true("\n" in r_pretty.text())
    assert_true('"userId": 9' in r_pretty.text())

    # 3. Tagged __union + fieldless __enum + OneOf
    var r_ev = client.send(
        _json_post(
            "/events",
            (
                '{"role":"Admin","event":{"type":"created","data":{"id":42,'
                '"label":"launch"}},"target":"shard-0"}'
            ),
        )
    )
    r_ev.assert_status(StatusCode.OK)
    assert_true('"type":"created"' in r_ev.text())
    assert_true('"target":"shard-0"' in r_ev.text())

    # 4. Safe non-trapping MojnDoc + RFC 6901 query_pointer (~1 -> /)
    var r_doc = client.send(
        _json_post(
            "/doc/query",
            '{"user":{"age":34},"meta":{"a/b":"slash-ok"}}',
        )
    )
    r_doc.assert_status(StatusCode.OK)
    assert_equal(r_doc.text(), "34|slash-ok|none")

    # 5. Custom codecs (JsonInlineStr, JsonBytes Base64, JsonRaw verbatim)
    var r_cod = client.send(
        _json_post(
            "/codecs",
            (
                '{"trace_id":"req-0123456789abcdef",'
                '"blob":"aGVsbG8gbW9qbg==","extra":{"k":[1,true,null]}}'
            ),
        )
    )
    r_cod.assert_status(StatusCode.OK)
    var decoded = (
        Mojn[CodecMessage].from_bytes(r_cod.body.as_span()).into_value()
    )
    assert_equal(decoded.trace_id.string_span(), "req-0123456789abcdef")
    assert_equal(decoded.blob.data, Bytes.from_static("hello mojn"))
    assert_equal(decoded.extra.raw, Bytes.from_static('{"k":[1,true,null]}'))

    # 6. Security status mapping: 415 non-JSON, 422 missing field, 400 deny_unknown_fields
    assert_equal(
        client.send(
            _json_post("/accounts", "{}", content_type="text/plain")
        ).status,
        StatusCode.UNSUPPORTED_MEDIA_TYPE,
    )
    assert_equal(
        client.send(
            _json_post("/accounts", '{"userId":1,"region":"us","tier":1}')
        ).status,
        StatusCode.UNPROCESSABLE_CONTENT,
    )
    assert_equal(
        client.send(
            _json_post(
                "/accounts",
                '{"userId":1,"displayName":"X","region":"us","tier":1,"extra":9}',
            )
        ).status,
        StatusCode.BAD_REQUEST,
    )

    # 7. Streaming/materialized MojnNdjson[T] (`application/x-ndjson`)
    var r_nd = client.send(
        _json_post(
            "/ndjson/batch",
            '{"region":"us-east","tier":1}\n{"region":"eu-west","tier":2}\n',
            content_type="application/x-ndjson",
        )
    )
    r_nd.assert_status(StatusCode.OK)
    assert_equal(
        r_nd.text(),
        '{"region":"us-east","tier":1}\n{"region":"eu-west","tier":2}\n',
    )

    # 8. Zero-crypto-duplication MojnJwtClaims[T] (`aud: OneOf[String, List[String]]`)
    var tok_str = signer.sign_claims_json(
        '{"sub":"u-1","tenantId":"acme","aud":"api-v1"}'.as_bytes()
    )
    var auth_h1 = HeaderMap()
    auth_h1.append_validated(
        HeaderId.AUTHORIZATION,
        Bytes(),
        Bytes.copy_from(String("Bearer ", tok_str).as_bytes()),
    )
    var r_me1 = client.get("/me", headers=auth_h1^)
    r_me1.assert_status(StatusCode.OK)
    assert_equal(r_me1.text(), "u-1|acme|str")

    var tok_arr = signer.sign_claims_json(
        '{"sub":"u-2","tenantId":"globex","aud":["svc-a","svc-b"]}'.as_bytes()
    )
    var auth_h2 = HeaderMap()
    auth_h2.append_validated(
        HeaderId.AUTHORIZATION,
        Bytes(),
        Bytes.copy_from(String("Bearer ", tok_arr).as_bytes()),
    )
    var r_me2 = client.get("/me", headers=auth_h2^)
    r_me2.assert_status(StatusCode.OK)
    assert_equal(r_me2.text(), "u-2|globex|list")

    print("mojn_companion example OK")
