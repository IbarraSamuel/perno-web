"""Isolated `.mojoc` & `pixi-build-mojo` consumer test for optional `perno_web_mojn`.

Runs strictly against precompiled `.mojoc` packages (`perno_web_mojn.mojoc`,
`perno_web.mojoc`, `mojn.mojoc`, `perno_http.mojoc`, `perno_tls.mojoc`,
`perno.mojoc`) under `mojo run --Werror`, `mojo build --Werror -O3`, and
`alloc_spy == 0` steady-state routed HTTP/1.1 keep-alive verification.
"""

from std.ffi import OwnedDLHandle
from std.memory import MutPointer, Pointer
from std.os import getenv
from std.testing import TestSuite, assert_equal, assert_true

from perno import (
    FiberIo,
    RuntimeConfig,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    sim_run,
)
from perno.bytes import Bytes, BytesMut
from perno.spi import IoGroup
from perno.spi import SimProactor
from perno.sched import RuntimeApp
from perno.service import Service
from perno.spi import Proactor, Runtime, with_default_runtime
from perno_http import (
    Body,
    ClientBuilder,
    DateCache,
    HeaderId,
    HeaderMap,
    Method,
    Request,
    ServerConfig,
    StatusCode,
    Uri,
)
from perno_web import (
    App,
    BodyLimitLayer,
    RequestIdLayer,
    SecurityHeadersLayer,
)
from perno_web.auth import JwtKeyRing, JwtSigner, JwtValidationConfig
from perno_web.openapi import OpenApiBuilder, OpenApiInfo
from perno_web.spi import TestClient, serve_listener
from perno_web_mojn import (
    CaseStyle,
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
    write_mojn_to_bytes_mut,
)


@__annotation(json_attr.camel_case)
@fieldwise_init
struct _MojocOrder(Copyable, Deinitable, Movable):
    var order_id: Int64
    var trace_id: JsonInlineStr[64]
    var ref_key: OneOf[Int, String]
    var extra: JsonRaw


@fieldwise_init
struct _MojocHotDto(Copyable, Deinitable, Movable):
    var id: Int64
    var score: Float64
    var trace_id: JsonInlineStr[64]
    var extra: JsonRaw


def _order_handler(var body: Mojn[_MojocOrder]) -> Mojn[_MojocOrder]:
    return Mojn(body^.into_value())


def _hot_handler(var body: Mojn[_MojocHotDto]) -> Mojn[_MojocHotDto]:
    var v = body^.into_value()
    v.id += Int64(1)
    return Mojn(v^)


def _doc_ptr_handler(var doc: MojnDoc) -> String:
    try:
        var v = doc.query_pointer("/items/0/a~1b")
        if case .some(sp) = v.string_span():
            return String(sp)
        return "err"
    except:
        return "err"


@__annotation(json_attr.camel_case)
@fieldwise_init
struct _MojocClaims(Movable):
    var sub: String
    var aud: OneOf[String, List[String]]


def _mojoc_ndjson_handler(
    var batch: MojnNdjson[_MojocOrder],
) -> MojnNdjson[_MojocOrder]:
    return batch^


def _mojoc_jwt_handler(var auth: MojnJwtClaims[_MojocClaims]) -> String:
    return auth^.into_claims().sub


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


def test_mojoc_mojn_sim_roundtrip() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var app = App()
        app.post("/orders", _order_handler)
        app.post("/doc", _doc_ptr_handler)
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
                var r1 = c.send(
                    io,
                    Request(
                        method=Method.POST,
                        uri=Uri.parse(
                            Bytes.copy_from(
                                String(
                                    "http://127.0.0.1:", addr.port(), "/orders"
                                ).as_bytes()
                            )
                        ),
                        headers=h1^,
                        body=Body.full(
                            Bytes.from_static(
                                '{"orderId":99,"traceId":"t-0123456789abcdef-0123456789abcdef",'
                                '"refKey":"ref-A","extra":{"ok":true}}'
                            )
                        ),
                    ),
                )
                assert_equal(r1.status, StatusCode.OK)
                var b1 = r1.take_body().collect(io)
                assert_true(
                    '"orderId":99' in String(unsafe_from_utf8=b1.as_span())
                )

                var h2 = HeaderMap()
                h2.append_validated(
                    HeaderId.CONTENT_TYPE,
                    Bytes(),
                    Bytes.from_static("application/json"),
                )
                var r2 = c.send(
                    io,
                    Request(
                        method=Method.POST,
                        uri=Uri.parse(
                            Bytes.copy_from(
                                String(
                                    "http://127.0.0.1:", addr.port(), "/doc"
                                ).as_bytes()
                            )
                        ),
                        headers=h2^,
                        body=Body.full(
                            Bytes.from_static('{"items":[{"a/b":"mojoc-ok"}]}')
                        ),
                    ),
                )
                assert_equal(r2.status, StatusCode.OK)
                assert_equal(
                    r2.take_body().collect(io), Bytes.from_static("mojoc-ok")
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
        return True

    assert_true(sim_run(_entry, seed=777, strict_fds=True).into_value())

    # Verify JsonBytes & MojnPretty across .mojoc boundary
    var jb = JsonBytes.from_static("mojoc-bytes")
    var bm = BytesMut(capacity=64)
    write_mojn_to_bytes_mut(jb, bm)
    assert_equal(String(unsafe_from_utf8=bm.as_span()), '"bW9qb2MtYnl0ZXM="')
    var pretty = MojnPretty[_MojocHotDto, 2](
        _MojocHotDto(
            1, 2.5, JsonInlineStr[64].from_str("abc"), JsonRaw.from_str("true")
        )
    )
    var presp = pretty^.into_response()
    assert_equal(presp.status, StatusCode.OK)

    # Verify v0.2 OpenAPI 3.1 + MojnNdjson + MojnJwtClaims across precompiled `.mojoc` boundaries!
    var secret = "mojoc-consumer-jwt-hs256-secret-key"
    var ring = JwtKeyRing.hs256(
        secret.as_bytes(),
        config=JwtValidationConfig(allow_hs256=True, require_exp=False),
    )
    var signer = JwtSigner.hs256(secret.as_bytes())
    var oapi_app = App()
    oapi_app.with_state(ring.copy())
    oapi_app.post("/orders", _order_handler)
    oapi_app.post("/ndjson", _mojoc_ndjson_handler)
    oapi_app.get("/me", _mojoc_jwt_handler)
    var spec = OpenApiBuilder.from_app(
        oapi_app, OpenApiInfo("Mojoc Consumer API", "0.2.0")
    )
    var sdoc = MojnDoc.from_bytes(spec.json_bytes())
    assert_equal(sdoc["openapi"].as_string().value(), "3.1.0")
    var oref = (
        sdoc["paths"]["/orders"]["post"]["requestBody"]["content"][
            "application/json"
        ]["schema"]["$ref"]
        .as_string()
        .value()
    )
    assert_true(oref.startswith("#/components/schemas/"))
    var okey = String(oref[byte=21:])
    assert_equal(
        sdoc["components"]["schemas"][okey]["properties"]["traceId"][
            "maxLength"
        ]
        .as_int64()
        .value(),
        Int64(64),
    )
    assert_equal(
        len(
            sdoc["components"]["schemas"][okey]["properties"]["refKey"]["oneOf"]
        ),
        2,
    )
    var tc = TestClient(oapi_app^.into_service())
    var jwt_tok = signer.sign_claims_json(
        '{"sub":"mojoc-user","aud":["a","b"]}'.as_bytes()
    )
    var auth_h = HeaderMap()
    auth_h.append_validated(
        HeaderId.AUTHORIZATION,
        Bytes(),
        Bytes.copy_from(String("Bearer ", jwt_tok).as_bytes()),
    )
    var me_r = tc.get("/me", headers=auth_h^)
    assert_equal(me_r.status, StatusCode.OK)
    assert_equal(me_r.text(), "mojoc-user")


struct _MojocAllocApp(RuntimeApp):
    comptime Result = Bool
    var spy_active: Bool
    var thread_spy: Bool
    var dl_ptr: MutPointer[OwnedDLHandle, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        spy_active: Bool,
        thread_spy: Bool,
        dl_ptr: MutPointer[OwnedDLHandle, MutUnsafeUntrackedOrigin],
    ):
        self.spy_active = spy_active
        self.thread_spy = thread_spy
        self.dl_ptr = dl_ptr

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        var spy_active = self.spy_active
        var thread_spy = self.thread_spy
        var dl_ptr = self.dl_ptr

        def _entry(
            mut io: FiberIo[P],
        ) raises {imm spy_active, imm thread_spy, var dl_ptr} -> Bool:
            var app = App()
            app.post("/hot", _hot_handler)
            var svc = (
                app^.into_service()
                | RequestIdLayer()
                | SecurityHeadersLayer()
                | BodyLimitLayer(65536)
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
                                "http://127.0.0.1:", addr.port(), "/hot"
                            ).as_bytes()
                        )
                    )
                    var hdrs = HeaderMap()
                    hdrs.append_validated(
                        HeaderId.CONTENT_TYPE,
                        Bytes(),
                        Bytes.from_static("application/json"),
                    )
                    var payload = Bytes.from_static(
                        '{"id":10,"score":9.5,"trace_id":"t-0123456789abcdef-0123456789abcdef","extra":null}'
                    )
                    for _ in range(16):
                        var r = c.send(
                            io,
                            Request(
                                method=Method.POST,
                                uri=uri.copy(),
                                headers=hdrs.copy(),
                                body=Body.full(payload.copy()),
                            ),
                        )
                        assert_equal(r.status, StatusCode.OK)
                        _ = r.take_body().collect(io)

                    if spy_active:
                        var f_reset = dl_ptr[].get_function[NoneType](
                            "perno_alloc_spy_reset"
                        )
                        var f_count = dl_ptr[].get_function[UInt64](
                            "perno_alloc_spy_count"
                        )
                        f_reset()
                        if thread_spy:
                            var f_treset = dl_ptr[].get_function[NoneType](
                                "perno_alloc_spy_thread_reset"
                            )
                            f_treset()
                        for _ in range(64):
                            var resp = c.send(
                                io,
                                Request(
                                    method=Method.POST,
                                    uri=uri.copy(),
                                    headers=hdrs.copy(),
                                    body=Body.full(payload.copy()),
                                ),
                            )
                            assert_equal(resp.status, StatusCode.OK)
                            _ = resp.take_body().collect(io)
                            _ = resp^
                        assert_equal(
                            f_count(),
                            UInt64(0),
                            (
                                "mojoc Mojn[T] consumer steady-state must hit 0"
                                " allocs"
                            ),
                        )
                        if thread_spy:
                            var f_tcount = dl_ptr[].get_function[UInt64](
                                "perno_alloc_spy_thread_count"
                            )
                            assert_equal(
                                f_tcount(),
                                UInt64(0),
                                (
                                    "mojoc Mojn[T] consumer steady-state must"
                                    " hit 0 thread allocs"
                                ),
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
            return True

        return rt.run_fiber(_entry)


def test_mojoc_mojn_live_loopback_alloc_spy() raises:
    var dl = OwnedDLHandle()
    var spy_active = dl.check_symbol(
        "perno_alloc_spy_count"
    ) and dl.check_symbol("perno_alloc_spy_reset")
    var thread_spy = dl.check_symbol(
        "perno_alloc_spy_thread_count"
    ) and dl.check_symbol("perno_alloc_spy_thread_reset")
    if getenv("PERNO_REQUIRE_ALLOC_SPY", "") == "1":
        assert_true(
            spy_active,
            "PERNO_REQUIRE_ALLOC_SPY=1 set but alloc_spy symbols are missing",
        )
    var dl_ptr = Pointer(to=dl).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    var app = _MojocAllocApp(spy_active, thread_spy, dl_ptr)
    assert_true(with_default_runtime(app, RuntimeConfig(num_p_shards=1)))
    _ = dl^


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
