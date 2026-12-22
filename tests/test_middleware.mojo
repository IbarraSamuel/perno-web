"""Unit & SimProactor tests for zero-vtable `perno_web.middleware` layers."""

from std.collections import List
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import Duration, FiberIo, SockAddr, StopToken, sim_run
from perno.bytes import Bytes
from perno.spi import EagerIo, Io
from perno.spi import SimProactor
from perno.resilience.io import sleep_stoppable
from perno.service import Service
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
from perno_http.connection_info import ArcConnectionInfo, ConnectionInfo
from perno_tls.config import TlsVersion
from perno_tls.session import TlsConnectionInfo
from perno_web.extract import Extension, RawBytes
from perno_web.middleware import (
    BodyLimitLayer,
    CorsLayer,
    LayeredMakeService,
    RequestId,
    RequestIdLayer,
    SecurityHeadersLayer,
    TimeoutLayer,
    TraceLayer,
)
from perno_web.router import App, Router, WebContext, WebIo
from perno_web.scratch import ResponseScratchPool


def _echo_bytes(var b: RawBytes) -> Bytes:
    return b.bytes.copy()


def _read_req_id_ext(var rid: Extension[RequestId]) -> Bytes:
    return rid.value.id.copy()


def _ok() -> StaticString:
    return "ok"


def _slow_handler(mut ctx: WebContext[WebIo]) raises -> Response:
    sleep_stoppable(ctx.io_ref(), Duration.ms(100), ctx.stop_token)
    return Response.text("finished")


def test_request_id_layer() raises:
    var r = Router()
    r.get("/ok", _ok)
    r.get("/ext", _read_req_id_ext)

    var io = EagerIo()
    var tok = StopToken()

    # Default insert_extension=False: sets response x-request-id, keeps req.extensions empty
    var svc_no_ext = r^.into_service() | RequestIdLayer()
    var r1 = svc_no_ext.call(io, Request.get("/ok"), tok)
    assert_equal(r1.status, StatusCode.OK)
    var rid1 = r1.header(HeaderId.X_REQUEST_ID).value().copy()
    assert_equal(len(rid1), 32)

    # Missing extension when insert_extension=False -> 500
    var r_missing = svc_no_ext.call(io, Request.get("/ext"), tok)
    assert_equal(r_missing.status, StatusCode.INTERNAL_SERVER_ERROR)

    # Forwards valid incoming x-request-id
    var fwd_req = (
        Request.builder()
        .uri("/ok")
        .header(HeaderId.X_REQUEST_ID, "trace-abc-123")
        .build()
    )
    var r2 = svc_no_ext.call(io, fwd_req^, tok)
    assert_equal(
        r2.header(HeaderId.X_REQUEST_ID).value(),
        Bytes.from_static("trace-abc-123"),
    )

    # Opt-in insert_extension=True
    var r_opt = Router()
    r_opt.get("/ext", _read_req_id_ext)
    var svc_ext = r_opt^.into_service() | RequestIdLayer(insert_extension=True)
    var r3 = svc_ext.call(io, Request.get("/ext"), tok)
    assert_equal(r3.status, StatusCode.OK)
    var body_id = r3.take_body().collect(io)
    assert_equal(body_id, r3.header(HeaderId.X_REQUEST_ID).value())


def test_cors_layer_preflight_and_credentials_guard() raises:
    # Forbid wildcard '*' + allow_credentials=True
    var rejected = False
    try:
        _ = CorsLayer.create(allow_any_origin=True, allow_credentials=True)
    except:
        rejected = True
    assert_true(rejected)

    var origins = List[String]()
    origins.append("https://app.example.com")
    var cors = CorsLayer.create(
        allow_origins=origins^,
        allow_credentials=True,
        max_age=Optional(3600),
    )

    var r = Router()
    r.get("/data", _ok)
    var svc = r^.into_service() | cors^
    var io = EagerIo()
    var tok = StopToken()

    # Preflight OPTIONS
    var pf = (
        Request.builder()
        .method("OPTIONS")
        .uri("/data")
        .header("origin", "https://app.example.com")
        .header("access-control-request-method", "GET")
        .build()
    )
    var p_resp = svc.call(io, pf^, tok)
    assert_equal(p_resp.status, StatusCode.NO_CONTENT)
    assert_equal(
        p_resp.header(HeaderId.ACCESS_CONTROL_ALLOW_ORIGIN).value(),
        Bytes.from_static("https://app.example.com"),
    )
    assert_equal(
        p_resp.header(HeaderId.ACCESS_CONTROL_ALLOW_CREDENTIALS).value(),
        Bytes.from_static("true"),
    )
    assert_equal(
        p_resp.header(HeaderId.ACCESS_CONTROL_MAX_AGE).value(),
        Bytes.from_static("3600"),
    )

    # Disallowed origin gets no Allow-Origin header
    var bad_orig = (
        Request.builder()
        .uri("/data")
        .header("origin", "https://evil.example.com")
        .build()
    )
    var b_resp = svc.call(io, bad_orig^, tok)
    assert_false(Bool(b_resp.header(HeaderId.ACCESS_CONTROL_ALLOW_ORIGIN)))


def test_body_limit_layer_propagation_without_extensions() raises:
    var r = Router()
    r.post("/echo", _echo_bytes)
    # Stack BodyLimitLayer OUTER around SecurityHeadersLayer and RequestIdLayer
    var svc = (
        r^.into_service()
        | RequestIdLayer()
        | SecurityHeadersLayer()
        | BodyLimitLayer(16)
    )
    var io = EagerIo()
    var tok = StopToken()

    # 1. Under limit -> 200
    var ok_req = Request.post("/echo", Body.from_static("1234567890"))
    var r_ok = svc.call(io, ok_req^, tok)
    assert_equal(r_ok.status, StatusCode.OK)
    assert_equal(r_ok.take_body().collect(io), Bytes.from_static("1234567890"))

    # 2. Streaming body without Content-Length exceeding 16 bytes -> propagated to RouterService -> 413
    var chunks = List[Bytes]()
    chunks.append(Bytes.from_static("0123456789"))
    chunks.append(Bytes.from_static("abcdefghij"))
    var stream_req = Request.post(
        "/echo", Body.stream(BodyStream.from_chunks(chunks^))
    )
    var r_stream = svc.call(io, stream_req^, tok)
    assert_equal(r_stream.status, StatusCode.PAYLOAD_TOO_LARGE)

    # 3. Oversized Content-Length pre-rejected -> 413
    var cl_req = (
        Request.builder()
        .method("POST")
        .uri("/echo")
        .header(HeaderId.CONTENT_LENGTH, "100")
        .body("small")
        .build()
    )
    var r_cl = svc.call(io, cl_req^, tok)
    assert_equal(r_cl.status, StatusCode.PAYLOAD_TOO_LARGE)


def test_security_headers_and_trace_layers() raises:
    var r = Router()
    r.get("/ok", _ok)
    var svc = r^.into_service() | SecurityHeadersLayer() | TraceLayer()
    var io = EagerIo()
    var tok = StopToken()

    # Plaintext: no HSTS
    var resp1 = svc.call(io, Request.get("/ok"), tok)
    assert_equal(
        resp1.headers.get("x-content-type-options").value(),
        Bytes.from_static("nosniff"),
    )
    assert_equal(
        resp1.headers.get("x-frame-options").value(), Bytes.from_static("DENY")
    )
    assert_equal(
        resp1.headers.get("referrer-policy").value(),
        Bytes.from_static("no-referrer"),
    )
    assert_false(Bool(resp1.headers.get("strict-transport-security")))

    # TLS connection: emits HSTS
    var ci = ArcConnectionInfo.create(
        SockAddr.loopback(1000),
        SockAddr.loopback(443),
        Optional(
            TlsConnectionInfo(
                TlsVersion.TLS_1_3,
                "TLS_AES_128_GCM_SHA256",
                None,
                None,
                False,
                False,
                None,
                None,
                None,
            )
        ),
    )
    var tls_req = Request.builder().uri("/ok").connection_info(ci^).build()
    var resp2 = svc.call(io, tls_req^, tok)
    assert_true(Bool(resp2.headers.get("strict-transport-security")))


def test_timeout_layer_under_sim_proactor() raises:
    def _sim_entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var r = Router()
        r.get("/fast", _ok)
        r.get_ctx("/slow", _slow_handler)
        var svc = r^.into_service() | TimeoutLayer(Duration.ms(20))
        var tok = StopToken()

        var fast_resp = svc.call(io, Request.get("/fast"), tok)
        assert_equal(fast_resp.status, StatusCode.OK)

        var slow_resp = svc.call(io, Request.get("/slow"), tok)
        assert_equal(slow_resp.status, StatusCode.REQUEST_TIMEOUT)
        return True

    var res = sim_run(_sim_entry, seed=1234, strict_fds=True)
    assert_true(res.value)


def test_layered_make_service() raises:
    var app = App()
    app.get("/ok", _ok)
    var stacked = RequestIdLayer() | SecurityHeadersLayer()
    var mk = LayeredMakeService(app^.into_make_service(), stacked^)
    var svc = mk.make_service(0)
    var io = EagerIo()
    var resp = svc.call(io, Request.get("/ok"), StopToken())
    assert_equal(resp.status, StatusCode.OK)
    assert_true(Bool(resp.header(HeaderId.X_REQUEST_ID)))
    assert_equal(
        resp.headers.get("x-content-type-options").value(),
        Bytes.from_static("nosniff"),
    )


def test_scratch_pool_shrink_cap_and_request_id_compact_sizing() raises:
    """Tests P2-5: `ResponseScratchPool` `max_retained_slab_bytes` shrink cap & compact `RequestIdService` pool.
    """
    # 1. High-water oversized slab drops back to baseline slab_size once exceeded
    var pool = ResponseScratchPool(
        slab_size=4096,
        ring_size=2,
        max_retained_slab_bytes=16384,
        epoch_salt=Optional(UInt64(1)),
    )
    assert_equal(pool.total_retained_bytes(), 8192)
    var s0 = pool.acquire_slab(65536)
    assert_true(s0[].capacity() >= 65536)
    # Next slot is still baseline
    _ = pool.acquire_slab(128)
    # Rotating back to slot 0 with small need shrinks it back to slab_size (4096)
    var s0_shrunk = pool.acquire_slab(128)
    assert_equal(s0_shrunk[].capacity(), 4096)
    assert_equal(pool.total_retained_bytes(), 8192)

    # 2. RequestIdService uses a compact 32 x 64 B pool (2 KiB/shard, not 128 KiB/shard)
    var app = App()
    app.get("/ok", _ok)
    var rid_svc = RequestIdLayer().layer(app^.into_service())
    assert_equal(rid_svc._pool.as_mut_ptr()[].slab_size, 64)
    assert_true(rid_svc._pool.as_mut_ptr()[].total_retained_bytes() <= 2048)
    var io = EagerIo()
    var r = rid_svc.call(io, Request.get("/ok"), StopToken())
    assert_equal(r.status, StatusCode.OK)
    assert_equal(len(r.header(HeaderId.X_REQUEST_ID).value()), 32)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
