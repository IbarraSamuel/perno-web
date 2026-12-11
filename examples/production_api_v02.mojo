"""Core `perno-web 0.2.0` production batteries example under `SimProactor` (`strict_fds=True`).

Demonstrates (100% `mojn`-free, zero `libcrypto` FFI):
  1. OpenAPI 3.1 generation (`OpenApiBuilder.from_app`) & cached `GET /openapi.json`
  2. Pure-Mojo `HS256` JWT signing & verification (`JwtKeyRing`, `JwtSigner`, `JwtAuth`)
  3. Default-deny `TrustedProxyLayer` (`ClientIp`, `OriginalProto`) & `RateLimitLayer`
  4. Zero-body-buffering `CsrfLayer` (`CsrfToken`) & `SessionLayer` (`InMemorySessionStore`)
  5. All-shard TSan-clean Prometheus `/metrics` (`MetricsRegistry`, `MetricsLayer`)
  6. Streaming NDJSON (`Ndjson[T]`, `NdjsonResponse.spawn_ctx`) under `TimeoutLayer`
"""

from std.collections import Array, List
from std.testing import assert_equal, assert_true

from perno import Duration, FiberIo, SockAddr, StopToken, sim_run
from perno.bytes import Bytes
from perno.service import Service
from perno.spi import Send, SimProactor
from perno_http import (
    ArcConnectionInfo,
    Body,
    HeaderId,
    Method,
    Request,
    Response,
    StatusCode,
    Uri,
)
from perno_web import (
    App,
    Json,
    Path,
    Router,
    TimeoutLayer,
    WebContext,
)
from perno_web.auth import (
    JwtAuth,
    JwtKeyRing,
    JwtSigner,
    JwtValidationConfig,
)
from perno_web.metrics import MetricsLayer, MetricsRegistry
from perno_web.openapi import OpenApiBuilder, OpenApiInfo
from perno_web.security import (
    ClientIp,
    CsrfConfig,
    CsrfLayer,
    CsrfToken,
    OriginalProto,
    RateLimitConfig,
    RateLimitLayer,
    TrustedProxyConfig,
    TrustedProxyLayer,
)
from perno_web.session import (
    CookieKeyRing,
    InMemorySessionStore,
    Session,
    SessionConfig,
    SessionLayer,
)
from perno_web.spi import WebIo
from perno_web.stream import Ndjson, NdjsonResponse, NdjsonSender


@fieldwise_init
struct ApiClaims(Defaultable, Deinitable, Movable, Send):
    var sub: String
    var iss: String
    var exp: Int64

    def __init__(out self):
        self.sub = String()
        self.iss = String()
        self.exp = 0


@fieldwise_init
struct ProfileOut(Deinitable, Movable, Send):
    var id: Int
    var sub: String
    var client_ip: String
    var proto: StaticString


@fieldwise_init
struct LogEvent(Defaultable, Deinitable, Movable, Send):
    var seq: Int
    var msg: String

    def __init__(out self):
        self.seq = 0
        self.msg = String()


def _extract_cookie(resp: Response, name: StringSpan) -> String:
    var vals = List[Bytes]()
    resp.headers.get_all_into(HeaderId.SET_COOKIE, vals)
    var prefix = String(name, "=")
    var psp = prefix.as_bytes()
    for i in range(len(vals)):
        var sp = vals[i].as_span()
        if len(sp) >= len(psp):
            var ok = True
            for j in range(len(psp)):
                if sp[j] != psp[j]:
                    ok = False
                    break
            if ok:
                var end = len(psp)
                while end < len(sp) and sp[end] != UInt8(ord(";")):
                    end += 1
                return String(
                    unsafe_from_utf8=sp.unsafe_subspan(
                        offset=len(psp), length=end - len(psp)
                    )
                )
    return String()


def main() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        # Fix deterministic virtual wall clock for JWT `exp` validation.
        var p = io.proactor_ptr()
        var target_secs: Int64 = 1_700_000_500
        p[].set_wall_clock_skew_ns(
            target_secs * Int64(1_000_000_000) - p[].wall_now_ns()
        )

        # 1. Configure pure-Mojo JWT verifier + metrics + sessions + security layers
        var jwt_secret = "perno-web-v02-example-hs256-secret-key-32b!"
        var jwt_ring = JwtKeyRing.hs256(
            jwt_secret.as_bytes(),
            kid="k1",
            config=JwtValidationConfig(
                allow_hs256=True,
                require_exp=True,
                expected_iss=Optional(String("perno-example")),
            ),
        )
        var metrics = MetricsRegistry()
        var cookie_secret = Array[UInt8, 32](fill=UInt8(0x42))
        var cookie_keys = CookieKeyRing(Span(cookie_secret), kid="c1")
        var session_store = InMemorySessionStore(max_sessions=64)

        var r = Router()

        def _profile(
            var id: Path[Int],
            var auth: JwtAuth[ApiClaims],
            var cip: ClientIp,
            var proto: OriginalProto,
        ) -> Json[ProfileOut]:
            return Json(
                ProfileOut(
                    id.value, auth.claims.sub, String(cip.addr), proto.as_str()
                )
            )

        def _csrf_token(var tok: CsrfToken, var sess: Session) -> String:
            try:
                sess.insert("seen", "1")
            except:
                pass
            return tok.token

        def _ingest_ndjson(var batch: Ndjson[LogEvent]) -> Ndjson[LogEvent]:
            return batch^

        def _stream_ndjson(mut ctx: WebContext[WebIo]) raises -> NdjsonResponse:
            def _prod(mut wio: WebIo, mut tx: NdjsonSender[LogEvent]) raises:
                for i in range(3):
                    tx.send(wio, LogEvent(i, String("tick-", i)))

            return NdjsonResponse.spawn_ctx[LogEvent](ctx, _prod)

        r.get("/users/{id}", _profile)
        r.get("/csrf", _csrf_token)
        r.post("/logs", _ingest_ndjson)
        r.get_ctx("/logs/stream", _stream_ndjson)

        var app = App(r^)
        app.with_state(jwt_ring^)
        app.with_metrics(metrics)

        # 2. Build startup-only OpenAPI 3.1 spec & mount cached GET /openapi.json
        var spec = OpenApiBuilder.from_app(
            app,
            OpenApiInfo(String("Perno v0.2 Production API"), String("0.2.0")),
        )
        spec.mount(app)

        var proxy_cfg = TrustedProxyConfig()
        proxy_cfg.trust_cidr("10.0.0.0/8")

        var rl_cfg = RateLimitConfig(
            rate_per_sec=100.0,
            burst=20,
            max_entries=1024,
            metrics=Optional(metrics.copy()),
        )
        var csrf_cfg = CsrfConfig(
            Span(cookie_secret), cookie_name=String("csrf_dev"), secure=False
        )
        var sess_cfg = SessionConfig(
            cookie_name=String("sid_dev"),
            secure=False,
            ttl=Duration.secs(300),
            key_ring=Optional(cookie_keys.copy()),
        )

        var svc = (
            app^.into_service()
            | SessionLayer(session_store.copy(), sess_cfg)
            | CsrfLayer(csrf_cfg)
            | RateLimitLayer(rl_cfg)
            | TrustedProxyLayer(proxy_cfg)
            | TimeoutLayer(Duration.secs(5))
            | MetricsLayer(
                metrics, scrape_path=Optional(StaticString("/metrics"))
            )
        )

        var tok = StopToken()
        var proxy_peer = SockAddr.parse_ip("10.0.0.1", 50000)
        var local_addr = SockAddr.parse_ip("127.0.0.1", 8080)

        # 3. Signed JWT request through TrustedProxy -> resolves 198.51.100.9 + https
        var signer = JwtSigner.hs256(jwt_secret.as_bytes(), kid="k1")
        var jwt = signer.sign(
            ApiClaims(String("alice"), String("perno-example"), 1_700_001_000)
        )
        var req_prof = Request(
            Method.GET, Uri.parse(Bytes.from_static("/users/7"))
        )
        req_prof.connection_info = Optional(
            ArcConnectionInfo.create(proxy_peer, local_addr)
        )
        req_prof.headers.append(
            HeaderId.X_FORWARDED_FOR, "198.51.100.9, 10.0.0.2"
        )
        req_prof.headers.append(HeaderId.X_FORWARDED_PROTO, "https")
        req_prof.headers.append(
            HeaderId.AUTHORIZATION,
            Bytes.copy_from(String("Bearer ", jwt).as_bytes()),
        )
        var resp_prof = svc.call(io, req_prof^, tok)
        assert_equal(resp_prof.status, StatusCode.OK)
        var prof_json = String(
            unsafe_from_utf8=resp_prof.take_body().collect(io).as_span()
        )
        assert_true('"sub":"alice"' in prof_json)
        assert_true("198.51.100.9" in prof_json)
        assert_true('"proto":"https"' in prof_json)

        # 4. Obtain CSRF cookie + BREACH-masked token + session cookie, then POST NDJSON
        var resp_csrf = svc.call(
            io, Request(Method.GET, Uri.parse(Bytes.from_static("/csrf"))), tok
        )
        assert_equal(resp_csrf.status, StatusCode.OK)
        var csrf_cookie = _extract_cookie(resp_csrf, "csrf_dev")
        var csrf_hdr_tok = String(
            unsafe_from_utf8=resp_csrf.take_body().collect(io).as_span()
        )

        var req_nd = Request(
            Method.POST,
            Uri.parse(Bytes.from_static("/logs")),
            body=Body.full(
                Bytes.from_static(
                    '{"seq":1,"msg":"hello"}\n{"seq":2,"msg":"v02"}\n'
                )
            ),
        )
        req_nd.headers.append(HeaderId.CONTENT_TYPE, "application/x-ndjson")
        req_nd.headers.append(
            HeaderId.COOKIE,
            Bytes.copy_from(String("csrf_dev=", csrf_cookie).as_bytes()),
        )
        req_nd.headers.append("x-csrf-token", csrf_hdr_tok)
        req_nd.headers.append(HeaderId.SEC_FETCH_SITE, "same-origin")
        var resp_nd = svc.call(io, req_nd^, tok)
        assert_equal(resp_nd.status, StatusCode.OK)
        var nd_body = String(
            unsafe_from_utf8=resp_nd.take_body().collect(io).as_span()
        )
        assert_true('"msg":"v02"' in nd_body)

        # 5. Streaming NDJSON response through TimeoutLayer
        var resp_stream = svc.call(
            io,
            Request(Method.GET, Uri.parse(Bytes.from_static("/logs/stream"))),
            tok,
        )
        assert_equal(resp_stream.status, StatusCode.OK)
        var stream_txt = String(
            unsafe_from_utf8=resp_stream.take_body().collect(io).as_span()
        )
        assert_true('"tick-2"' in stream_txt)

        # 6. Verify OpenAPI 3.1 JSON & Prometheus /metrics
        var resp_oa = svc.call(
            io,
            Request(Method.GET, Uri.parse(Bytes.from_static("/openapi.json"))),
            tok,
        )
        assert_equal(resp_oa.status, StatusCode.OK)
        var oa_txt = String(
            unsafe_from_utf8=resp_oa.take_body().collect(io).as_span()
        )
        assert_true('"openapi":"3.1.0"' in oa_txt)
        assert_true('"/users/{id}"' in oa_txt)

        var resp_met = svc.call(
            io,
            Request(Method.GET, Uri.parse(Bytes.from_static("/metrics"))),
            tok,
        )
        assert_equal(resp_met.status, StatusCode.OK)
        var prom_txt = String(
            unsafe_from_utf8=resp_met.take_body().collect(io).as_span()
        )
        assert_true("perno_web_routes_matched_total" in prom_txt)
        assert_true("perno_web_request_duration_seconds_count" in prom_txt)

        svc.on_shard_shutdown(io)
        return True

    var res = sim_run(_entry, seed=2026, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)
    print("production_api_v02 example OK")
