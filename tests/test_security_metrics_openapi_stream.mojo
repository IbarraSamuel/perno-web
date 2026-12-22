"""Comprehensive tests for `perno_web.{security, metrics, openapi, stream}`."""

from std.collections import Array, Dict, List, Span
from std.sys import size_of
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import Duration, FiberIo, SockAddr, StopToken, sim_run
from perno.bytes import Bytes, BytesMut
from perno.service import Service
from perno.spi import Send, SimProactor
from perno_http import (
    ArcConnectionInfo,
    Body,
    BodyChannel,
    BodyStream,
    HeaderId,
    HeaderMap,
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
    Query,
    Rejection,
    Router,
    TimeoutLayer,
    WebContext,
    WebErrorCode,
)
from perno_web.router import RouterService
from perno_web.auth import ApiKeyAuth, BearerAuth
from perno_web.metrics import MetricsLayer, MetricsRegistry, WebRuntimeStats
from perno_web.openapi import (
    OpenApiBuilder,
    OpenApiDocsConfig,
    OpenApiDocsRouter,
    OpenApiInfo,
    OpenApiSpec,
)
from perno_web.security import (
    RATE_LIMIT_DEFAULT_MAX_ENTRIES,
    ClientIp,
    CsrfConfig,
    CsrfLayer,
    CsrfToken,
    OriginalProto,
    RateLimitAlgorithm,
    RateLimitConfig,
    RateLimitKeyKind,
    RateLimitLayer,
    TrustedProxyConfig,
    TrustedProxyLayer,
    _RateLimitTable,
    _rl_siphash13,
    resolve_client_ip,
    verify_csrf_form_token,
)
from perno_web.spi import (
    OpenApiInput,
    OpenApiOutput,
    OpenApiSchema,
    RouteSchema,
    SchemaRegistry,
    WebIo,
)
from perno_web.stream import (
    Ndjson,
    NdjsonLineReader,
    NdjsonResponse,
    NdjsonSender,
    NdjsonStream,
    is_ndjson_content_type,
)


# ===-----------------------------------------------------------------------===#
# 1. TrustedProxyLayer + ClientIp + OriginalProto
# ===-----------------------------------------------------------------------===#


def test_trusted_proxy_default_deny_peeling_and_v4_unmap() raises:
    var peer_proxy = SockAddr.parse_ip("10.0.0.1", 443)
    var peer_v4_mapped = SockAddr.parse_ip("::ffff:10.0.0.1", 443)
    var spoof_hdrs = HeaderMap()
    spoof_hdrs.append(
        HeaderId.X_FORWARDED_FOR, "203.0.113.5, 198.51.100.7, 10.0.0.2"
    )
    spoof_hdrs.append(HeaderId.X_FORWARDED_PROTO, "https")

    # 1. Default-deny: empty allowlist MUST ignore spoofed proxy headers!
    var default_cfg = TrustedProxyConfig()
    var ip_deny, proto_deny = resolve_client_ip(
        peer_proxy, False, spoof_hdrs, default_cfg
    )
    assert_true("10.0.0.1" in String(ip_deny))
    assert_false(proto_deny)

    # 2. Explicit CIDR allowlist peels right-to-left & stops at first untrusted hop!
    var cfg = TrustedProxyConfig(max_hops=8)
    cfg.trust_cidr("10.0.0.0/8")
    cfg.trust_cidr("192.168.0.0/16")
    var ip_peeled, proto_peeled = resolve_client_ip(
        peer_proxy, False, spoof_hdrs, cfg
    )
    assert_true("198.51.100.7" in String(ip_peeled))
    assert_true(proto_peeled)

    # 3. IPv4-mapped IPv6 peer `::ffff:10.0.0.1` unmapped before CIDR check + RFC 7239 Forwarded
    var fwd_hdrs = HeaderMap()
    fwd_hdrs.append(
        "forwarded",
        (
            'for=203.0.113.99, for="198.51.100.9:54321";proto=https,'
            ' for="[::ffff:10.0.0.5]"'
        ),
    )
    var ip_fwd, proto_fwd = resolve_client_ip(
        peer_v4_mapped, False, fwd_hdrs, cfg
    )
    assert_true("198.51.100.9" in String(ip_fwd))
    assert_true(proto_fwd)

    # 4. max_hops cap bounds peeling depth
    var hop_cfg = TrustedProxyConfig(max_hops=1)
    hop_cfg.trust_cidr("10.0.0.0/8")
    var ip_cap, _ = resolve_client_ip(peer_proxy, False, spoof_hdrs, hop_cfg)
    assert_true("10.0.0.2" in String(ip_cap))

    # 4b. Multi-header X-Forwarded-For / X-Forwarded-Proto spoofing regression (RFC 9110 §5.3):
    # Client sends spoofed XFF/XFP first; trusted proxy appends second XFF/XFP header line.
    var multi_hdrs = HeaderMap()
    multi_hdrs.append(HeaderId.X_FORWARDED_FOR, "203.0.113.1")
    multi_hdrs.append(HeaderId.X_FORWARDED_FOR, "198.51.100.88, 10.0.0.4")
    multi_hdrs.append(HeaderId.X_FORWARDED_PROTO, "http")
    multi_hdrs.append(HeaderId.X_FORWARDED_PROTO, "https")
    var ip_multi, proto_multi = resolve_client_ip(
        peer_proxy, False, multi_hdrs, cfg
    )
    assert_true("198.51.100.88" in String(ip_multi))
    assert_true(proto_multi)

    # Multi-header Forwarded + >16 leading spoofed hops cannot evict proxy-appended hop
    var flood_hdrs = HeaderMap()
    flood_hdrs.append(
        HeaderId.X_FORWARDED_FOR,
        (
            "203.0.113.1, 203.0.113.2, 203.0.113.3, 203.0.113.4, 203.0.113.5,"
            " 203.0.113.6, 203.0.113.7, 203.0.113.8, 203.0.113.9, 203.0.113.10,"
            " 203.0.113.11, 203.0.113.12, 203.0.113.13, 203.0.113.14,"
            " 203.0.113.15, 203.0.113.16, 203.0.113.17"
        ),
    )
    flood_hdrs.append(HeaderId.X_FORWARDED_FOR, "198.51.100.77, 10.0.0.3")
    var ip_flood, _ = resolve_client_ip(peer_proxy, False, flood_hdrs, cfg)
    assert_true("198.51.100.77" in String(ip_flood))

    # 5. Full TrustedProxyLayer middleware + ClientIp/OriginalProto extractors
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var r = Router()

        def _h(var cip: ClientIp, var proto: OriginalProto) -> String:
            return String(String(cip.addr), "|", proto.as_str())

        r.get("/who", _h)
        var tcfg = TrustedProxyConfig()
        tcfg.trust_cidr("10.0.0.0/8")
        var app = App(r^)
        var svc = TrustedProxyLayer(tcfg).layer(app^.into_service())
        var req = Request(Method.GET, Uri.parse(Bytes.from_static("/who")))
        req.connection_info = Optional(
            ArcConnectionInfo.create(
                SockAddr.parse_ip("::ffff:10.0.0.1", 50000),
                SockAddr.parse_ip("127.0.0.1", 8080),
            )
        )
        req.headers.append(HeaderId.X_FORWARDED_FOR, "198.51.100.42, 10.0.0.9")
        req.headers.append(HeaderId.X_FORWARDED_PROTO, "https")
        var resp = svc.call(io, req^, StopToken())
        assert_equal(resp.status, StatusCode.OK)
        var body_txt = String(
            unsafe_from_utf8=resp.take_body().collect(io).as_span()
        )
        assert_true("198.51.100.42" in body_txt)
        assert_true("|https" in body_txt)
        svc.on_shard_shutdown(io)
        return True

    var res = sim_run(_entry, seed=401, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)


# ===-----------------------------------------------------------------------===#
# 2. RateLimitLayer (GCRA & TokenBucket DST Virtual Clock + LRU + Shared Striped)
# ===-----------------------------------------------------------------------===#


def test_rate_limit_layer_gcra_token_bucket_lru_and_metrics() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var metrics = MetricsRegistry()
        var r = Router()

        def _ok() -> String:
            return String("ok")

        r.get("/ping", _ok)
        var app = App(r^)
        var rl_cfg = RateLimitConfig(
            rate_per_sec=2.0,
            burst=2,
            algorithm=RateLimitAlgorithm.GCRA,
            key_kind=RateLimitKeyKind.CLIENT_IP,
            max_entries=16,
            shared_across_shards=False,
            metrics=Optional(metrics.copy()),
        )
        var svc = RateLimitLayer(rl_cfg).layer(app^.into_service())
        var tok = StopToken()
        var peer = SockAddr.parse_ip("198.51.100.1", 12345)
        var local = SockAddr.parse_ip("127.0.0.1", 8080)

        # Burst of 2 allowed with X-RateLimit-* headers
        for _ in range(2):
            var req = Request(Method.GET, Uri.parse(Bytes.from_static("/ping")))
            req.connection_info = Optional(
                ArcConnectionInfo.create(peer, local)
            )
            var resp = svc.call(io, req^, tok)
            assert_equal(resp.status, StatusCode.OK)
            assert_true(Bool(resp.headers.get_span("x-ratelimit-limit")))
            assert_true(Bool(resp.headers.get_span("x-ratelimit-remaining")))
            resp.take_body().abort()

        # 3rd immediate request -> 429 Too Many Requests + Retry-After
        var req3 = Request(Method.GET, Uri.parse(Bytes.from_static("/ping")))
        req3.connection_info = Optional(ArcConnectionInfo.create(peer, local))
        var resp3 = svc.call(io, req3^, tok)
        assert_equal(resp3.status, StatusCode.TOO_MANY_REQUESTS)
        assert_true(Bool(resp3.headers.get_span(HeaderId.RETRY_AFTER)))
        resp3.take_body().abort()
        assert_equal(metrics.snapshot().rate_limited_count, UInt64(1))

        # Advance virtual clock 600ms (> 500ms emission interval for 2 req/s) -> allowed!
        io.io_sleep_ns(UInt64(600_000_000))
        var req4 = Request(Method.GET, Uri.parse(Bytes.from_static("/ping")))
        req4.connection_info = Optional(ArcConnectionInfo.create(peer, local))
        var resp4 = svc.call(io, req4^, tok)
        assert_equal(resp4.status, StatusCode.OK)
        resp4.take_body().abort()

        # Key-flood LRU eviction under max_entries=16: 64 unique IPs succeed cleanly
        for i in range(64):
            var flood_ip = SockAddr.ipv4(UInt32(0x0A000001 + i), 1000)
            var reqf = Request(
                Method.GET, Uri.parse(Bytes.from_static("/ping"))
            )
            reqf.connection_info = Optional(
                ArcConnectionInfo.create(flood_ip, local)
            )
            var respf = svc.call(io, reqf^, tok)
            assert_equal(respf.status, StatusCode.OK)
            respf.take_body().abort()

        svc.on_shard_shutdown(io)

        # TokenBucket + shared_across_shards=True mode
        var r2 = Router()
        r2.get("/tb", _ok)
        var app2 = App(r2^)
        var tb_cfg = RateLimitConfig(
            rate_per_sec=1.0,
            burst=1,
            algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
            key_kind=RateLimitKeyKind.HEADER,
            header_name=String("x-tenant"),
            max_entries=32,
            shared_across_shards=True,
        )
        var svc2 = RateLimitLayer(tb_cfg).layer(app2^.into_service())
        var req_tb1 = Request(Method.GET, Uri.parse(Bytes.from_static("/tb")))
        req_tb1.headers.append("x-tenant", "acme")
        var resp_tb1 = svc2.call(io, req_tb1^, tok)
        assert_equal(resp_tb1.status, StatusCode.OK)
        resp_tb1.take_body().abort()

        var req_tb2 = Request(Method.GET, Uri.parse(Bytes.from_static("/tb")))
        req_tb2.headers.append("x-tenant", "acme")
        var resp_tb2 = svc2.call(io, req_tb2^, tok)
        assert_equal(resp_tb2.status, StatusCode.TOO_MANY_REQUESTS)
        resp_tb2.take_body().abort()

        svc2.on_shard_shutdown(io)
        return True

    var res = sim_run(_entry, seed=402, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)


# ===-----------------------------------------------------------------------===#
# 3. CsrfLayer (Zero-Body-Buffering on Streaming/Multipart, BREACH Mask, Dev/Prod)
# ===-----------------------------------------------------------------------===#


def _extract_set_cookie_val(
    resp: Response, name: StringSpan
) -> Optional[String]:
    var vals = List[Bytes]()
    resp.headers.get_all_into(HeaderId.SET_COOKIE, vals)
    var pref = String(name, "=")
    var psp = pref.as_bytes()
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
                return Optional(
                    String(
                        unsafe_from_utf8=sp.unsafe_subspan(
                            offset=len(psp), length=end - len(psp)
                        )
                    )
                )
    return None


def test_csrf_layer_breach_mask_and_zero_body_buffering() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var secret = Array[UInt8, 32](fill=UInt8(0x5A))
        # Verify production defaults: __Host-csrf + Secure=True
        var prod_cfg = CsrfConfig(Span(secret))
        assert_equal(prod_cfg.cookie_name, "__Host-csrf")
        assert_true(prod_cfg.secure)

        # Dev/non-TLS configuration
        var dev_cfg = CsrfConfig(
            Span(secret), cookie_name=String("csrf_token"), secure=False
        )

        var r = Router()

        def _h_get(var tok: CsrfToken) -> String:
            return tok.token

        def _h_post_stream(mut ctx: WebContext[WebIo]) raises -> String:
            # Verify CsrfLayer NEVER buffered the streaming multipart/octet body!
            var body = ctx.take_body()
            assert_true(body.is_stream())
            var data = body^.collect(ctx.io_ref())
            return String("streamed:", len(data))

        def _h_form_check(var csrf: CsrfToken) -> String:
            var ok = verify_csrf_form_token(csrf, csrf.token)
            var bad = verify_csrf_form_token(csrf, "not-a-valid-token")
            return String("ok=", ok, ",bad=", bad)

        r.get("/form", _h_get)
        r.post_ctx("/upload", _h_post_stream)
        r.post("/check-helper", _h_form_check)
        var app = App(r^)
        var svc = CsrfLayer(dev_cfg).layer(app^.into_service())
        var tok = StopToken()

        # 1. GET /form issues signed CSRF cookie + BREACH XOR-masked token1
        var resp1 = svc.call(
            io, Request(Method.GET, Uri.parse(Bytes.from_static("/form"))), tok
        )
        assert_equal(resp1.status, StatusCode.OK)
        var cookie_val = _extract_set_cookie_val(resp1, "csrf_token").value()
        var masked_tok1 = String(
            unsafe_from_utf8=resp1.take_body().collect(io).as_span()
        )

        # 2. Second GET with same cookie returns a DIFFERENT XOR-masked token2 (BREACH defense!)
        var req2 = Request(Method.GET, Uri.parse(Bytes.from_static("/form")))
        req2.headers.append(
            HeaderId.COOKIE,
            Bytes.copy_from(String("csrf_token=", cookie_val).as_bytes()),
        )
        var resp2 = svc.call(io, req2^, tok)
        var masked_tok2 = String(
            unsafe_from_utf8=resp2.take_body().collect(io).as_span()
        )
        assert_true(masked_tok1 != masked_tok2)

        # 3. POST without X-CSRF-Token -> 403 Forbidden
        var req_nohdr = Request(
            Method.POST, Uri.parse(Bytes.from_static("/upload"))
        )
        req_nohdr.headers.append(
            HeaderId.COOKIE,
            Bytes.copy_from(String("csrf_token=", cookie_val).as_bytes()),
        )
        var resp_nohdr = svc.call(io, req_nohdr^, tok)
        assert_equal(resp_nohdr.status, StatusCode.FORBIDDEN)
        resp_nohdr.take_body().abort()

        # 4. POST with Sec-Fetch-Site: cross-site -> 403 Forbidden even with valid token!
        var req_xsite = Request(
            Method.POST, Uri.parse(Bytes.from_static("/upload"))
        )
        req_xsite.headers.append(
            HeaderId.COOKIE,
            Bytes.copy_from(String("csrf_token=", cookie_val).as_bytes()),
        )
        req_xsite.headers.append("x-csrf-token", masked_tok1)
        req_xsite.headers.append(HeaderId.SEC_FETCH_SITE, "cross-site")
        var resp_xsite = svc.call(io, req_xsite^, tok)
        assert_equal(resp_xsite.status, StatusCode.FORBIDDEN)
        resp_xsite.take_body().abort()

        # 5. Streaming POST with valid X-CSRF-Token + Sec-Fetch-Site: same-origin -> body stays Body.Stream!
        var chunks = List[Bytes]()
        chunks.append(Bytes.from_static("chunk-one-"))
        chunks.append(Bytes.from_static("chunk-two"))
        var stream_body = Body.stream(BodyStream.from_chunks(chunks^))
        var req_ok = Request(
            Method.POST,
            Uri.parse(Bytes.from_static("/upload")),
            body=stream_body^,
        )
        req_ok.headers.append(
            HeaderId.CONTENT_TYPE, "multipart/form-data; boundary=abc"
        )
        req_ok.headers.append(
            HeaderId.COOKIE,
            Bytes.copy_from(String("csrf_token=", cookie_val).as_bytes()),
        )
        req_ok.headers.append("x-csrf-token", masked_tok1)
        req_ok.headers.append(HeaderId.SEC_FETCH_SITE, "same-origin")
        var resp_ok = svc.call(io, req_ok^, tok)
        assert_equal(resp_ok.status, StatusCode.OK)
        assert_equal(
            String(unsafe_from_utf8=resp_ok.take_body().collect(io).as_span()),
            "streamed:19",
        )

        # 6. Explicit verify_csrf_form_token helper works for token2 as well
        var req_h = Request(
            Method.POST, Uri.parse(Bytes.from_static("/check-helper"))
        )
        req_h.headers.append(
            HeaderId.COOKIE,
            Bytes.copy_from(String("csrf_token=", cookie_val).as_bytes()),
        )
        req_h.headers.append("x-csrf-token", masked_tok2)
        var resp_h = svc.call(io, req_h^, tok)
        assert_equal(resp_h.status, StatusCode.OK)
        assert_equal(
            String(unsafe_from_utf8=resp_h.take_body().collect(io).as_span()),
            "ok=True,bad=False",
        )

        svc.on_shard_shutdown(io)
        return True

    var res = sim_run(_entry, seed=403, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)


# ===-----------------------------------------------------------------------===#
# 4. All-Shard MetricsRegistry + Prometheus Scrape + RouterService Footprint
# ===-----------------------------------------------------------------------===#


def test_metrics_all_shard_aggregation_and_prometheus() raises:
    assert_true(size_of[RouterService]() <= 256)

    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var reg = MetricsRegistry()
        # Simulate activity across shards 0..7
        for sh in range(8):
            reg.record_match(sh)
            reg.record_response(sh, StatusCode.OK, UInt64((sh + 1) * 1_000_000))
            if sh % 2 == 0:
                reg.record_ws_upgrade(sh)
                reg.record_sse_open(sh)
                reg.record_static_file(sh)
                reg.record_compressed(sh)
                reg.record_tls_handshake(sh, resumed=True)
            else:
                reg.record_not_found(sh)
                reg.record_method_not_allowed(sh)
                reg.record_rejection(sh)
                reg.record_bomb_blocked(sh)
                reg.record_rate_limited(sh)
                reg.record_tls_handshake(sh, resumed=False)

        var snap = reg.snapshot()
        assert_equal(snap.routes_matched, UInt64(8))
        assert_equal(snap.status_2xx, UInt64(8))
        assert_equal(snap.ws_upgrades, UInt64(4))
        assert_equal(snap.sse_streams_opened, UInt64(4))
        assert_equal(snap.static_files_served, UInt64(4))
        assert_equal(snap.responses_compressed, UInt64(4))
        assert_equal(snap.not_found_count, UInt64(4))
        assert_equal(snap.method_not_allowed_count, UInt64(4))
        assert_equal(snap.rejections_count, UInt64(4))
        assert_equal(snap.decompression_bombs_blocked, UInt64(4))
        assert_equal(snap.rate_limited_count, UInt64(4))
        assert_equal(snap.tls_handshakes_total, UInt64(8))
        assert_equal(snap.tls_handshakes_resumed, UInt64(4))
        assert_equal(snap.latency_count, UInt64(8))
        assert_true(snap.latency_sum_ns > 0)

        # Wire MetricsLayer with /metrics scrape endpoint on an App
        var r = Router()

        def _hello() -> String:
            return String("hi")

        r.get("/hello", _hello)
        var app = App(r^)
        app.with_metrics(reg)
        var svc = MetricsLayer(
            reg, scrape_path=Optional(StaticString("/metrics"))
        ).layer(app^.into_service())
        var tok = StopToken()

        var r1 = svc.call(
            io, Request(Method.GET, Uri.parse(Bytes.from_static("/hello"))), tok
        )
        assert_equal(r1.status, StatusCode.OK)
        r1.take_body().abort()

        var r404 = svc.call(
            io, Request(Method.GET, Uri.parse(Bytes.from_static("/nope"))), tok
        )
        assert_equal(r404.status, StatusCode.NOT_FOUND)
        r404.take_body().abort()

        var rmet = svc.call(
            io,
            Request(Method.GET, Uri.parse(Bytes.from_static("/metrics"))),
            tok,
        )
        assert_equal(rmet.status, StatusCode.OK)
        var ct = String(
            unsafe_from_utf8=rmet.headers.get_span(
                HeaderId.CONTENT_TYPE
            ).value()
        )
        assert_true("text/plain" in ct)
        var text = String(
            unsafe_from_utf8=rmet.take_body().collect(io).as_span()
        )
        assert_true("perno_web_routes_matched_total 9" in text)
        assert_true("perno_web_not_found_total 5" in text)
        assert_true("perno_web_ws_upgrades_total 4" in text)
        assert_true(
            'perno_web_request_duration_seconds_bucket{le="+Inf"} 10' in text
        )
        assert_true("perno_web_request_duration_seconds_sum " in text)
        assert_true("perno_web_request_duration_seconds_count 10" in text)

        svc.on_shard_shutdown(io)
        return True

    var res = sim_run(_entry, seed=404, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)


# ===-----------------------------------------------------------------------===#
# 5. OpenAPI 3.1 Builder, Raw Schema Hook, Cycle/Depth Guards, & CSP Docs UI
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _ItemPath(Defaultable, Deinitable, Movable, Send):
    var id: Int

    def __init__(out self):
        self.id = 0


@fieldwise_init
struct _SearchQ(Defaultable, Deinitable, Movable, Send):
    var q: String
    var limit: Optional[Int]

    def __init__(out self):
        self.q = String()
        self.limit = None


@fieldwise_init
struct _CreateIn(Defaultable, Deinitable, Movable, Send):
    var title: String
    var tags: List[String]

    def __init__(out self):
        self.title = String()
        self.tags = List[String]()


@fieldwise_init
struct _CreateOut(Copyable, Defaultable, Deinitable, Movable, Send):
    var id: Int
    var ok: Bool

    def __init__(out self):
        self.id = 0
        self.ok = True


struct _MojnMockSchema(Deinitable, Movable, OpenApiSchema):
    """Simulates `perno_web_mojn` registering a wire-accurate raw JSON schema.
    """

    var x: Int

    def __init__(out self):
        self.x = 0

    @staticmethod
    def openapi_schema(mut reg: SchemaRegistry) -> String:
        return reg.register_raw_schema(
            "MojnCustomDto",
            '{"type":"object","properties":{"renamed_id":{"type":"integer"}},"required":["renamed_id"]}'
            .as_bytes(),
        )


struct _CyclicNode(Deinitable, Movable, OpenApiSchema):
    """Simulates a self-referential schema verifying `visiting` cycle guard."""

    var v: Int

    def __init__(out self):
        self.v = 0

    @staticmethod
    def openapi_schema(mut reg: SchemaRegistry) -> String:
        if reg.has_schema("CyclicNode") or reg.is_visiting("CyclicNode"):
            return String('{"$ref":"#/components/schemas/CyclicNode"}')
        reg.begin_visiting("CyclicNode")
        var self_ref = reg.schema_for[_CyclicNode]()
        reg.end_visiting()
        var body_json = String(
            '{"type":"object","properties":{"next":', self_ref, "}}"
        )
        return reg.register_raw_schema("CyclicNode", body_json.as_bytes())


def test_openapi31_builder_raw_schema_cycles_and_csp_docs() raises:
    var r = Router()

    def _h_create(
        var p: Path[_ItemPath],
        var q: Query[_SearchQ],
        var auth: BearerAuth,
        var body: Json[_CreateIn],
    ) -> Json[_CreateOut]:
        _ = q
        _ = auth
        _ = body
        return Json(_CreateOut(p.value.id, True))

    def _h_api(var key: ApiKeyAuth["x-api-key"]) -> Json[_MojnMockSchema]:
        _ = key
        return Json(_MojnMockSchema())

    def _h_cycle() -> Json[_CyclicNode]:
        return Json(_CyclicNode())

    def _h_scalar_path(var uid: Path[Int]) -> Json[_CreateOut]:
        return Json(_CreateOut(uid.value, True))

    r.post("/items/{id}", _h_create)
    r.get("/users/{uid}", _h_scalar_path)
    r.get("/mojn-mock", _h_api)
    r.get("/cycle", _h_cycle)

    var spec = OpenApiBuilder.from_router(
        r, OpenApiInfo(String("Perno Test API"), String("0.2.0"))
    )
    var json_str = String(unsafe_from_utf8=spec.json_bytes().as_span())
    assert_true('"openapi":"3.1.0"' in json_str)
    assert_true('"title":"Perno Test API"' in json_str)
    assert_true('"/items/{id}"' in json_str)
    assert_true('"/users/{uid}"' in json_str)
    assert_true('"bearerAuth"' in json_str)
    assert_true('"apiKeyAuth"' in json_str)
    assert_true('"x-api-key"' in json_str)
    assert_true('"MojnCustomDto"' in json_str)
    assert_true('"renamed_id"' in json_str)
    assert_true('"CyclicNode"' in json_str)
    assert_true('"$ref":"#/components/schemas/CyclicNode"' in json_str)
    # OpenAPI 3.1 §4.7.9 parameter uniqueness + typed integer schema for struct & scalar Path[T]
    assert_true(
        '{"name":"id","in":"path","required":true,"schema":{"type":"integer"}}'
        in json_str
    )
    assert_false(
        '{"name":"id","in":"path","required":true,"schema":{"type":"string"}}'
        in json_str
    )
    assert_equal(len(json_str.split('"name":"id","in":"path"')) - 1, 1)
    assert_true(
        '{"name":"uid","in":"path","required":true,"schema":{"type":"integer"}}'
        in json_str
    )
    assert_equal(len(json_str.split('"name":"uid","in":"path"')) - 1, 1)

    # Max-depth cap check
    var shallow_reg = SchemaRegistry(max_depth=1)
    assert_equal(shallow_reg.schema_for[_CreateIn](depth=2), "{}")

    # Mount spec + opt-in CSP-hardened docs UI
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var r_build = Router()
        r_build.post("/items/{id}", _h_create)
        var local_spec = OpenApiBuilder.from_router(
            r_build, OpenApiInfo(String("Perno Test API"), String("0.2.0"))
        )
        var local_json = String(
            unsafe_from_utf8=local_spec.json_bytes().as_span()
        )

        # 1. Default docs config is DISABLED -> /docs returns 404
        var r_off = Router()
        OpenApiDocsRouter.mount(r_off, local_spec, OpenApiDocsConfig())
        var svc_off = App(r_off^).into_service()
        var tok = StopToken()

        var resp_spec = svc_off.call(
            io,
            Request(Method.GET, Uri.parse(Bytes.from_static("/openapi.json"))),
            tok,
        )
        assert_equal(resp_spec.status, StatusCode.OK)
        assert_equal(
            String(
                unsafe_from_utf8=resp_spec.take_body().collect(io).as_span()
            ),
            local_json,
        )

        var resp_404 = svc_off.call(
            io, Request(Method.GET, Uri.parse(Bytes.from_static("/docs"))), tok
        )
        assert_equal(resp_404.status, StatusCode.NOT_FOUND)
        resp_404.take_body().abort()
        svc_off.on_shard_shutdown(io)

        # 2. Opt-in enabled docs UI -> 200 OK with strict CSP headers
        var r_on = Router()
        OpenApiDocsRouter.mount(
            r_on,
            local_spec,
            OpenApiDocsConfig(enabled=True, title=String("My Docs")),
        )
        var svc_on = App(r_on^).into_service()
        var resp_docs = svc_on.call(
            io, Request(Method.GET, Uri.parse(Bytes.from_static("/docs"))), tok
        )
        assert_equal(resp_docs.status, StatusCode.OK)
        var csp = String(
            unsafe_from_utf8=resp_docs.headers.get_span(
                "content-security-policy"
            ).value()
        )
        assert_true("default-src 'none'" in csp)
        assert_true("frame-ancestors 'none'" in csp)
        assert_equal(
            String(
                unsafe_from_utf8=resp_docs.headers.get_span(
                    "x-content-type-options"
                ).value()
            ),
            "nosniff",
        )
        var html = String(
            unsafe_from_utf8=resp_docs.take_body().collect(io).as_span()
        )
        assert_true("My Docs" in html)
        svc_on.on_shard_shutdown(io)
        return True

    var res = sim_run(_entry, seed=405, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)


# ===-----------------------------------------------------------------------===#
# 6. NDJSON Streaming (Pre-'\n' 413 Enforcement, Ndjson[T], TimeoutLayer DST)
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _EventDto(Defaultable, Deinitable, Movable, Send):
    var seq: Int
    var msg: String

    def __init__(out self):
        self.seq = 0
        self.msg = String()


def test_ndjson_pre_newline_413_and_timeout_layer_dst() raises:
    assert_true(is_ndjson_content_type("application/x-ndjson".as_bytes()))
    assert_true(
        is_ndjson_content_type("application/ndjson; charset=utf-8".as_bytes())
    )
    assert_true(is_ndjson_content_type("application/jsonl".as_bytes()))
    assert_false(is_ndjson_content_type("application/json".as_bytes()))

    # 1. Pre-'\n' line limit enforcement: 3 chunks without '\n' totaling 24 B > max_line_bytes=16 -> 413 BEFORE '\n'!
    var reader = NdjsonLineReader(
        max_line_bytes=16, max_items=10, max_total_bytes=1024
    )
    reader.feed("01234567".as_bytes())
    reader.feed("89abcdef".as_bytes())
    var hit_pre_nl_413 = False
    var pre_nl_status = StatusCode.OK
    try:
        reader.feed("ghijklmn".as_bytes())
    except rej:
        pre_nl_status = rej.status
        hit_pre_nl_413 = True
    assert_true(hit_pre_nl_413)
    assert_equal(pre_nl_status, StatusCode.PAYLOAD_TOO_LARGE)

    # 2. max_items cap -> 413
    var r_items = NdjsonLineReader(
        max_line_bytes=128, max_items=2, max_total_bytes=1024
    )
    r_items.feed('{"a":1}\n{"a":2}\n{"a":3}\n'.as_bytes())
    r_items.finish_eof()
    assert_true(Bool(r_items.next_line()))
    assert_true(Bool(r_items.next_line()))
    var hit_items_413 = False
    try:
        _ = r_items.next_line()
    except rej:
        assert_equal(rej.status, StatusCode.PAYLOAD_TOO_LARGE)
        hit_items_413 = True
    assert_true(hit_items_413)

    # 3. Full DST test: Ndjson[T] round-trip + NdjsonResponse.spawn_ctx under TimeoutLayer!
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var r = Router()

        def _h_echo(var batch: Ndjson[_EventDto]) -> Ndjson[_EventDto]:
            return batch^

        def _h_stream(mut ctx: WebContext[WebIo]) raises -> NdjsonResponse:
            def _prod(mut p_io: WebIo, mut tx: NdjsonSender[_EventDto]) raises:
                for i in range(4):
                    try:
                        p_io.io_sleep_ns(UInt64(5_000_000))
                        tx.send(p_io, _EventDto(i, String("ev-", i)))
                    except:
                        break

            return NdjsonResponse.spawn_ctx[_EventDto](ctx, _prod)

        r.post("/ndjson", _h_echo)
        r.get_ctx("/ndjson/stream", _h_stream)
        var app = App(r^)
        # TimeoutLayer wraps the handler — verifies TimeoutLayer's stack StopToken
        # is NOT leaked into the detached BodyChannel producer fiber!
        var svc = TimeoutLayer(Duration.secs(5)).layer(app^.into_service())
        var tok = StopToken()

        # Round-trip materialized Ndjson[T]
        var req1 = Request(
            Method.POST,
            Uri.parse(Bytes.from_static("/ndjson")),
            body=Body.full(
                Bytes.from_static('{"seq":1,"msg":"a"}\n{"seq":2,"msg":"b"}\n')
            ),
        )
        req1.headers.append(HeaderId.CONTENT_TYPE, "application/x-ndjson")
        var resp1 = svc.call(io, req1^, tok)
        assert_equal(resp1.status, StatusCode.OK)
        var out1 = String(
            unsafe_from_utf8=resp1.take_body().collect(io).as_span()
        )
        assert_true('"seq":1' in out1)
        assert_true('"seq":2' in out1)

        # Streaming NdjsonResponse through TimeoutLayer (handler returns immediately,
        # TimeoutLayer's stack frame pops, THEN consumer drains all 4 chunks safely!)
        var resp2 = svc.call(
            io,
            Request(Method.GET, Uri.parse(Bytes.from_static("/ndjson/stream"))),
            tok,
        )
        assert_equal(resp2.status, StatusCode.OK)
        var out2 = String(
            unsafe_from_utf8=resp2.take_body().collect(io).as_span()
        )
        assert_true('"ev-0"' in out2)
        assert_true('"ev-3"' in out2)

        # Mid-stream client disconnect (abort body early) + clean shard shutdown drain
        var resp3 = svc.call(
            io,
            Request(Method.GET, Uri.parse(Bytes.from_static("/ndjson/stream"))),
            tok,
        )
        assert_equal(resp3.status, StatusCode.OK)
        resp3.take_body().abort()
        io.io_sleep_ns(UInt64(20_000_000))

        svc.on_shard_shutdown(io)
        return True

    var res = sim_run(_entry, seed=406, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)


def test_rate_limit_default_cap_and_seeded_hashing() raises:
    """Regression for P1-29: bounded default max_entries and per-table seeded SipHash-1-3.
    """
    assert_equal(RATE_LIMIT_DEFAULT_MAX_ENTRIES, 4_096)
    var def_cfg = RateLimitConfig()
    assert_equal(def_cfg.max_entries, 4_096)

    var t1 = _RateLimitTable(64, 10.0, 5, RateLimitAlgorithm.GCRA)
    var t2 = _RateLimitTable(64, 10.0, 5, RateLimitAlgorithm.GCRA)
    assert_true(t1.hash_k0 != t2.hash_k0 or t1.hash_k1 != t2.hash_k1)
    var k = "198.51.100.42".as_bytes()
    var h1 = _rl_siphash13(t1.hash_k0, t1.hash_k1, k)
    var h2 = _rl_siphash13(t2.hash_k0, t2.hash_k1, k)
    assert_true(h1 != h2)


enum _OaOrderStatus(Writable):
    case pending
    case shipped
    case cancelled


@fieldwise_init
struct _OaRichDto(Defaultable, Deinitable, Movable, Send):
    var status: _OaOrderStatus
    var scores: Array[Int, 3]
    var pair: Tuple[Int, String]
    var meta: Dict[String, _CreateOut]

    def __init__(out self):
        self.status = _OaOrderStatus.pending
        self.scores = Array[Int, 3](fill=0)
        self.pair = (0, String())
        self.meta = Dict[String, _CreateOut]()


def test_p2_csrf_config_validation_and_non_tls_default() raises:
    """Tests P2-12: `CsrfConfig(secret, secure=False)` defaults to `"csrf"` and emits `Set-Cookie`; explicit invalid `__Host-` + `secure=False` raises eagerly.
    """
    var secret = Array[UInt8, 32](fill=UInt8(0x42))

    # 1. secure=False defaults cookie_name to "csrf" (not "__Host-csrf")
    var dev_cfg = CsrfConfig(Span(secret), secure=False)
    assert_equal(dev_cfg.cookie_name, "csrf")
    assert_false(dev_cfg.secure)

    # 2. Explicit "__Host-csrf" + secure=False raises WebError eagerly
    var bad_host_failed = False
    var bad_host_code = WebErrorCode.OK
    try:
        _ = CsrfConfig(
            Span(secret), cookie_name=String("__Host-csrf"), secure=False
        )
    except err:
        bad_host_failed = True
        bad_host_code = err.code
    assert_true(bad_host_failed)
    assert_equal(bad_host_code, WebErrorCode.INVALID_COOKIE)

    # 3. CsrfLayer with CsrfConfig(secret, secure=False) actually emits Set-Cookie!
    def _entry(mut io: FiberIo[SimProactor]) raises {ref dev_cfg} -> Bool:
        var r = Router()

        def _ok() -> StaticString:
            return "ok"

        r.get("/form", _ok)
        r.post("/submit", _ok)
        var svc = CsrfLayer(dev_cfg).layer(App(r^).into_service())
        var tok = StopToken()
        var r_get = svc.call(
            io, Request(Method.GET, Uri.parse(Bytes.from_static("/form"))), tok
        )
        assert_equal(r_get.status, StatusCode.OK)
        var sc = String(
            unsafe_from_utf8=r_get.headers.get_span(HeaderId.SET_COOKIE).value()
        )
        assert_true(sc.startswith("csrf="))
        r_get.take_body().abort()
        svc.on_shard_shutdown(io)
        return True

    var res = sim_run(_entry, seed=412, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)


def test_p2_openapi_rich_types_collisions_multi_apikey_and_interactive_docs() raises:
    """Tests P2-17: EnumLike/Array/Tuple/typed Dict, collision disambiguation, multi-header apiKeyAuth, HTML-escaped title, and interactive docs UI.
    """
    var r = Router()

    def _h_rich(var body: Json[_OaRichDto]) -> Json[_OaRichDto]:
        return body^

    def _h_key1(var k: ApiKeyAuth["x-api-key"]) -> StaticString:
        _ = k
        return "k1"

    def _h_key2(var k: ApiKeyAuth["x-admin-token"]) -> StaticString:
        _ = k
        return "k2"

    r.post("/rich", _h_rich)
    r.get("/k1", _h_key1)
    r.get("/k2", _h_key2)

    var spec = OpenApiBuilder.from_router(
        r, OpenApiInfo(String("Rich API"), String("0.2.0"))
    )
    var json_str = String(unsafe_from_utf8=spec.json_bytes().as_span())

    # 1. EnumLike, Array[Int, 3], Tuple[Int, String], typed Dict[String, _CreateOut]
    assert_true('"enum":["pending","shipped","cancelled"]' in json_str)
    assert_true(
        '"scores":{"type":"array","items":{"type":"integer"},"minItems":3,"maxItems":3}'
        in json_str
    )
    assert_true(
        '"pair":{"type":"array","prefixItems":[{"type":"integer"},{"type":"string"}],"minItems":2,"maxItems":2,"items":false}'
        in json_str
    )
    assert_true(
        '"meta":{"type":"object","additionalProperties":{"$ref":"#/components/schemas/_CreateOut"}}'
        in json_str
    )

    # 2. Multi-header ApiKeyAuth schemes both preserved without overwrite!
    assert_true(
        '"apiKeyAuth":{"type":"apiKey","in":"header","name":"x-api-key"}'
        in json_str
    )
    assert_true(
        '"apiKeyAuth_x_admin_token":{"type":"apiKey","in":"header","name":"x-admin-token"}'
        in json_str
    )
    assert_true('{"apiKeyAuth_x_admin_token":[]}' in json_str)

    # 3. Short struct name collision disambiguation in SchemaRegistry
    var reg = SchemaRegistry()
    var k1 = reg.resolve_component_key("api.v1.User")
    var k2 = reg.resolve_component_key("api.v2.User")
    var k1_again = reg.resolve_component_key("api.v1.User")
    assert_equal(k1, "User")
    assert_equal(k1_again, "User")
    assert_true(k2 != k1)
    assert_true("v2" in k2)

    # 4. HTML-escaped title + interactive docs UI (.html, .js, .css) without "Loading..."
    def _entry(mut io: FiberIo[SimProactor]) raises {ref spec} -> Bool:
        var r_docs = Router()
        OpenApiDocsRouter.mount(
            r_docs,
            spec,
            OpenApiDocsConfig(
                enabled=True,
                title=String('<script>alert("xss")</script> & Docs'),
            ),
        )
        var svc = App(r_docs^).into_service()
        var tok = StopToken()

        var r_html = svc.call(
            io, Request(Method.GET, Uri.parse(Bytes.from_static("/docs"))), tok
        )
        assert_equal(r_html.status, StatusCode.OK)
        var csp = String(
            unsafe_from_utf8=r_html.headers.get_span(
                "content-security-policy"
            ).value()
        )
        assert_true("script-src 'self'" in csp)
        var html = String(
            unsafe_from_utf8=r_html.take_body().collect(io).as_span()
        )
        assert_false("<script>alert" in html)
        assert_true(
            "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt; &amp; Docs"
            in html
        )
        assert_false(">Loading...</pre>" in html)
        assert_true("/_openapi_docs.js" in html)
        assert_true("Rich API" in html)

        var r_js = svc.call(
            io,
            Request(
                Method.GET, Uri.parse(Bytes.from_static("/_openapi_docs.js"))
            ),
            tok,
        )
        assert_equal(r_js.status, StatusCode.OK)
        var js_text = String(
            unsafe_from_utf8=r_js.take_body().collect(io).as_span()
        )
        assert_true("fetch(" in js_text)

        var r_css = svc.call(
            io,
            Request(
                Method.GET, Uri.parse(Bytes.from_static("/_openapi_docs.css"))
            ),
            tok,
        )
        assert_equal(r_css.status, StatusCode.OK)
        _ = r_css.take_body().collect(io)

        svc.on_shard_shutdown(io)
        return True

    var res = sim_run(_entry, seed=417, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)


def test_p2_rate_limit_enums() raises:
    """Tests P2-19d: native Mojo 1.3.0 `enum` contextual cases & backwards-compatible constants.
    """
    var a1: RateLimitAlgorithm = .gcra
    var a2: RateLimitAlgorithm = .token_bucket
    assert_equal(a1, RateLimitAlgorithm.GCRA)
    assert_equal(a2, RateLimitAlgorithm.TOKEN_BUCKET)
    assert_true(a1 != a2)

    var k1: RateLimitKeyKind = .client_ip
    var k2: RateLimitKeyKind = .header
    assert_equal(k1, RateLimitKeyKind.CLIENT_IP)
    assert_equal(k2, RateLimitKeyKind.HEADER)
    assert_true(k1 != k2)


def test_p3_trusted_proxy_forwarded_vs_xff_precedence() raises:
    """Pins P3-4 `TrustedProxyConfig` RFC 7239 `Forwarded` vs `X-Forwarded-For` precedence rules.
    """
    var peer_proxy = SockAddr.parse_ip("10.0.0.1", 443)

    # 1. Default (trust_forwarded=True, trust_x_forwarded=True):
    # Valid `Forwarded` with `for=` takes precedence over `X-Forwarded-For` & `X-Forwarded-Proto`.
    var default_cfg = TrustedProxyConfig()
    default_cfg.trust_cidr("10.0.0.0/8")
    assert_true(default_cfg.trust_forwarded)
    assert_true(default_cfg.trust_x_forwarded)

    var both_hdrs = HeaderMap()
    both_hdrs.append("forwarded", 'for=203.0.113.10;proto="http"')
    both_hdrs.append(HeaderId.X_FORWARDED_FOR, "198.51.100.20, 10.0.0.2")
    both_hdrs.append(HeaderId.X_FORWARDED_PROTO, "https")

    var ip1, proto1 = resolve_client_ip(
        peer_proxy, True, both_hdrs, default_cfg
    )
    assert_true("203.0.113.10" in String(ip1))
    assert_false(proto1)

    # 2. Fallback without mixing header families:
    # `Forwarded` containing no valid `for=` IP (`for=unknown;proto=https`) MUST
    # fall back to `X-Forwarded-For` and MUST NOT leak `Forwarded`'s `proto=https`
    # when `X-Forwarded-Proto` is absent.
    var no_for_hdrs = HeaderMap()
    no_for_hdrs.append("forwarded", "for=unknown;proto=https")
    no_for_hdrs.append(HeaderId.X_FORWARDED_FOR, "198.51.100.30, 10.0.0.2")

    var ip2, proto2 = resolve_client_ip(
        peer_proxy, False, no_for_hdrs, default_cfg
    )
    assert_true("198.51.100.30" in String(ip2))
    assert_false(proto2)

    # Same fallback when `X-Forwarded-Proto: https` IS present -> uses XFP.
    no_for_hdrs.append(HeaderId.X_FORWARDED_PROTO, "https")
    var ip2b, proto2b = resolve_client_ip(
        peer_proxy, False, no_for_hdrs, default_cfg
    )
    assert_true("198.51.100.30" in String(ip2b))
    assert_true(proto2b)

    # 3. XFF-only proxy mode (`trust_forwarded=False, trust_x_forwarded=True`):
    # Client-spoofed `Forwarded` header MUST be completely ignored in favor of `X-Forwarded-For`.
    var xff_only_cfg = TrustedProxyConfig(trust_forwarded=False)
    xff_only_cfg.trust_cidr("10.0.0.0/8")

    var spoof_fwd_hdrs = HeaderMap()
    spoof_fwd_hdrs.append("forwarded", "for=203.0.113.99;proto=https")
    spoof_fwd_hdrs.append(HeaderId.X_FORWARDED_FOR, "198.51.100.40, 10.0.0.3")
    spoof_fwd_hdrs.append(HeaderId.X_FORWARDED_PROTO, "http")

    var ip3, proto3 = resolve_client_ip(
        peer_proxy, False, spoof_fwd_hdrs, xff_only_cfg
    )
    assert_true("198.51.100.40" in String(ip3))
    assert_false(proto3)

    # 4. Forwarded-only proxy mode (`trust_forwarded=True, trust_x_forwarded=False`):
    # `X-Forwarded-For` & `X-Forwarded-Proto` MUST be ignored when `Forwarded` is absent.
    var fwd_only_cfg = TrustedProxyConfig(trust_x_forwarded=False)
    fwd_only_cfg.trust_cidr("10.0.0.0/8")

    var only_xff_hdrs = HeaderMap()
    only_xff_hdrs.append(HeaderId.X_FORWARDED_FOR, "198.51.100.50, 10.0.0.4")
    only_xff_hdrs.append(HeaderId.X_FORWARDED_PROTO, "https")

    var ip4, proto4 = resolve_client_ip(
        peer_proxy, False, only_xff_hdrs, fwd_only_cfg
    )
    assert_true("10.0.0.1" in String(ip4))
    assert_false(proto4)

    # Quoted `proto="https"` works in Forwarded-only mode
    var quoted_fwd_hdrs = HeaderMap()
    quoted_fwd_hdrs.append(
        "forwarded", 'for="198.51.100.55:443";proto="https", for=10.0.0.5'
    )
    var ip4b, proto4b = resolve_client_ip(
        peer_proxy, False, quoted_fwd_hdrs, fwd_only_cfg
    )
    assert_true("198.51.100.55" in String(ip4b))
    assert_true(proto4b)

    # 5. Both header families disabled -> always returns peer + peer_is_tls
    var none_cfg = TrustedProxyConfig(
        trust_forwarded=False, trust_x_forwarded=False
    )
    none_cfg.trust_cidr("10.0.0.0/8")
    var ip5, proto5 = resolve_client_ip(peer_proxy, False, both_hdrs, none_cfg)
    assert_true("10.0.0.1" in String(ip5))
    assert_false(proto5)

    # 6. End-to-end TrustedProxyLayer middleware with `trust_forwarded=False`
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var r = Router()

        def _h(var cip: ClientIp, var proto: OriginalProto) -> String:
            return String(String(cip.addr), "|", proto.as_str())

        r.get("/who", _h)
        var tcfg = TrustedProxyConfig(trust_forwarded=False)
        tcfg.trust_cidr("10.0.0.0/8")
        var svc = TrustedProxyLayer(tcfg).layer(App(r^).into_service())
        var req = Request(Method.GET, Uri.parse(Bytes.from_static("/who")))
        req.connection_info = Optional(
            ArcConnectionInfo.create(
                SockAddr.parse_ip("10.0.0.1", 50000),
                SockAddr.parse_ip("127.0.0.1", 8080),
            )
        )
        req.headers.append("forwarded", "for=203.0.113.99;proto=http")
        req.headers.append(HeaderId.X_FORWARDED_FOR, "198.51.100.66, 10.0.0.9")
        req.headers.append(HeaderId.X_FORWARDED_PROTO, "https")
        var resp = svc.call(io, req^, StopToken())
        assert_equal(resp.status, StatusCode.OK)
        var txt = String(
            unsafe_from_utf8=resp.take_body().collect(io).as_span()
        )
        assert_true("198.51.100.66" in txt)
        assert_true("|https" in txt)
        svc.on_shard_shutdown(io)
        return True

    var res = sim_run(_entry, seed=418, strict_fds=True)
    assert_true(res.value)
    assert_true(res.zero_leaks)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
