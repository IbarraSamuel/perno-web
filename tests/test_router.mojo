"""Unit tests for `RadixTree`, `PathParams`, `MethodFilter`, `RouteMeta`, `Router`, and `App`."""

from std.memory import ArcPointer, MutPointer, Pointer
from std.sys import size_of
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno.bytes import Bytes
from perno import StopToken
from perno.spi import Send, Sync
from perno.spi import EagerIo
from perno.service import Service
from perno_http import (
    Body,
    HeaderId,
    HeaderMap,
    Method,
    Request,
    Response,
    StatusCode,
    Uri,
)
from perno_web.error import IntoResponse, Rejection, WebError, WebErrorCode
from perno_web.extract import (
    Headers,
    Path,
    PathParams,
    Query,
    ShardState,
    ShardStreamTracker,
    State,
    StateRef,
    Text,
    WebLimitsConfig,
)
from perno_web.json import Json
from perno_web.middleware import BodyLimitLayer, SecurityHeadersLayer
from perno_web.response import Html, with_status
from perno_web.sse import Sse, SseEvent, SseSender
from perno_web.router import (
    App,
    MethodFilter,
    RadixTree,
    RouteMeta,
    Router,
    RouterService,
    WebContext,
    WebIo,
)
from perno_web.testing import TestClient


@fieldwise_init
struct _OrgUser(Defaultable, Deinitable, Movable):
    var org: String
    var id: Int


@fieldwise_init
struct _ItemOut(Defaultable, Deinitable, Movable):
    var ok: Bool
    var id: Int


def _health() -> StaticString:
    return "ok"


def _users_me() -> StaticString:
    return "me"


def _user_by_id(var id: Path[Int]) -> String:
    return "user:" + String(id.value)


def _org_user(var p: Path[_OrgUser]) -> String:
    return p.value.org + ":" + String(p.value.id)


def _files_wild(var rest: Path[String]) -> String:
    return "file:" + rest.value


def _org_billing(var org: Path[String]) -> String:
    return "billing:" + org.value


def _ctx_handler(mut ctx: WebContext[WebIo]) raises -> Response:
    var resp = ctx.json_resp(_ItemOut(True, 42), StatusCode.CREATED)
    return resp^


def _raw_req_handler(var req: Request) -> Response:
    _ = req^
    return Response.text("raw-req")


def _tup_handler(var id: Path[Int]) -> Tuple[StatusCode, Json[_ItemOut]]:
    return (StatusCode.CREATED, Json(_ItemOut(True, id.value)))


def _4arg_handler(
    var p1: Path[_OrgUser],
    var q: Query[_ItemOut],
    var h: Headers,
    var b: Text,
) -> String:
    _ = h^
    return p1.value.org + ":" + String(q.value.id) + ":" + b.text


def _custom_fallback(
    mut ctx: WebContext[WebIo],
) -> Tuple[StatusCode, StaticString]:
    _ = ctx.uri()
    return (StatusCode.NOT_FOUND, "custom-404")


def _sub_ping() -> StaticString:
    return "pong"


def _sub_item(var id: Path[Int]) -> String:
    return "item:" + String(id.value)


def test_router_service_footprint() raises:
    assert_true(
        size_of[RouterService]() <= 256,
        "RouterService must stay <= 256 bytes for H2 slab compatibility",
    )


def test_radix_priority_and_matching() raises:
    var r = Router()
    r.get("/health", _health)
    r.get("/users/me", _users_me)
    r.get("/users/{id}", _user_by_id)
    r.get("/orgs/{org}/users/{id}", _org_user)
    r.get("/orgs/acme/billing", _org_billing)
    r.get("/files/{*rest}", _files_wild)
    r.get_ctx("/ctx", _ctx_handler)
    r.get_req("/raw", _raw_req_handler)
    r.post("/items/{id}", _tup_handler)

    var svc = r^.into_service()
    var io = EagerIo()
    var tok = StopToken()

    # 1. Static /health
    var r1 = svc.call(io, Request.get("/health"), tok)
    assert_equal(r1.status, StatusCode.OK)
    assert_equal(r1.take_body().collect(io), Bytes.from_static("ok"))

    # 2. Static /users/me beats /users/{id}
    var r2 = svc.call(io, Request.get("/users/me"), tok)
    assert_equal(r2.status, StatusCode.OK)
    assert_equal(r2.take_body().collect(io), Bytes.from_static("me"))

    # 3. Param /users/{id}
    var r3 = svc.call(io, Request.get("/users/123"), tok)
    assert_equal(r3.status, StatusCode.OK)
    assert_equal(r3.take_body().collect(io), Bytes.from_static("user:123"))

    # 4. Multi-segment /orgs/{org}/users/{id}
    var r4 = svc.call(io, Request.get("/orgs/modular/users/77"), tok)
    assert_equal(r4.status, StatusCode.OK)
    assert_equal(r4.take_body().collect(io), Bytes.from_static("modular:77"))

    # 5. Backtracking: /orgs/acme/users/9 falls back to {org} when /orgs/acme only has /billing
    var r5 = svc.call(io, Request.get("/orgs/acme/users/9"), tok)
    assert_equal(r5.status, StatusCode.OK)
    assert_equal(r5.take_body().collect(io), Bytes.from_static("acme:9"))

    # 6. Wildcard /files/{*rest}
    var r6 = svc.call(io, Request.get("/files/a/b/c.txt"), tok)
    assert_equal(r6.status, StatusCode.OK)
    assert_equal(
        r6.take_body().collect(io), Bytes.from_static("file:a/b/c.txt")
    )

    # 7. WebContext handler
    var r7 = svc.call(io, Request.get("/ctx"), tok)
    assert_equal(r7.status, StatusCode.CREATED)
    assert_equal(
        r7.take_body().collect(io), Bytes.from_static('{"ok":true,"id":42}')
    )

    # 8. Raw Request escape hatch
    var r8 = svc.call(io, Request.get("/raw"), tok)
    assert_equal(r8.status, StatusCode.OK)
    assert_equal(r8.take_body().collect(io), Bytes.from_static("raw-req"))

    # 9. Tuple[StatusCode, Json[T]]
    var r9 = svc.call(io, Request.post("/items/55"), tok)
    assert_equal(r9.status, StatusCode.CREATED)
    assert_equal(
        r9.take_body().collect(io), Bytes.from_static('{"ok":true,"id":55}')
    )


def test_head_fallback_and_405_allow_and_404() raises:
    var r = Router()
    r.get("/res", _health)
    r.post("/res", _health)

    var svc = r^.into_service()
    var io = EagerIo()
    var tok = StopToken()

    # HEAD automatically falls back to GET and strips body while keeping Content-Type
    var head_req = Request(method=Method.HEAD, uri=Uri.from_static("/res"))
    var hresp = svc.call(io, head_req^, tok)
    assert_equal(hresp.status, StatusCode.OK)
    assert_true(hresp.body.is_empty())
    assert_equal(
        hresp.header(HeaderId.CONTENT_TYPE).value(),
        Bytes.from_static("text/plain; charset=utf-8"),
    )

    # DELETE on /res -> 405 Method Not Allowed with Allow header
    var del_req = Request(method=Method.DELETE, uri=Uri.from_static("/res"))
    var dresp = svc.call(io, del_req^, tok)
    assert_equal(dresp.status, StatusCode.METHOD_NOT_ALLOWED)
    var allow = dresp.header(HeaderId.ALLOW).value().copy()
    assert_equal(allow, Bytes.from_static("GET, HEAD, POST"))

    # Unknown path -> 404 Not Found
    var nresp = svc.call(io, Request.get("/nope"), tok)
    assert_equal(nresp.status, StatusCode.NOT_FOUND)


def test_colon_alias_and_nest_and_fallback_and_meta() raises:
    var sub = Router()
    sub.get(
        "/ping",
        _sub_ping,
        meta=RouteMeta(
            summary="Ping",
            description="Liveness check",
            tag="ops",
            deprecated=False,
            request_type="",
            response_type="",
        ),
    )
    sub.get("/items/:id", _sub_item)

    var root = Router()
    root.nest("/api/v1", sub^)
    root.fallback(_custom_fallback)

    ref recs = root.route_records()
    assert_equal(len(recs), 2)
    assert_equal(recs[0].pattern, "/api/v1/ping")
    assert_equal(recs[0].meta.summary, "Ping")
    assert_equal(recs[0].meta.tag, "ops")
    assert_equal(recs[1].pattern, "/api/v1/items/:id")
    assert_equal(len(recs[1].param_names), 1)
    assert_equal(recs[1].param_names[0], "id")

    var svc = root^.into_service()
    var io = EagerIo()
    var tok = StopToken()

    var r1 = svc.call(io, Request.get("/api/v1/ping"), tok)
    assert_equal(r1.status, StatusCode.OK)
    assert_equal(r1.take_body().collect(io), Bytes.from_static("pong"))

    var r2 = svc.call(io, Request.get("/api/v1/items/88"), tok)
    assert_equal(r2.status, StatusCode.OK)
    assert_equal(r2.take_body().collect(io), Bytes.from_static("item:88"))

    var r3 = svc.call(io, Request.get("/missing"), tok)
    assert_equal(r3.status, StatusCode.NOT_FOUND)
    assert_equal(r3.take_body().collect(io), Bytes.from_static("custom-404"))


def test_invalid_route_registrations_rejected() raises:
    var r = Router()
    var threw = False
    try:
        r.get("no-leading-slash", _health)
    except err:
        threw = err.code == WebErrorCode.INVALID_ROUTE
    assert_true(threw)

    threw = False
    try:
        r.get("/files/{*rest}/more", _health)
    except err:
        threw = err.code == WebErrorCode.INVALID_ROUTE
    assert_true(threw)

    threw = False
    try:
        r.get("/empty/{}", _health)
    except err:
        threw = err.code == WebErrorCode.INVALID_ROUTE
    assert_true(threw)

    r.get("/users/{id}", _user_by_id)
    threw = False
    try:
        r.get("/users/{user_id}", _user_by_id)
    except err:
        threw = err.code == WebErrorCode.INVALID_ROUTE
    assert_true(threw)

    threw = False
    try:
        r.get("/users/{id}", _user_by_id)
    except err:
        threw = err.code == WebErrorCode.INVALID_ROUTE
    assert_true(threw)


def test_path_params_inline_and_overflow() raises:
    var pp = PathParams()
    var buf = Bytes.from_static("/0/1/2/3/4/5/6/7/8/9")
    for i in range(10):
        pp.push("p", Int32(i * 2 + 1), Int32(1))
    assert_equal(len(pp), 10)
    assert_equal(pp.slot_at(0).start, Int32(1))
    assert_equal(pp.slot_at(7).start, Int32(15))
    assert_equal(pp.slot_at(9).start, Int32(19))
    _ = buf^


def test_four_extractor_handler() raises:
    var app = App()
    app.post("/orgs/{org}/users/{id}", _4arg_handler)
    var svc = app^.into_service()
    var io = EagerIo()
    var tok = StopToken()

    var req = (
        Request.builder()
        .method("POST")
        .uri("/orgs/acme/users/10?ok=true&id=7")
        .body("hello")
        .build()
    )
    var resp = svc.call(io, req^, tok)
    assert_equal(resp.status, StatusCode.OK)
    assert_equal(
        resp.take_body().collect(io), Bytes.from_static("acme:7:hello")
    )


struct _DropProbe(Copyable, Deinitable, Movable):
    var counter: MutPointer[Int, MutUnsafeUntrackedOrigin]
    var tag: String

    def __init__(
        out self,
        counter: MutPointer[Int, MutUnsafeUntrackedOrigin],
        tag: String,
    ):
        self.counter = counter
        self.tag = tag

    def __init__(out self, *, copy: Self):
        self.counter = copy.counter
        self.tag = copy.tag

    def __init__(out self, *, deinit move: Self):
        self.counter = move.counter
        self.tag = move.tag^

    def __deinit__(deinit self):
        self.counter[] += 1


def _build_stateful_sub(
    drop_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin],
    route_pat: StaticString,
    tag: StaticString,
) raises -> Router:
    var sub = Router()
    var probe = ArcPointer(_DropProbe(drop_ptr, String(tag)))

    def _cap_handler() {var probe} -> String:
        return probe[].tag

    sub.get(route_pat, _cap_handler^)
    sub.get("/ping", _sub_ping)
    return sub^


def test_nest_and_merge_owned_handler_boxes_no_double_free() raises:
    var drops = 0
    var drop_ptr = Pointer(to=drops).unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()

    var sub1 = _build_stateful_sub(
        drop_ptr, "/info", "nested-stateful-payload-0123456789"
    )
    var sub2 = _build_stateful_sub(
        drop_ptr, "/merged", "merged-stateful-payload-0123456789"
    )
    # Wait: `probe` moved into closure -> 0 drops expected while sub1/sub2 hold the boxes.
    var baseline = drops

    var root = Router()
    root.nest("/v1", sub1^)
    root.merge(sub2^)
    # Dropping `sub1` and `sub2` after transfer must NOT double-free or drop moved boxes!
    assert_equal(drops, baseline)

    var svc = root^.into_service()
    var io = EagerIo()
    var tok = StopToken()

    var r1 = svc.call(io, Request.get("/v1/info"), tok)
    assert_equal(r1.status, StatusCode.OK)
    assert_equal(
        r1.take_body().collect(io),
        Bytes.from_static("nested-stateful-payload-0123456789"),
    )

    var r2 = svc.call(io, Request.get("/merged"), tok)
    assert_equal(r2.status, StatusCode.OK)
    assert_equal(
        r2.take_body().collect(io),
        Bytes.from_static("merged-stateful-payload-0123456789"),
    )

    var r3 = svc.call(io, Request.get("/v1/ping"), tok)
    assert_equal(r3.status, StatusCode.OK)
    assert_equal(r3.take_body().collect(io), Bytes.from_static("pong"))

    # Still alive inside `svc`:
    assert_equal(drops, baseline)
    _ = svc^
    # Dropping `svc` drops each transferred boxed closure exactly once (+2):
    assert_equal(drops, baseline + 2)


def test_shard_stream_tracker_refcount_lifetime() raises:
    comptime assert not conforms_to(
        ShardStreamTracker, Send
    ), "ShardStreamTracker must remain !Send"

    var holder: Optional[ShardStreamTracker] = None
    var hptr = Pointer(to=holder).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()

    def _capture_tracker(
        mut ctx: WebContext[WebIo],
    ) {var hptr} -> StaticString:
        if case .some(tp) = ctx.stream_tracker():
            var cloned = tp[].copy()
            cloned.begin_producer()
            hptr[] = Optional(cloned^)
        return "ok"

    var r = Router()
    r.get_ctx("/stream-hook", _capture_tracker)
    var svc = r^.into_service()
    var io = EagerIo()
    var resp = svc.call(io, Request.get("/stream-hook"), StopToken())
    assert_equal(resp.status, StatusCode.OK)
    assert_true(Bool(holder))
    assert_equal(holder.value().strong_count(), 2)
    assert_equal(holder.value().active_count(), 1)

    # Drop RouterService + Response; inner tracker must outlive _ShardRuntime!
    _ = resp^
    _ = svc^
    assert_equal(holder.value().strong_count(), 1)
    assert_equal(holder.value().active_count(), 1)
    _ = holder.value().stop_token()
    holder.value().end_producer()
    assert_equal(holder.value().active_count(), 0)
    _ = holder^


def test_raises_handler_rejection_and_weberror_mapping() raises:
    def _raise_rej() raises -> StaticString:
        raise Rejection(
            status=StatusCode.PAYLOAD_TOO_LARGE,
            code=WebErrorCode.PAYLOAD_TOO_LARGE,
            message="body too big",
            detail="/secret/internal/path",
        )

    def _raise_weberror() raises -> StaticString:
        raise WebError(
            code=WebErrorCode.UNSUPPORTED_MEDIA_TYPE,
            status=StatusCode.UNSUPPORTED_MEDIA_TYPE,
            message="bad media",
            detail="/secret/stack/detail",
        )

    def _raise_generic() raises -> StaticString:
        raise Error("secret internal panic message")

    var r = Router()
    r.get("/rej", _raise_rej)
    r.get("/we", _raise_weberror)
    r.get("/gen", _raise_generic)
    var svc = r^.into_service()
    var io = EagerIo()
    var tok = StopToken()

    var r1 = svc.call(io, Request.get("/rej"), tok)
    assert_equal(r1.status, StatusCode.PAYLOAD_TOO_LARGE)
    var b1 = String(from_utf8_lossy=r1.take_body().collect(io).as_span())
    assert_true("payload_too_large" in b1)
    assert_false("/secret" in b1)

    var r2 = svc.call(io, Request.get("/we"), tok)
    assert_equal(r2.status, StatusCode.UNSUPPORTED_MEDIA_TYPE)
    var b2 = String(from_utf8_lossy=r2.take_body().collect(io).as_span())
    assert_true("unsupported_media_type" in b2)
    assert_false("/secret" in b2)

    var r3 = svc.call(io, Request.get("/gen"), tok)
    assert_equal(r3.status, StatusCode.INTERNAL_SERVER_ERROR)
    var b3 = String(from_utf8_lossy=r3.take_body().collect(io).as_span())
    assert_true("internal" in b3)
    assert_false("panic message" in b3)


def test_raises_handler_v02_weberror_codes_and_metadata() raises:
    """Regression for P1-27: untyped `raises` handlers preserve v0.2 WebErrorCode 28-32, sanitized messages, and headers.
    """

    def _raise_rl() raises -> StaticString:
        raise Rejection.too_many_requests(
            retry_after_secs=42, message="slow down please"
        )

    def _raise_csrf() raises -> StaticString:
        raise WebError(
            code=WebErrorCode.CSRF_FAILED,
            status=StatusCode.FORBIDDEN,
            message="csrf token mismatch",
            detail="/secret/csrf/key",
        )

    def _raise_jwt() raises -> StaticString:
        raise Rejection(
            status=StatusCode.UNAUTHORIZED,
            code=WebErrorCode.INVALID_TOKEN,
            message="token expired",
            detail="/secret/jwt/secret",
            www_authenticate=Optional(String("Bearer")),
        )

    def _raise_sess() raises -> StaticString:
        raise WebError(
            code=WebErrorCode.SESSION_ERROR,
            status=StatusCode.INTERNAL_SERVER_ERROR,
            message="session store unavailable",
            detail="/secret/redis/pass",
        )

    def _raise_spool() raises -> StaticString:
        raise WebError(
            code=WebErrorCode.DISK_SPOOL_LIMIT,
            status=StatusCode.PAYLOAD_TOO_LARGE,
            message="spool quota exceeded",
            detail="/var/spool/secret_file",
        )

    def _raise_mna() raises -> StaticString:
        raise Rejection.method_not_allowed(String("GET, POST"))

    def _raise_range() raises -> StaticString:
        raise Rejection.range_not_satisfiable(Int64(4096))

    var r = Router()
    r.get("/rl", _raise_rl)
    r.get("/csrf", _raise_csrf)
    r.get("/jwt", _raise_jwt)
    r.get("/sess", _raise_sess)
    r.get("/spool", _raise_spool)
    r.get("/mna", _raise_mna)
    r.get("/range", _raise_range)
    var svc = r^.into_service()
    var io = EagerIo()
    var tok = StopToken()

    var r_rl = svc.call(io, Request.get("/rl"), tok)
    assert_equal(r_rl.status, StatusCode.TOO_MANY_REQUESTS)
    assert_equal(
        String(
            unsafe_from_utf8=r_rl.headers.get_span(HeaderId.RETRY_AFTER).value()
        ),
        "42",
    )
    var b_rl = String(from_utf8_lossy=r_rl.take_body().collect(io).as_span())
    assert_true("too_many_requests" in b_rl)
    assert_true("slow down please" in b_rl)

    var r_csrf = svc.call(io, Request.get("/csrf"), tok)
    assert_equal(r_csrf.status, StatusCode.FORBIDDEN)
    var b_csrf = String(
        from_utf8_lossy=r_csrf.take_body().collect(io).as_span()
    )
    assert_true("csrf_failed" in b_csrf)
    assert_true("csrf token mismatch" in b_csrf)
    assert_false("/secret" in b_csrf)

    var r_jwt = svc.call(io, Request.get("/jwt"), tok)
    assert_equal(r_jwt.status, StatusCode.UNAUTHORIZED)
    assert_equal(
        String(
            unsafe_from_utf8=r_jwt.headers.get_span(
                HeaderId.WWW_AUTHENTICATE
            ).value()
        ),
        "Bearer",
    )
    var b_jwt = String(from_utf8_lossy=r_jwt.take_body().collect(io).as_span())
    assert_true("invalid_token" in b_jwt)
    assert_true("token expired" in b_jwt)
    assert_false("/secret" in b_jwt)

    var r_sess = svc.call(io, Request.get("/sess"), tok)
    assert_equal(r_sess.status, StatusCode.INTERNAL_SERVER_ERROR)
    var b_sess = String(
        from_utf8_lossy=r_sess.take_body().collect(io).as_span()
    )
    assert_true("session_error" in b_sess)
    assert_true("session store unavailable" in b_sess)
    assert_false("/secret" in b_sess)

    var r_spool = svc.call(io, Request.get("/spool"), tok)
    assert_equal(r_spool.status, StatusCode.PAYLOAD_TOO_LARGE)
    var b_spool = String(
        from_utf8_lossy=r_spool.take_body().collect(io).as_span()
    )
    assert_true("disk_spool_limit" in b_spool)
    assert_true("spool quota exceeded" in b_spool)
    assert_false("/var/spool" in b_spool)

    var r_mna = svc.call(io, Request.get("/mna"), tok)
    assert_equal(r_mna.status, StatusCode.METHOD_NOT_ALLOWED)
    assert_equal(
        String(unsafe_from_utf8=r_mna.headers.get_span(HeaderId.ALLOW).value()),
        "GET, POST",
    )
    r_mna.take_body().abort()

    var r_rng = svc.call(io, Request.get("/range"), tok)
    assert_equal(r_rng.status, StatusCode.RANGE_NOT_SATISFIABLE)
    assert_equal(
        String(
            unsafe_from_utf8=r_rng.headers.get_span(
                HeaderId.CONTENT_RANGE
            ).value()
        ),
        "bytes */4096",
    )
    r_rng.take_body().abort()


struct _CustomDomainError(Deinitable, IntoResponse, Movable):
    var msg: StaticString

    def __init__(out self, msg: StaticString):
        self.msg = msg

    def into_response(deinit self) -> Response:
        var hdrs = HeaderMap()
        try:
            hdrs.append("x-domain-error", "1")
        except:
            pass
        return Response(
            status=StatusCode.CONFLICT,
            headers=hdrs^,
            body=Body.from_static(self.msg),
        )


@fieldwise_init
struct _StateA(Copyable, Deinitable, Movable, Send, Sync):
    var a: Int


@fieldwise_init
struct _StateB(Copyable, Deinitable, Movable, Send):
    var label: StaticString


struct _ShardLocalA(Deinitable, Movable):
    var hits: Int

    def __init__(out self, shard_id: Int):
        self.hits = shard_id * 10


struct _ShardLocalB(Deinitable, Movable):
    var base: Int

    def __init__(out self, base: Int):
        self.base = base


@fieldwise_init
struct _TestJsonItem(Deinitable, Movable):
    var name: String
    var qty: Int


def test_head_to_get_preserves_content_length_and_service_size() raises:
    assert_true(size_of[RouterService]() <= 256)

    def _hello() -> StaticString:
        return "hello"

    def _empty() -> StatusCode:
        return StatusCode.OK

    def _no_content() -> StatusCode:
        return StatusCode.NO_CONTENT

    var app = App()
    app.get("/hello", _hello)
    app.get("/empty", _empty)
    app.get("/no-content", _no_content)
    var cli = TestClient.from_app(app^)

    var g = cli.get("/hello")
    g.assert_status(StatusCode.OK)
    assert_equal(g.text(), "hello")

    var h = cli.head("/hello")
    h.assert_status(StatusCode.OK)
    assert_equal(len(h.bytes()), 0)
    assert_equal(h.header_str(HeaderId.CONTENT_LENGTH).value(), "5")

    var he = cli.head("/empty")
    he.assert_status(StatusCode.OK)
    assert_equal(len(he.bytes()), 0)
    assert_equal(he.header_str(HeaderId.CONTENT_LENGTH).value(), "0")

    # RFC 9110 §8.6: 204 No Content MUST NOT synthesize Content-Length
    var hnc = cli.head("/no-content")
    hnc.assert_status(StatusCode.NO_CONTENT)
    assert_equal(len(hnc.bytes()), 0)
    assert_false(Bool(hnc.header(HeaderId.CONTENT_LENGTH)))


def test_typed_handler_errors_preserve_metadata_and_custom_into_response() raises:
    def _typed_rej() raises Rejection -> StaticString:
        raise Rejection.method_not_allowed(String("GET, POST"))

    def _typed_range() raises Rejection -> StaticString:
        raise Rejection.range_not_satisfiable(Int64(512))

    def _typed_we() raises WebError -> StaticString:
        raise WebError(
            code=WebErrorCode.FORBIDDEN,
            status=StatusCode.FORBIDDEN,
            message="custom forbidden",
        )

    def _typed_custom() raises _CustomDomainError -> StaticString:
        raise _CustomDomainError("already exists")

    var app = App()
    app.get("/rej-allow", _typed_rej)
    app.get("/rej-range", _typed_range)
    app.get("/we", _typed_we)
    app.get("/custom", _typed_custom)
    var cli = TestClient.from_app(app^)

    var r1 = cli.get("/rej-allow")
    r1.assert_status(StatusCode.METHOD_NOT_ALLOWED)
    assert_equal(r1.header_str(HeaderId.ALLOW).value(), "GET, POST")

    var r2 = cli.get("/rej-range")
    r2.assert_status(StatusCode.RANGE_NOT_SATISFIABLE)
    assert_equal(r2.header_str(HeaderId.CONTENT_RANGE).value(), "bytes */512")

    var r3 = cli.get("/we")
    r3.assert_status(StatusCode.FORBIDDEN)
    assert_true("custom forbidden" in r3.text())

    var r4 = cli.get("/custom")
    r4.assert_status(StatusCode.CONFLICT)
    assert_equal(r4.text(), "already exists")
    assert_equal(r4.header_str("x-domain-error").value(), "1")


def test_multi_state_state_ref_and_sound_shard_state_with() raises:
    def _h(
        var sa: State[_StateA],
        var sb: StateRef[_StateB],
        var sha: ShardState[_ShardLocalA],
        var shb: ShardState[_ShardLocalB],
    ) -> String:
        sha.get_mut().hits += 1
        return String(
            sb.get().label,
            ":",
            sa.value.a,
            ":",
            sha.get().hits,
            ":",
            shb.get().base,
        )

    def _mk_a(sid: Int) -> _ShardLocalA:
        return _ShardLocalA(sid)

    def _mk_b(cfg: _StateA, sid: Int) -> _ShardLocalB:
        return _ShardLocalB(cfg.a + sid)

    var app = App()
    app.with_state(_StateA(100))
    app.with_state(_StateB("multi"))
    app.with_shard_state[_ShardLocalA](_mk_a)
    app.with_shard_state_with[_ShardLocalB, _StateA](_StateA(7), _mk_b)
    app.get("/multi", _h)

    var make = app^.into_make_service()
    var s0 = make.make_service(0)
    var s1 = make.make_service(1)
    var io = EagerIo()
    var tok = StopToken()

    var m0 = s0.call(io, Request.get("/multi"), tok)
    assert_equal(
        m0.take_body().collect(io),
        Bytes.from_static("multi:100:1:7"),
    )
    var m1 = s0.call(io, Request.get("/multi"), tok)
    assert_equal(
        m1.take_body().collect(io),
        Bytes.from_static("multi:100:2:7"),
    )
    var m2 = s1.call(io, Request.get("/multi"), tok)
    assert_equal(
        m2.take_body().collect(io),
        Bytes.from_static("multi:100:11:8"),
    )


def test_router_scoped_layer_and_atomic_nest_merge() raises:
    def _echo_text(var t: Text) -> String:
        return t.text

    def _open() -> StaticString:
        return "open"

    def _fb(mut ctx: WebContext[WebIo]) -> Response:
        _ = ctx.take_body().abort()
        return Response(
            status=StatusCode.NOT_FOUND, body=Body.from_static("custom-404")
        )

    def _state_a_route(var sa: StateRef[_StateA]) -> String:
        return String("sa:", sa.get().a)

    def _json_lim_route(var s: Json[String]) -> String:
        return s.value

    var sub = Router()
    sub.post("/echo", _echo_text)
    sub.layer(SecurityHeadersLayer())
    sub.layer(BodyLimitLayer(8))

    var root = Router()
    root.get("/open", _open)
    root.nest("/api", sub^)

    # Atomic nest rollback on duplicate route conflict
    var bad_sub = Router()
    bad_sub.get("/new-route", _open)
    bad_sub.post("/echo", _echo_text)
    var nest_failed = False
    try:
        root.nest("/api", bad_sub^)
    except:
        nest_failed = True
    assert_true(nest_failed)

    # Merge preserves fallback_handler, limits, and app_state
    var other = Router()
    other.get("/extra", _open)
    other.get("/state-a", _state_a_route)
    other.post("/jlim", _json_lim_route)
    other.with_state(_StateA(77))
    other.with_limits(WebLimitsConfig(json_max_bytes=12))
    other.fallback(_fb)
    root.merge(other^)

    var cli = TestClient.from_router(root^)

    # Scoped sub-router route has SecurityHeadersLayer AND 8-byte BodyLimitLayer
    var ok_api = cli.post_text("/api/echo", "12345678")
    ok_api.assert_status(StatusCode.OK)
    assert_equal(ok_api.text(), "12345678")
    assert_true(Bool(ok_api.header_str("x-content-type-options")))

    var big_api = cli.post_text("/api/echo", "123456789")
    big_api.assert_status(StatusCode.PAYLOAD_TOO_LARGE)

    # Root /open does NOT have sub-router's SecurityHeadersLayer
    var r_open = cli.get("/open")
    r_open.assert_status(StatusCode.OK)
    assert_false(Bool(r_open.header_str("x-content-type-options")))

    # Merged app_state and limits preserved on root
    var r_sa = cli.get("/state-a")
    r_sa.assert_status(StatusCode.OK)
    assert_equal(r_sa.text(), "sa:77")

    var r_jok = cli.post_json_raw("/jlim", '"1234567890"')
    r_jok.assert_status(StatusCode.OK)
    var r_jbig = cli.post_json_raw("/jlim", '"1234567890123"')
    r_jbig.assert_status(StatusCode.PAYLOAD_TOO_LARGE)

    # Rolled-back /api/new-route was NOT partially inserted -> hits merged fallback
    var r_rolled = cli.get("/api/new-route")
    r_rolled.assert_status(StatusCode.NOT_FOUND)
    assert_equal(r_rolled.text(), "custom-404")


def test_app_method_parity_and_test_client() raises:
    def _echo_item(var item: Json[_TestJsonItem]) -> Json[_TestJsonItem]:
        return item^

    def _del(var id: Path[Int]) -> String:
        return String("del:", id.value)

    def _opt() -> StaticString:
        return "opts"

    def _any_h() -> StaticString:
        return "any"

    var app = App()
    app.post("/items", _echo_item)
    app.put("/items", _echo_item)
    app.patch("/items", _echo_item)
    app.delete("/items/{id}", _del)
    app.options("/items", _opt)
    app.any("/catch", _any_h)
    app.with_limits(WebLimitsConfig(json_max_bytes=1024, json_max_depth=16))

    var cli = TestClient.from_app(app^)

    var r_post = cli.post_json("/items", _TestJsonItem("bolt", 3))
    r_post.assert_status(StatusCode.OK)
    var parsed_post = r_post.json[_TestJsonItem]()
    assert_equal(parsed_post.name, "bolt")
    assert_equal(parsed_post.qty, 3)

    var r_put = cli.put_json("/items", _TestJsonItem("nut", 9))
    r_put.assert_status(StatusCode.OK)
    assert_equal(r_put.json[_TestJsonItem]().qty, 9)

    var r_patch = cli.patch_json("/items", _TestJsonItem("washer", 12))
    r_patch.assert_status(StatusCode.OK)
    assert_equal(r_patch.json[_TestJsonItem]().name, "washer")

    var r_del = cli.delete("/items/42")
    r_del.assert_status(StatusCode.OK)
    assert_equal(r_del.text(), "del:42")

    var r_opt = cli.options("/items")
    r_opt.assert_status(StatusCode.OK)
    assert_equal(r_opt.text(), "opts")

    var r_any = cli.request(Method.PATCH, "/catch")
    r_any.assert_status(StatusCode.OK)
    assert_equal(r_any.text(), "any")


def test_p2_test_client_async_sim_proactor_streaming() raises:
    """Tests P2-14: `TestClient.get_sim` drives async fiber/streaming handlers (`Sse.spawn_ctx`) directly under `SimProactor`.
    """

    def _sse_handler(mut ctx: WebContext[WebIo]) raises -> Response:
        def _prod(mut wio: WebIo, mut sender: SseSender) raises:
            sender.send(wio, SseEvent().event("tick").data("one"))
            sender.send(wio, SseEvent().event("tick").data("two"))

        return Sse.spawn_ctx(ctx, _prod).into_response()

    var app = App()
    app.get_ctx("/events", _sse_handler)
    var cli = TestClient.from_app(app^)

    var resp = cli.get_sim("/events", seed=99)
    resp.assert_status(StatusCode.OK)
    var body_txt = resp.text()
    assert_true("event: tick\ndata: one\n\n" in body_txt)
    assert_true("event: tick\ndata: two\n\n" in body_txt)


def test_p3_req_method_parity_router_and_app() raises:
    """Tests P3-4: `post_req`, `put_req`, `delete_req`, and `patch_req` parity on `Router` and `App`.
    """

    def _echo_req_method_and_hdr(var req: Request) -> Response:
        var tag = String("none")
        if case .some(sp) = req.headers.get_span("x-tag"):
            tag = String(unsafe_from_utf8=sp)
        var out = String(String(req.method), "|", tag)
        req.take_body().abort()
        return Response(
            status=StatusCode.OK,
            headers=HeaderMap(),
            body=Body.full(Bytes.copy_from(out.as_bytes())),
        )

    # 1. Router parity
    var r = Router()
    r.get_req("/req", _echo_req_method_and_hdr)
    r.post_req("/req", _echo_req_method_and_hdr)
    r.put_req("/req", _echo_req_method_and_hdr)
    r.delete_req("/req", _echo_req_method_and_hdr)
    r.patch_req("/req", _echo_req_method_and_hdr)

    var svc = r^.into_service()
    var io = EagerIo()
    var tok = StopToken()

    for m_pair in [
        (Method.GET, "GET|g"),
        (Method.POST, "POST|p"),
        (Method.PUT, "PUT|u"),
        (Method.DELETE, "DELETE|d"),
        (Method.PATCH, "PATCH|a"),
    ]:
        var m = m_pair[0]
        var expected = m_pair[1]
        var tag_ch = expected[byte = expected.byte_length() - 1 :]
        var req = Request(method=m, uri=Uri.from_static("/req"))
        req.headers.append("x-tag", tag_ch)
        var resp = svc.call(io, req^, tok)
        assert_equal(resp.status, StatusCode.OK)
        assert_equal(
            String(unsafe_from_utf8=resp.take_body().collect(io).as_span()),
            expected,
        )

    # Unregistered OPTIONS -> 405 with Allow listing GET, HEAD, POST, PUT, DELETE, PATCH
    var opt_resp = svc.call(
        io, Request(method=Method.OPTIONS, uri=Uri.from_static("/req")), tok
    )
    assert_equal(opt_resp.status, StatusCode.METHOD_NOT_ALLOWED)
    opt_resp.take_body().abort()

    # 2. App parity
    var app = App()
    app.get_req("/app-req", _echo_req_method_and_hdr)
    app.post_req("/app-req", _echo_req_method_and_hdr)
    app.put_req("/app-req", _echo_req_method_and_hdr)
    app.delete_req("/app-req", _echo_req_method_and_hdr)
    app.patch_req("/app-req", _echo_req_method_and_hdr)

    var asvc = app^.into_service()
    for m_pair in [
        (Method.GET, "GET|1"),
        (Method.POST, "POST|2"),
        (Method.PUT, "PUT|3"),
        (Method.DELETE, "DELETE|4"),
        (Method.PATCH, "PATCH|5"),
    ]:
        var m = m_pair[0]
        var expected = m_pair[1]
        var tag_ch = expected[byte = expected.byte_length() - 1 :]
        var req = Request(method=m, uri=Uri.from_static("/app-req"))
        req.headers.append("x-tag", tag_ch)
        var resp = asvc.call(io, req^, tok)
        assert_equal(resp.status, StatusCode.OK)
        assert_equal(
            String(unsafe_from_utf8=resp.take_body().collect(io).as_span()),
            expected,
        )


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
