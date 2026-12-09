"""Unit tests for `RadixTree`, `PathParams`, `MethodFilter`, `RouteMeta`, `Router`, and `App`."""

from std.memory import ArcPointer, MutPointer, Pointer
from std.sys import size_of
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno.bytes import Bytes
from perno.core.stop import StopToken
from perno.core.traits import Send
from perno.io.traits import EagerIo
from perno.service import Service
from perno_http import (
    Body,
    HeaderId,
    Method,
    Request,
    Response,
    StatusCode,
    Uri,
)
from perno_web.error import Rejection, WebError, WebErrorCode
from perno_web.extract import (
    Headers,
    Path,
    PathParams,
    Query,
    ShardStreamTracker,
    Text,
)
from perno_web.json import Json
from perno_web.response import Html, with_status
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
    var counter: MutPointer[Int, MutUntrackedOrigin]
    var tag: String

    def __init__(
        out self,
        counter: MutPointer[Int, MutUntrackedOrigin],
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
    drop_ptr: MutPointer[Int, MutUntrackedOrigin],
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
    var drop_ptr = Pointer(to=drops).unsafe_origin_cast[MutUntrackedOrigin]()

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
    var hptr = Pointer(to=holder).unsafe_origin_cast[MutUntrackedOrigin]()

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


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
