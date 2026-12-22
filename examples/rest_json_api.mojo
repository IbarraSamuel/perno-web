"""Example 2: REST JSON API — non-`Defaultable` JSON DTOs, multi-state `StateRef`, `!Send` `ShardState`, `App` parity, typed errors, `Form[T]`, `Cookies`, & `TestClient`."""

from std.memory import MutPointer, Pointer
from std.testing import assert_equal, assert_true

from perno import (
    FiberIo,
    IoGroup,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    TcpStream,
    run,
)
from perno.bytes import Bytes
from perno.service import MakeService, Service
from perno.spi import DefaultProactor, Send
from perno_http import (
    ClientConnection,
    DateCache,
    HeaderId,
    Method,
    Request,
    Response,
    ServerConfig,
    StatusCode,
)
from perno_tls import MaybeTlsStream
from perno_web import (
    App,
    Cookie,
    CookieJar,
    Cookies,
    Form,
    Json,
    Path,
    Query,
    Rejection,
    SameSite,
    ShardState,
    StateRef,
)
from perno_web.spi import TestClient, serve_listener, text_response


@fieldwise_init
struct AppConfig(Copyable, Deinitable, Movable, Send):
    var service_name: StaticString


@fieldwise_init
struct QuotaPolicy(Copyable, Deinitable, Movable, Send):
    var max_batch: Int


struct ShardCounters(Deinitable, Movable):
    """Per-shard `!Send` state initialized once per P-core worker (zero locks).
    """

    var shard_id: Int
    var created_count: Int

    def __init__(out self, shard_id: Int):
        self.shard_id = shard_id
        self.created_count = 0


enum ItemPriority(Copyable, Deinitable, Equatable, Movable):
    case Low
    case High


@fieldwise_init
struct OrgPath(Defaultable, Deinitable, Movable):
    var org: String


@fieldwise_init
struct FilterQuery(Defaultable, Deinitable, Movable):
    var verbose: Bool
    var limit: Optional[Int]


# Non-Defaultable JSON DTOs (no `Defaultable` conformance required!).
@fieldwise_init
struct CreateItemReq(Deinitable, Movable):
    var title: String
    var count: Int
    var priority: ItemPriority


@fieldwise_init
struct PatchItemReq(Deinitable, Movable):
    var title: String


@fieldwise_init
struct ItemResp(Deinitable, Movable):
    var service: StaticString
    var org: String
    var title: String
    var count: Int
    var priority: ItemPriority
    var verbose: Bool
    var limit: Optional[Int]


@fieldwise_init
struct LoginForm(Defaultable, Deinitable, Movable):
    var user: String
    var note: Optional[String]


def _create_item(
    var org: Path[OrgPath],
    var q: Query[FilterQuery],
    var cfg: StateRef[AppConfig],
    var payload: Json[CreateItemReq],
) raises Rejection -> Tuple[StatusCode, Json[ItemResp]]:
    if payload.value.count <= 0:
        raise Rejection.bad_request("count must be positive")
    return (
        StatusCode.CREATED,
        Json(
            ItemResp(
                cfg.get().service_name,
                org.value.org.copy(),
                payload.value.title.copy(),
                payload.value.count,
                payload.value.priority,
                q.value.verbose,
                q.value.limit,
            )
        ),
    )


def _patch_item(
    var id: Path[Int],
    var quota: StateRef[QuotaPolicy],
    var body: Json[PatchItemReq],
) raises Rejection -> String:
    if id.value > quota.get().max_batch:
        raise Rejection.forbidden("item id exceeds configured batch quota")
    return String("patched:", id.value, ":", body.value.title)


def _delete_item(var id: Path[Int]) -> StatusCode:
    _ = id^
    return StatusCode.NO_CONTENT


def _shard_ping(
    var shard: ShardState[ShardCounters],
    var cookies: Cookies,
) raises -> Response:
    shard.get_mut().created_count += 1
    var prev = cookies.get("session").or_else("none")
    var jar = CookieJar()
    jar.add(
        Cookie.create(
            "session",
            "s-42",
            http_only=True,
            secure=True,
            same_site=Optional(SameSite.Strict),
        )
    )
    var resp = text_response(
        String(
            "shard=",
            shard.get().shard_id,
            ",hits=",
            shard.get().created_count,
            ",prev=",
            prev,
        )
    )
    jar.apply_to(resp)
    return resp^


def _form_login(var form: Form[LoginForm]) -> String:
    var note = form.value.note.or_else("none")
    return String("logged-in:", form.value.user, "|", note)


def _build_api_app() raises -> App:
    var app = App()
    # Multi-state: distinct `Send` types stored by compile-time type key.
    app.with_state(AppConfig("orders-api"))
    app.with_state(QuotaPolicy(100))

    def _mk_shard(sid: Int) -> ShardCounters:
        return ShardCounters(sid)

    app.with_shard_state[ShardCounters](_mk_shard)
    app.post("/orgs/{org}/items", _create_item)
    app.patch("/items/{id}", _patch_item)
    app.delete("/items/{id}", _delete_item)
    app.get("/shard-cookie", _shard_ping)
    app.post("/login", _form_login)
    return app^


struct _RestSrvArg[S: Copyable & Deinitable & Service](Deinitable, Movable):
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


def _serve_rest[
    S: Copyable & Deinitable & Service,
](mut io: FiberIo[DefaultProactor], var a: _RestSrvArg[S]) raises:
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


def main() raises:
    # 1. Fast zero-socket verification via `TestClient` (PATCH/DELETE parity + typed errors)
    var tc = TestClient.from_app(_build_api_app())
    var patch_ok = tc.patch_json("/items/12", PatchItemReq("renamed"))
    patch_ok.assert_status(StatusCode.OK)
    assert_equal(patch_ok.text(), "patched:12:renamed")

    var patch_denied = tc.patch_json("/items/999", PatchItemReq("blocked"))
    patch_denied.assert_status(StatusCode.FORBIDDEN)

    var del_ok = tc.delete("/items/12")
    del_ok.assert_status(StatusCode.NO_CONTENT)

    # 2. Live HTTP/1.1 loopback verification via `serve_listener`
    def _entry(mut io: FiberIo[DefaultProactor]) raises -> Bool:
        var make_svc = _build_api_app().into_make_service()
        var svc = make_svc.make_service(0)
        var dc = DateCache()

        var listener = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = listener.local_addr()
        var stop_src = StopSource()
        var grp = IoGroup.for_io(io)
        grp.spawn(
            io,
            _RestSrvArg(
                listener^,
                Pointer(to=svc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                stop_src.token(),
            ),
            _serve_rest[type_of(svc)],
            usable_stack_bytes=256 * 1024,
        )

        var tcp = TcpStream.connect(io, addr)
        var conn = ClientConnection.handshake_h1(
            io, MaybeTlsStream[TcpStream].plain(tcp^)
        )
        with conn^.closing(io) as cli:
            # 1. Non-Defaultable JSON POST with Path + Optional Query + StateRef
            var req1 = (
                Request.builder()
                .method(Method.POST)
                .uri("/orgs/acme/items?verbose=true&limit=10")
                .header(HeaderId.HOST, "localhost")
                .header(HeaderId.CONTENT_TYPE, "application/json")
                .body('{"title":"widget","count":7,"priority":"High"}')
                .build()
            )
            var r1 = cli.send(io, req1^)
            assert_equal(r1.status, StatusCode.CREATED)
            var b1 = r1.take_body().collect(io)
            assert_equal(
                String(from_utf8_lossy=b1.as_span()),
                (
                    '{"service":"orders-api","org":"acme","title":"widget",'
                    '"count":7,"priority":"High","verbose":true,"limit":10}'
                ),
            )

            # 2. ShardState + Cookies
            var req2 = (
                Request.builder()
                .uri("/shard-cookie")
                .header(HeaderId.HOST, "localhost")
                .header(HeaderId.COOKIE, "session=old-1")
                .build()
            )
            var r2 = cli.send(io, req2^)
            assert_equal(r2.status, StatusCode.OK)
            assert_true(Bool(r2.header(HeaderId.SET_COOKIE)))
            assert_equal(
                r2.take_body().collect(io),
                Bytes.from_static("shard=0,hits=1,prev=old-1"),
            )

            # 3. URL-encoded Form with Optional field
            var req3 = (
                Request.builder()
                .method(Method.POST)
                .uri("/login")
                .header(HeaderId.HOST, "localhost")
                .header(
                    HeaderId.CONTENT_TYPE, "application/x-www-form-urlencoded"
                )
                .body("user=alice&note=vip")
                .build()
            )
            var r3 = cli.send(io, req3^)
            assert_equal(r3.status, StatusCode.OK)
            assert_equal(
                r3.take_body().collect(io),
                Bytes.from_static("logged-in:alice|vip"),
            )

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        make_svc.on_shard_shutdown(io, svc)
        _ = svc^
        _ = make_svc^
        _ = dc^
        print("rest_json_api example OK")
        return True

    _ = run(_entry)
