"""Example 2: REST JSON API — `AppState`, per-shard `!Send` `ShardState`, `Path`, `Query`, `Json[T]`, `Form[T]`, & `Cookies`."""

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
from perno.core.traits import Send
from perno.proactor import DefaultProactor
from perno.service import Service
from perno_http import (
    ClientConnection,
    DateCache,
    HeaderId,
    MakeService,
    Method,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    Uri,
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
    SameSite,
    ShardState,
    State,
)
from perno_web.spi import serve_listener, text_response


@fieldwise_init
struct AppConfig(Copyable, Deinitable, Movable, Send):
    var service_name: StaticString


struct ShardCounters(Deinitable, Movable):
    """Per-shard `!Send` state initialized once per P-core worker (zero locks).
    """

    var shard_id: Int
    var created_count: Int

    def __init__(out self, shard_id: Int):
        self.shard_id = shard_id
        self.created_count = 0


@fieldwise_init
struct OrgPath(Defaultable, Deinitable, Movable):
    var org: String


@fieldwise_init
struct FilterQuery(Defaultable, Deinitable, Movable):
    var verbose: Bool


@fieldwise_init
struct CreateItemReq(Defaultable, Deinitable, Movable):
    var title: String
    var count: Int


@fieldwise_init
struct ItemResp(Defaultable, Deinitable, Movable):
    var service: StaticString
    var org: String
    var title: String
    var total_on_shard: Int
    var verbose: Bool


@fieldwise_init
struct LoginForm(Defaultable, Deinitable, Movable):
    var user: String


def _create_item(
    var org: Path[OrgPath],
    var q: Query[FilterQuery],
    var cfg: State[AppConfig],
    var payload: Json[CreateItemReq],
) -> Tuple[StatusCode, Json[ItemResp]]:
    return (
        StatusCode.CREATED,
        Json(
            ItemResp(
                cfg.value.service_name,
                org.value.org.copy(),
                payload.value.title.copy(),
                payload.value.count,
                q.value.verbose,
            )
        ),
    )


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
    return String("logged-in:", form.value.user)


struct _RestSrvArg[S: Copyable & Deinitable & Service](Deinitable, Movable):
    var listener: TcpListener
    var svc: MutPointer[Self.S, MutUntrackedOrigin]
    var dc: MutPointer[DateCache, MutUntrackedOrigin]
    var tok: StopToken

    def __init__(
        out self,
        var listener: TcpListener,
        svc: MutPointer[Self.S, MutUntrackedOrigin],
        dc: MutPointer[DateCache, MutUntrackedOrigin],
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
    def _entry(mut io: FiberIo[DefaultProactor]) raises -> Bool:
        var app = App()
        app.with_state(AppConfig("orders-api"))

        def _mk_shard(sid: Int) -> ShardCounters:
            return ShardCounters(sid)

        app.with_shard_state[ShardCounters](_mk_shard)
        app.post("/orgs/{org}/items", _create_item)
        app.get("/shard-cookie", _shard_ping)
        app.post("/login", _form_login)

        var make_svc = app^.into_make_service()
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
                Pointer(to=svc).unsafe_origin_cast[MutUntrackedOrigin](),
                Pointer(to=dc).unsafe_origin_cast[MutUntrackedOrigin](),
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
            # 1. JSON POST with Path + Query + State
            var req1 = (
                Request.builder()
                .method(Method.POST)
                .uri("/orgs/acme/items?verbose=true")
                .header(HeaderId.HOST, "localhost")
                .header(HeaderId.CONTENT_TYPE, "application/json")
                .body('{"title":"widget","count":7}')
                .build()
            )
            var r1 = cli.send(io, req1^)
            assert_equal(r1.status, StatusCode.CREATED)
            var b1 = r1.take_body().collect(io)
            assert_equal(
                String(from_utf8_lossy=b1.as_span()),
                '{"service":"orders-api","org":"acme","title":"widget","total_on_shard":7,"verbose":true}',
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

            # 3. URL-encoded Form
            var req3 = (
                Request.builder()
                .method(Method.POST)
                .uri("/login")
                .header(HeaderId.HOST, "localhost")
                .header(
                    HeaderId.CONTENT_TYPE, "application/x-www-form-urlencoded"
                )
                .body("user=alice")
                .build()
            )
            var r3 = cli.send(io, req3^)
            assert_equal(r3.status, StatusCode.OK)
            assert_equal(
                r3.take_body().collect(io),
                Bytes.from_static("logged-in:alice"),
            )

        _ = stop_src.request_stop(io.worker())
        _ = grp^.wait_all(io)
        _ = svc^
        _ = make_svc^
        _ = dc^
        print("rest_json_api example OK")
        return True

    _ = run(_entry)
