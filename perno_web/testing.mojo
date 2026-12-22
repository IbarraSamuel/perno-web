"""Ergonomic in-process HTTP test harness (`TestClient`, `TestResponse`) for `perno-web`."""

from std.builtin.rebind import rebind_var
from std.collections import Span
from std.memory import MutPointer, Pointer

from perno import FiberIo, StopToken, sim_run
from perno.bytes import Bytes, BytesMut, validate_utf8
from perno.service import Service
from perno.spi import EagerIo, Io, SimProactor
from perno_http import (
    Body,
    HeaderId,
    HeaderMap,
    HttpError,
    Method,
    Request,
    Response,
    StatusCode,
    Uri,
)
from perno_web.error import Rejection, WebErrorCode
from perno_web.json import Json, JsonWriter, write_json_value
from perno_web.router import App, Router, RouterService


struct TestResponse(Copyable, Deinitable, Movable):
    """Collected HTTP response returned by `TestClient`."""

    var status: StatusCode
    var headers: HeaderMap
    var body: Bytes

    def __init__(
        out self,
        status: StatusCode,
        var headers: HeaderMap,
        var body: Bytes,
    ):
        self.status = status
        self.headers = headers^
        self.body = body^

    def __init__(out self, *, copy: Self):
        self.status = copy.status
        self.headers = copy.headers.copy()
        self.body = copy.body.copy()

    @inline(.always)
    def bytes(ref self) -> ref[self] Bytes:
        return self.body

    def text(self) raises Rejection -> String:
        var sp = self.body.as_span()
        if len(sp) == 0:
            return String()
        if not validate_utf8(sp):
            raise Rejection.bad_request("invalid utf-8 in test response body")
        return String(unsafe_from_utf8=sp)

    @inline(.always)
    def header(self, id: HeaderId) -> Optional[Bytes]:
        return self.headers.get(id)

    @inline(.always)
    def header(self, name: StringSpan) -> Optional[Bytes]:
        return self.headers.get(name)

    def header_str(self, id: HeaderId) -> Optional[String]:
        if case .some(val) = self.headers.get(id):
            return Optional(String(from_utf8_lossy=val.as_span()))
        return None

    def header_str(self, name: StringSpan) -> Optional[String]:
        if case .some(val) = self.headers.get(name):
            return Optional(String(from_utf8_lossy=val.as_span()))
        return None

    def json[T: Deinitable & Movable](self) raises Rejection -> T:
        var parsed = Json[T].from_bytes(self.body.as_span())
        return parsed^.into_value()

    def assert_status(self, expected: StatusCode) raises:
        if self.status != expected:
            raise Error(
                String(
                    "expected HTTP status ",
                    expected.as_u16(),
                    ", got ",
                    self.status.as_u16(),
                )
            )


struct TestClient[S: Service & Deinitable = RouterService](Deinitable, Movable):
    """In-process zero-socket test client driving any `perno-web` `App`, `Router`, or `Service`.
    """

    var _svc: Self.S
    var _stop_token: StopToken

    def __init__(
        out self,
        var svc: Self.S,
        stop_token: StopToken = StopToken(),
    ):
        self._svc = svc^
        self._stop_token = stop_token.copy()

    def __init__(out self, *, deinit move: Self):
        self._svc = move._svc^
        self._stop_token = move._stop_token^

    @staticmethod
    def from_app(
        var app: App, shard_id: Int = 0
    ) raises -> TestClient[RouterService]:
        var svc = app^.into_service(shard_id)
        return TestClient[RouterService](svc^)

    @staticmethod
    def from_router(
        var router: Router, shard_id: Int = 0
    ) -> TestClient[RouterService]:
        var svc = router^.into_service(shard_id)
        return TestClient[RouterService](svc^)

    def send_with_io[
        I: Io
    ](mut self, mut io: I, var req: Request) raises HttpError -> TestResponse:
        """Dispatches `req` against the wrapped service using an explicit `I: Io` (e.g. `FiberIo[SimProactor]`).

        Enables testing async fiber/streaming handlers (`Sse`, `NdjsonResponse`,
        `ServeDir`, `BodyChannel`, timers, virtual clocks) directly via `TestClient`.
        """
        comptime assert (
            Self.S.Request == Request
        ), "TestClient Service.Request must be perno_http.Request"
        comptime assert (
            Self.S.Response == Response
        ), "TestClient Service.Response must be perno_http.Response"
        comptime assert (
            Self.S.Error == HttpError
        ), "TestClient Service.Error must be perno_http.HttpError"
        var resp: Response
        try:
            var raw = self._svc.call(
                io,
                rebind_var[Self.S.Request](req^),
                self._stop_token,
            )
            resp = rebind_var[Response](raw^)
        except err:
            raise rebind_var[HttpError](err^)
        var status = resp.status
        var headers = resp.headers.copy()
        var body_bytes = resp.take_body().collect(io)
        return TestResponse(status, headers^, body_bytes^)

    def send(mut self, var req: Request) raises HttpError -> TestResponse:
        var io = EagerIo()
        return self.send_with_io(io, req^)

    def send_sim(
        mut self,
        var req: Request,
        *,
        seed: UInt64 = 1,
        strict_fds: Bool = True,
    ) raises -> TestResponse:
        """Executes `req` inside a deterministic `SimProactor` fiber, collecting streaming bodies and draining shard tasks.
        """
        var client_ptr = Pointer(to=self).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var req_opt = Optional(req^)
        var req_ptr = Pointer(to=req_opt).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        def _entry(
            mut io: FiberIo[SimProactor],
        ) raises {imm client_ptr, imm req_ptr} -> TestResponse:
            var r = req_ptr[].unsafe_take()
            var out = client_ptr[].send_with_io(io, r^)
            client_ptr[]._svc.on_shard_shutdown(io)
            return out^

        var sim = sim_run(_entry, seed=seed, strict_fds=strict_fds)
        _ = req_opt^
        return sim.value.copy()

    def request_with_io[
        I: Io
    ](
        mut self,
        mut io: I,
        method: Method,
        uri: StringSpan,
        var body: Bytes = Bytes(),
        var headers: HeaderMap = HeaderMap(),
    ) raises HttpError -> TestResponse:
        var parsed_uri = Uri.parse(Bytes.copy_from(uri.as_bytes()))
        var req_body = Body.full(body^) if len(body) > 0 else Body.empty()
        var req = Request(
            method=method,
            uri=parsed_uri^,
            headers=headers^,
            body=req_body^,
        )
        return self.send_with_io(io, req^)

    def get_with_io[
        I: Io
    ](
        mut self,
        mut io: I,
        uri: StringSpan,
        var headers: HeaderMap = HeaderMap(),
    ) raises HttpError -> TestResponse:
        return self.request_with_io(io, Method.GET, uri, Bytes(), headers^)

    def post_with_io[
        I: Io
    ](
        mut self,
        mut io: I,
        uri: StringSpan,
        var body: Bytes = Bytes(),
        content_type: Optional[StaticString] = None,
    ) raises HttpError -> TestResponse:
        var hdrs = HeaderMap()
        if case .some(ct) = content_type:
            hdrs.append_validated(
                HeaderId.CONTENT_TYPE, Bytes(), Bytes.from_static(ct)
            )
        return self.request_with_io(io, Method.POST, uri, body^, hdrs^)

    def request_sim(
        mut self,
        method: Method,
        uri: StringSpan,
        var body: Bytes = Bytes(),
        var headers: HeaderMap = HeaderMap(),
        *,
        seed: UInt64 = 1,
        strict_fds: Bool = True,
    ) raises -> TestResponse:
        var parsed_uri = Uri.parse(Bytes.copy_from(uri.as_bytes()))
        var req_body = Body.full(body^) if len(body) > 0 else Body.empty()
        var req = Request(
            method=method,
            uri=parsed_uri^,
            headers=headers^,
            body=req_body^,
        )
        return self.send_sim(req^, seed=seed, strict_fds=strict_fds)

    def get_sim(
        mut self,
        uri: StringSpan,
        var headers: HeaderMap = HeaderMap(),
        *,
        seed: UInt64 = 1,
        strict_fds: Bool = True,
    ) raises -> TestResponse:
        return self.request_sim(
            Method.GET,
            uri,
            Bytes(),
            headers^,
            seed=seed,
            strict_fds=strict_fds,
        )

    def post_sim(
        mut self,
        uri: StringSpan,
        var body: Bytes = Bytes(),
        content_type: Optional[StaticString] = None,
        *,
        seed: UInt64 = 1,
        strict_fds: Bool = True,
    ) raises -> TestResponse:
        var hdrs = HeaderMap()
        if case .some(ct) = content_type:
            hdrs.append_validated(
                HeaderId.CONTENT_TYPE, Bytes(), Bytes.from_static(ct)
            )
        return self.request_sim(
            Method.POST,
            uri,
            body^,
            hdrs^,
            seed=seed,
            strict_fds=strict_fds,
        )

    def request(
        mut self,
        method: Method,
        uri: StringSpan,
        var body: Bytes = Bytes(),
        var headers: HeaderMap = HeaderMap(),
    ) raises HttpError -> TestResponse:
        var parsed_uri = Uri.parse(Bytes.copy_from(uri.as_bytes()))
        var req_body = Body.full(body^) if len(body) > 0 else Body.empty()
        var req = Request(
            method=method,
            uri=parsed_uri^,
            headers=headers^,
            body=req_body^,
        )
        return self.send(req^)

    def get(mut self, uri: StringSpan) raises HttpError -> TestResponse:
        return self.request(Method.GET, uri)

    def get(
        mut self, uri: StringSpan, var headers: HeaderMap
    ) raises HttpError -> TestResponse:
        return self.request(Method.GET, uri, Bytes(), headers^)

    def head(mut self, uri: StringSpan) raises HttpError -> TestResponse:
        return self.request(Method.HEAD, uri)

    def delete(mut self, uri: StringSpan) raises HttpError -> TestResponse:
        return self.request(Method.DELETE, uri)

    def options(mut self, uri: StringSpan) raises HttpError -> TestResponse:
        return self.request(Method.OPTIONS, uri)

    def post(
        mut self,
        uri: StringSpan,
        var body: Bytes = Bytes(),
        content_type: Optional[StaticString] = None,
    ) raises HttpError -> TestResponse:
        var hdrs = HeaderMap()
        if case .some(ct) = content_type:
            hdrs.append_validated(
                HeaderId.CONTENT_TYPE, Bytes(), Bytes.from_static(ct)
            )
        return self.request(Method.POST, uri, body^, hdrs^)

    def post_text(
        mut self, uri: StringSpan, text: StringSpan
    ) raises HttpError -> TestResponse:
        return self.post(
            uri,
            Bytes.copy_from(text.as_bytes()),
            Optional[StaticString]("text/plain; charset=utf-8"),
        )

    def post_json_raw(
        mut self, uri: StringSpan, raw_json: StringSpan
    ) raises HttpError -> TestResponse:
        return self.post(
            uri,
            Bytes.copy_from(raw_json.as_bytes()),
            Optional[StaticString]("application/json"),
        )

    def post_json[
        T: AnyType
    ](
        mut self, uri: StringSpan, ref payload: T
    ) raises HttpError -> TestResponse:
        var buf = BytesMut(capacity=256)
        var w = JsonWriter(
            Pointer(to=buf).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        )
        write_json_value(payload, w)
        return self.post(
            uri,
            buf^.freeze(),
            Optional[StaticString]("application/json"),
        )

    def put_json[
        T: AnyType
    ](
        mut self, uri: StringSpan, ref payload: T
    ) raises HttpError -> TestResponse:
        var buf = BytesMut(capacity=256)
        var w = JsonWriter(
            Pointer(to=buf).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        )
        write_json_value(payload, w)
        var hdrs = HeaderMap()
        hdrs.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/json"),
        )
        return self.request(Method.PUT, uri, buf^.freeze(), hdrs^)

    def patch_json[
        T: AnyType
    ](
        mut self, uri: StringSpan, ref payload: T
    ) raises HttpError -> TestResponse:
        var buf = BytesMut(capacity=256)
        var w = JsonWriter(
            Pointer(to=buf).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        )
        write_json_value(payload, w)
        var hdrs = HeaderMap()
        hdrs.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/json"),
        )
        return self.request(Method.PATCH, uri, buf^.freeze(), hdrs^)

    def post_form(
        mut self, uri: StringSpan, form_body: StringSpan
    ) raises HttpError -> TestResponse:
        return self.post(
            uri,
            Bytes.copy_from(form_body.as_bytes()),
            Optional[StaticString]("application/x-www-form-urlencoded"),
        )
