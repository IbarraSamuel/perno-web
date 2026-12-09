"""Zero-vtable `perno.service.Layer` middleware (`RequestId`, `Cors`, `BodyLimit`, `Timeout`, `SecurityHeaders`, `Trace`)."""

from std.builtin.rebind import downcast, rebind_var
from std.collections import List, Span
from std.memory import MutOpaquePointer, MutPointer, Pointer
from std.sys import inlined_assembly

from perno.bytes import Bytes
from perno.core.duration import Duration
from perno.core.header import (
    IntrusiveOpHeader,
    OpKind,
    OpStateCode,
    TimerNode,
    WorkerHandle,
)
from perno.core.stop import StopCallbackNode, StopSource, StopToken
from perno.core.traits import Send, Sync
from perno.io.traits import Io
from perno.service import Layer, Service
from perno_http.error import HttpError
from perno_http.headers import HeaderId, HeaderMap, validate_header_value
from perno_http.method import Method
from perno_http.request import Request
from perno_http.response import Response
from perno_http.service import MakeService
from perno_http.status import StatusCode
from perno_web.error import Rejection, WebError, WebErrorCode
from perno_web.extract import parse_decimal_int
from perno_web.response import BodyLimitAware
from perno_web.scratch import LocalRc, ResponseScratchPool


# ===-----------------------------------------------------------------------===#
# LayeredMakeService (Applies a Send+Copyable Layer Per-Shard)
# ===-----------------------------------------------------------------------===#


struct LayeredMakeService[
    M: MakeService & Copyable & Deinitable & Sync,
    L: Layer & Copyable & Deinitable,
](Copyable, Deinitable, MakeService, Movable, Send, Sync):
    """Wraps a `MakeService` with a `Layer`, instantiating the layer stack per shard.
    """

    comptime Svc = downcast[
        Self.L.Wrapped[Self.M.Svc], Service & Copyable & Deinitable
    ]

    var _inner: Self.M
    var _layer: Self.L

    def __init__(out self, var inner: Self.M, var layer: Self.L):
        comptime assert conforms_to(
            Self.L.Wrapped[Self.M.Svc], Copyable & Deinitable
        ), (
            "LayeredMakeService requires Layer.Wrapped[M.Svc] to be Copyable &"
            " Deinitable"
        )
        self._inner = inner^
        self._layer = layer^

    def __init__(out self, *, copy: Self):
        self._inner = copy._inner.copy()
        self._layer = copy._layer.copy()

    def make_service(mut self, shard_idx: Int) raises -> Self.Svc:
        var svc = self._inner.make_service(shard_idx)
        return rebind_var[Self.Svc](self._layer.copy().layer(svc^))

    @inline(.always)
    def with_layer[
        Next: Layer & Copyable & Deinitable
    ](deinit self, var next: Next) -> LayeredMakeService[Self, Next]:
        return LayeredMakeService[Self, Next](self^, next^)


struct WebStackLayer[
    Inner: Layer & Copyable & Deinitable,
    Outer: Layer & Copyable & Deinitable,
](
    Copyable,
    Deinitable,
    Layer,
    Movable,
    Send where conforms_to(Inner, Send) and conforms_to(Outer, Send),
):
    """`Copyable` static composition of two `Copyable` `Layer`s for `LayeredMakeService`.
    """

    comptime Wrapped[S: Service] = Self.Outer.Wrapped[Self.Inner.Wrapped[S]]

    var _inner: Self.Inner
    var _outer: Self.Outer

    @inline(.always)
    def __init__(out self, var inner: Self.Inner, var outer: Self.Outer):
        self._inner = inner^
        self._outer = outer^

    @inline(.always)
    def __init__(out self, *, copy: Self):
        self._inner = copy._inner.copy()
        self._outer = copy._outer.copy()

    @inline(.always)
    def layer[S: Service](deinit self, var inner: S) -> Self.Wrapped[S]:
        return self._outer^.layer(self._inner^.layer(inner^))


# ===-----------------------------------------------------------------------===#
# RequestId & RequestIdLayer (`alloc_spy == 0` via Shard-Local Scratch Pool)
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct RequestId(
    Copyable, Defaultable, Deinitable, Equatable, Movable, Send, Writable
):
    """Validated HTTP request ID (forwarded `x-request-id` or shard-local hex ID).
    """

    var id: Bytes

    @inline(.always)
    def __init__(out self):
        self.id = Bytes()

    @inline(.always)
    def __eq__(self, other: Self) -> Bool:
        return self.id == other.id

    def write_to(self, mut writer: Some[Writer]):
        writer.write(StringSpan(unsafe_from_utf8=self.id.as_span()))


@inline(.always)
def _is_valid_request_id(sp: Span[UInt8, _]) -> Bool:
    var n = len(sp)
    if n == 0 or n > 128:
        return False
    for i in range(n):
        var b = sp[i]
        if b < 0x21 or b > 0x7E:
            return False
    return True


@inline(.always)
def _call_inner_http[
    S: Service
](
    mut inner: S, mut io: Some[Io], var req: Request, tok: StopToken
) raises HttpError -> Response:
    comptime assert (
        S.Request == Request
    ), "middleware inner Service.Request must be perno_http.Request"
    comptime assert (
        S.Response == Response
    ), "middleware inner Service.Response must be perno_http.Response"
    comptime assert (
        S.Error == HttpError
    ), "middleware inner Service.Error must be perno_http.HttpError"
    try:
        var raw = inner.call(io, rebind_var[S.Request](req^), tok)
        return rebind_var[Response](raw^)
    except err:
        raise rebind_var[HttpError](err^)


struct RequestIdService[S: Service](
    BodyLimitAware,
    Copyable where conforms_to(S, Copyable),
    Deinitable where conforms_to(S, Deinitable),
    Movable,
    Service,
):
    """Middleware `Service` assigning/forwarding `x-request-id` with `alloc_spy == 0`.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _inner: Self.S
    var _insert_extension: Bool
    var _trust_incoming: Bool
    var _pool: LocalRc[ResponseScratchPool]

    def __init__(
        out self,
        var inner: Self.S,
        insert_extension: Bool,
        trust_incoming: Bool,
        shard_id: Int,
    ):
        self._inner = inner^
        self._insert_extension = insert_extension
        self._trust_incoming = trust_incoming
        self._pool = LocalRc(
            ResponseScratchPool(
                slab_size=4096,
                ring_size=ResponseScratchPool.DEFAULT_RING_SIZE,
                shard_id=shard_id,
            )
        )

    def __init__(out self, *, copy: Self) where conforms_to(Self.S, Copyable):
        self._inner = rebind_var[Self.S](
            Pointer(to=copy._inner)
            .unsafe_bitcast[downcast[Self.S, Copyable]]()[]
            .copy()
        )
        self._insert_extension = copy._insert_extension
        self._trust_incoming = copy._trust_incoming
        self._pool = copy._pool.copy()

    @inline(.always)
    def _prepare_id(mut self, mut req: Request) -> Bytes:
        var id_bytes = Bytes()
        if self._trust_incoming:
            if case .some(ref existing) = req.headers.get(
                HeaderId.X_REQUEST_ID
            ):
                if _is_valid_request_id(existing.as_span()):
                    id_bytes = existing.copy()
        if len(id_bytes) == 0:
            id_bytes = self._pool.as_mut_ptr()[].next_request_id_bytes()
        if self._insert_extension:
            _ = req.extensions.insert(RequestId(id_bytes.copy()))
        return id_bytes^

    @inline(.always)
    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        var id_bytes = self._prepare_id(req)
        var r = _call_inner_http(self._inner, io, req^, tok)
        if not r.headers.contains(HeaderId.X_REQUEST_ID):
            r.headers.append_validated(
                HeaderId.X_REQUEST_ID, Bytes(), id_bytes^
            )
        return r^

    def call_with_body_limit[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        body_limit: Int,
    ) raises HttpError -> Response:
        var id_bytes = self._prepare_id(req)
        var r: Response
        comptime if conforms_to(Self.S, BodyLimitAware):
            r = (
                Pointer(to=self._inner)
                .unsafe_bitcast[downcast[Self.S, BodyLimitAware]]()[]
                .call_with_body_limit(io, req^, tok, body_limit)
            )
        else:
            r = _call_inner_http(self._inner, io, req^, tok)
        if not r.headers.contains(HeaderId.X_REQUEST_ID):
            r.headers.append_validated(
                HeaderId.X_REQUEST_ID, Bytes(), id_bytes^
            )
        return r^


struct RequestIdLayer(Copyable, Deinitable, Layer, Movable, Send):
    """Zero-alloc `x-request-id` layer (`insert_extension=False` by default for `alloc_spy == 0`).
    """

    comptime Wrapped[S: Service] = RequestIdService[S]

    var insert_extension: Bool
    var trust_incoming: Bool
    var shard_id: Int

    @inline(.always)
    def __init__(
        out self,
        *,
        insert_extension: Bool = False,
        trust_incoming: Bool = True,
        shard_id: Int = 0,
    ):
        self.insert_extension = insert_extension
        self.trust_incoming = trust_incoming
        self.shard_id = shard_id

    @inline(.always)
    def layer[S: Service](deinit self, var inner: S) -> RequestIdService[S]:
        return RequestIdService[S](
            inner^, self.insert_extension, self.trust_incoming, self.shard_id
        )


# ===-----------------------------------------------------------------------===#
# BodyLimitLayer (`413` Pre-Check + Zero-Alloc BodyLimitAware Propagation)
# ===-----------------------------------------------------------------------===#


struct BodyLimitService[S: Service](
    BodyLimitAware,
    Copyable where conforms_to(S, Copyable),
    Deinitable where conforms_to(S, Deinitable),
    Movable,
    Service,
):
    """Middleware `Service` enforcing request body limits without `Extensions.insert()` on hot paths.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _inner: Self.S
    var _max_bytes: Int

    @inline(.always)
    def __init__(out self, var inner: Self.S, max_bytes: Int):
        self._inner = inner^
        self._max_bytes = max_bytes if max_bytes >= 0 else 0

    def __init__(out self, *, copy: Self) where conforms_to(Self.S, Copyable):
        self._inner = rebind_var[Self.S](
            Pointer(to=copy._inner)
            .unsafe_bitcast[downcast[Self.S, Copyable]]()[]
            .copy()
        )
        self._max_bytes = copy._max_bytes

    @inline(.always)
    def _precheck_limit(self, mut req: Request, eff_limit: Int) -> Bool:
        if case .some(cl_sp) = req.headers.get_span(HeaderId.CONTENT_LENGTH):
            if case .some(cl) = parse_decimal_int(cl_sp):
                if cl > eff_limit:
                    req.take_body().abort()
                    return False
            else:
                req.take_body().abort()
                return False
        if case .some(klen) = req.body.known_len():
            if klen > eff_limit:
                req.take_body().abort()
                return False
        return True

    @inline(.always)
    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        return self.call_with_body_limit(io, req^, tok, self._max_bytes)

    def call_with_body_limit[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        body_limit: Int,
    ) raises HttpError -> Response:
        var eff_limit = body_limit if body_limit < self._max_bytes else (
            self._max_bytes
        )
        if not self._precheck_limit(req, eff_limit):
            return Rejection.payload_too_large().into_response()
        comptime if conforms_to(Self.S, BodyLimitAware):
            return (
                Pointer(to=self._inner)
                .unsafe_bitcast[downcast[Self.S, BodyLimitAware]]()[]
                .call_with_body_limit(io, req^, tok, eff_limit)
            )
        else:
            return _call_inner_http(self._inner, io, req^, tok)


struct BodyLimitLayer(Copyable, Defaultable, Deinitable, Layer, Movable, Send):
    """Enforces maximum request body size (`413 Payload Too Large`) with zero steady-state allocations.
    """

    comptime Wrapped[S: Service] = BodyLimitService[S]

    var max_bytes: Int

    @inline(.always)
    def __init__(out self):
        self.max_bytes = 4 * 1024 * 1024

    @inline(.always)
    def __init__(out self, max_bytes: Int):
        self.max_bytes = max_bytes if max_bytes >= 0 else 0

    @inline(.always)
    def layer[S: Service](deinit self, var inner: S) -> BodyLimitService[S]:
        return BodyLimitService[S](inner^, self.max_bytes)


# ===-----------------------------------------------------------------------===#
# SecurityHeadersLayer (`alloc_spy == 0` Static Headers)
# ===-----------------------------------------------------------------------===#


struct SecurityHeadersService[S: Service](
    BodyLimitAware,
    Copyable where conforms_to(S, Copyable),
    Deinitable where conforms_to(S, Deinitable),
    Movable,
    Service,
):
    """Middleware `Service` attaching baseline HTTP security headers (`alloc_spy == 0`).
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _inner: Self.S
    var _frame_options: Bytes
    var _referrer_policy: Bytes
    var _hsts_value: Bytes
    var _hsts_tls_only: Bool

    def __init__(
        out self,
        var inner: Self.S,
        var frame_options: Bytes,
        var referrer_policy: Bytes,
        var hsts_value: Bytes,
        hsts_tls_only: Bool,
    ):
        self._inner = inner^
        self._frame_options = frame_options^
        self._referrer_policy = referrer_policy^
        self._hsts_value = hsts_value^
        self._hsts_tls_only = hsts_tls_only

    def __init__(out self, *, copy: Self) where conforms_to(Self.S, Copyable):
        self._inner = rebind_var[Self.S](
            Pointer(to=copy._inner)
            .unsafe_bitcast[downcast[Self.S, Copyable]]()[]
            .copy()
        )
        self._frame_options = copy._frame_options.copy()
        self._referrer_policy = copy._referrer_policy.copy()
        self._hsts_value = copy._hsts_value.copy()
        self._hsts_tls_only = copy._hsts_tls_only

    @inline(.always)
    def _apply_headers(self, mut resp: Response, is_tls: Bool):
        resp.headers.append_validated(
            HeaderId.CUSTOM,
            Bytes.from_static("x-content-type-options"),
            Bytes.from_static("nosniff"),
        )
        if len(self._frame_options) > 0:
            resp.headers.append_validated(
                HeaderId.CUSTOM,
                Bytes.from_static("x-frame-options"),
                self._frame_options.copy(),
            )
        if len(self._referrer_policy) > 0:
            resp.headers.append_validated(
                HeaderId.CUSTOM,
                Bytes.from_static("referrer-policy"),
                self._referrer_policy.copy(),
            )
        if len(self._hsts_value) > 0 and (is_tls or not self._hsts_tls_only):
            resp.headers.append_validated(
                HeaderId.CUSTOM,
                Bytes.from_static("strict-transport-security"),
                self._hsts_value.copy(),
            )

    @inline(.always)
    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        var is_tls = False
        if case .some(ref ci) = req.connection_info:
            is_tls = ci.is_tls()
        var r = _call_inner_http(self._inner, io, req^, tok)
        self._apply_headers(r, is_tls)
        return r^

    def call_with_body_limit[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        body_limit: Int,
    ) raises HttpError -> Response:
        var is_tls = False
        if case .some(ref ci) = req.connection_info:
            is_tls = ci.is_tls()
        var r: Response
        comptime if conforms_to(Self.S, BodyLimitAware):
            r = (
                Pointer(to=self._inner)
                .unsafe_bitcast[downcast[Self.S, BodyLimitAware]]()[]
                .call_with_body_limit(io, req^, tok, body_limit)
            )
        else:
            r = _call_inner_http(self._inner, io, req^, tok)
        self._apply_headers(r, is_tls)
        return r^


struct SecurityHeadersLayer(Copyable, Deinitable, Layer, Movable, Send):
    """Adds `X-Content-Type-Options: nosniff`, `X-Frame-Options`, `Referrer-Policy`, and optional HSTS.
    """

    comptime Wrapped[S: Service] = SecurityHeadersService[S]

    var frame_options: Bytes
    var referrer_policy: Bytes
    var hsts_value: Bytes
    var hsts_tls_only: Bool

    def __init__(
        out self,
        *,
        frame_options: StaticString = "DENY",
        referrer_policy: StaticString = "no-referrer",
        hsts_value: StaticString = "max-age=31536000; includeSubDomains",
        hsts_tls_only: Bool = True,
    ):
        self.frame_options = Bytes.from_static(frame_options)
        self.referrer_policy = Bytes.from_static(referrer_policy)
        self.hsts_value = Bytes.from_static(hsts_value)
        self.hsts_tls_only = hsts_tls_only

    @inline(.always)
    def layer[
        S: Service
    ](deinit self, var inner: S) -> SecurityHeadersService[S]:
        return SecurityHeadersService[S](
            inner^,
            self.frame_options^,
            self.referrer_policy^,
            self.hsts_value^,
            self.hsts_tls_only,
        )


# ===-----------------------------------------------------------------------===#
# CorsLayer (RFC-Compliant CORS with Wildcard+Credentials Guard)
# ===-----------------------------------------------------------------------===#


struct CorsService[S: Service](
    BodyLimitAware,
    Copyable where conforms_to(S, Copyable),
    Deinitable where conforms_to(S, Deinitable),
    Movable,
    Service,
):
    """Middleware `Service` enforcing CORS headers and `OPTIONS` preflight handling.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _inner: Self.S
    var _allow_any_origin: Bool
    var _allow_origins: List[Bytes]
    var _allow_methods: Bytes
    var _allow_headers: Bytes
    var _expose_headers: Bytes
    var _allow_credentials: Bool
    var _max_age_bytes: Bytes

    def __init__(
        out self,
        var inner: Self.S,
        allow_any_origin: Bool,
        var allow_origins: List[Bytes],
        var allow_methods: Bytes,
        var allow_headers: Bytes,
        var expose_headers: Bytes,
        allow_credentials: Bool,
        var max_age_bytes: Bytes,
    ):
        self._inner = inner^
        self._allow_any_origin = allow_any_origin
        self._allow_origins = allow_origins^
        self._allow_methods = allow_methods^
        self._allow_headers = allow_headers^
        self._expose_headers = expose_headers^
        self._allow_credentials = allow_credentials
        self._max_age_bytes = max_age_bytes^

    def __init__(out self, *, copy: Self) where conforms_to(Self.S, Copyable):
        self._inner = rebind_var[Self.S](
            Pointer(to=copy._inner)
            .unsafe_bitcast[downcast[Self.S, Copyable]]()[]
            .copy()
        )
        self._allow_any_origin = copy._allow_any_origin
        self._allow_origins = copy._allow_origins.copy()
        self._allow_methods = copy._allow_methods.copy()
        self._allow_headers = copy._allow_headers.copy()
        self._expose_headers = copy._expose_headers.copy()
        self._allow_credentials = copy._allow_credentials
        self._max_age_bytes = copy._max_age_bytes.copy()

    def _match_origin(self, origin: Span[UInt8, _]) -> Optional[Bytes]:
        if self._allow_any_origin and not self._allow_credentials:
            return Optional(Bytes.from_static("*"))
        for i in range(len(self._allow_origins)):
            if self._allow_origins[i].as_span() == origin:
                return Optional(self._allow_origins[i].copy())
        return None

    def _apply_cors(
        self,
        mut resp: Response,
        matched_origin: Optional[Bytes],
        is_preflight: Bool,
    ):
        if not self._allow_any_origin or self._allow_credentials:
            resp.headers.append_validated(
                HeaderId.VARY, Bytes(), Bytes.from_static("origin")
            )
        if case .some(ref orig) = matched_origin:
            resp.headers.append_validated(
                HeaderId.ACCESS_CONTROL_ALLOW_ORIGIN, Bytes(), orig.copy()
            )
            if self._allow_credentials:
                resp.headers.append_validated(
                    HeaderId.ACCESS_CONTROL_ALLOW_CREDENTIALS,
                    Bytes(),
                    Bytes.from_static("true"),
                )
            if is_preflight:
                if len(self._allow_methods) > 0:
                    resp.headers.append_validated(
                        HeaderId.ACCESS_CONTROL_ALLOW_METHODS,
                        Bytes(),
                        self._allow_methods.copy(),
                    )
                if len(self._allow_headers) > 0:
                    resp.headers.append_validated(
                        HeaderId.ACCESS_CONTROL_ALLOW_HEADERS,
                        Bytes(),
                        self._allow_headers.copy(),
                    )
                if len(self._max_age_bytes) > 0:
                    resp.headers.append_validated(
                        HeaderId.ACCESS_CONTROL_MAX_AGE,
                        Bytes(),
                        self._max_age_bytes.copy(),
                    )
            else:
                if len(self._expose_headers) > 0:
                    resp.headers.append_validated(
                        HeaderId.ACCESS_CONTROL_EXPOSE_HEADERS,
                        Bytes(),
                        self._expose_headers.copy(),
                    )

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        return self.call_with_body_limit(io, req^, tok, -1)

    def call_with_body_limit[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        body_limit: Int,
    ) raises HttpError -> Response:
        var matched: Optional[Bytes] = None
        if case .some(orig_sp) = req.headers.get_span(HeaderId.ORIGIN):
            matched = self._match_origin(orig_sp)
        elif self._allow_any_origin and not self._allow_credentials:
            matched = Optional(Bytes.from_static("*"))

        if req.method == Method.OPTIONS and (
            req.headers.contains("access-control-request-method")
        ):
            req.take_body().abort()
            var pf = Response(status=StatusCode.NO_CONTENT)
            self._apply_cors(pf, matched, is_preflight=True)
            return pf^

        var r: Response
        comptime if conforms_to(Self.S, BodyLimitAware):
            if body_limit >= 0:
                r = (
                    Pointer(to=self._inner)
                    .unsafe_bitcast[downcast[Self.S, BodyLimitAware]]()[]
                    .call_with_body_limit(io, req^, tok, body_limit)
                )
            else:
                r = _call_inner_http(self._inner, io, req^, tok)
        else:
            r = _call_inner_http(self._inner, io, req^, tok)
        self._apply_cors(r, matched, is_preflight=False)
        return r^


struct CorsLayer(Copyable, Defaultable, Deinitable, Layer, Movable, Send):
    """Configurable CORS `Layer` rejecting unsafe `allow_origins='*'` + `allow_credentials=True`.
    """

    comptime Wrapped[S: Service] = CorsService[S]

    var allow_any_origin: Bool
    var allow_origins: List[Bytes]
    var allow_methods: Bytes
    var allow_headers: Bytes
    var expose_headers: Bytes
    var allow_credentials: Bool
    var max_age_bytes: Bytes

    def __init__(out self):
        self.allow_any_origin = True
        self.allow_origins = List[Bytes]()
        self.allow_methods = Bytes.from_static(
            "GET, POST, PUT, DELETE, PATCH, OPTIONS"
        )
        self.allow_headers = Bytes.from_static(
            "Content-Type, Authorization, X-Request-Id"
        )
        self.expose_headers = Bytes()
        self.allow_credentials = False
        self.max_age_bytes = Bytes()

    @staticmethod
    def create(
        *,
        allow_any_origin: Bool = False,
        var allow_origins: List[String] = List[String](),
        allow_methods: StringSpan = "GET, POST, PUT, DELETE, PATCH, OPTIONS",
        allow_headers: StringSpan = "Content-Type, Authorization, X-Request-Id",
        expose_headers: StringSpan = "",
        allow_credentials: Bool = False,
        max_age: Optional[Int] = None,
    ) raises WebError -> Self:
        if allow_any_origin and allow_credentials:
            raise WebError.simple(
                WebErrorCode.BAD_REQUEST,
                (
                    "CORS wildcard '*' origin cannot be combined with"
                    " allow_credentials=True"
                ),
            )
        var out = Self()
        out.allow_any_origin = allow_any_origin
        out.allow_origins = List[Bytes](capacity=len(allow_origins))
        for i in range(len(allow_origins)):
            var orig = allow_origins[i]
            if orig == "*" and allow_credentials:
                raise WebError.simple(
                    WebErrorCode.BAD_REQUEST,
                    (
                        "CORS wildcard '*' origin cannot be combined with"
                        " allow_credentials=True"
                    ),
                )
            try:
                validate_header_value(orig.as_bytes())
            except err:
                raise WebError.from_http_error(err)
            out.allow_origins.append(Bytes.copy_from(orig.as_bytes()))
        try:
            validate_header_value(allow_methods.as_bytes())
            validate_header_value(allow_headers.as_bytes())
            validate_header_value(expose_headers.as_bytes())
        except err:
            raise WebError.from_http_error(err)
        out.allow_methods = Bytes.copy_from(allow_methods.as_bytes())
        out.allow_headers = Bytes.copy_from(allow_headers.as_bytes())
        out.expose_headers = Bytes.copy_from(expose_headers.as_bytes())
        out.allow_credentials = allow_credentials
        if case .some(sec) = max_age:
            var s = String(sec if sec >= 0 else 0)
            out.max_age_bytes = Bytes.copy_from(s.as_bytes())
        return out^

    def __init__(out self, *, copy: Self):
        self.allow_any_origin = copy.allow_any_origin
        self.allow_origins = copy.allow_origins.copy()
        self.allow_methods = copy.allow_methods.copy()
        self.allow_headers = copy.allow_headers.copy()
        self.expose_headers = copy.expose_headers.copy()
        self.allow_credentials = copy.allow_credentials
        self.max_age_bytes = copy.max_age_bytes.copy()

    @inline(.always)
    def layer[S: Service](deinit self, var inner: S) -> CorsService[S]:
        return CorsService[S](
            inner^,
            self.allow_any_origin,
            self.allow_origins^,
            self.allow_methods^,
            self.allow_headers^,
            self.expose_headers^,
            self.allow_credentials,
            self.max_age_bytes^,
        )


# ===-----------------------------------------------------------------------===#
# TimeoutLayer (Zero-Alloc Stack-Pinned TimingWheel + Child StopToken)
# ===-----------------------------------------------------------------------===#


struct _WebTimeoutGuard(Defaultable, not Movable):
    var timer_hdr: IntrusiveOpHeader  # Offset 0 ABI overlay!
    var timer_node: TimerNode
    var child_stop: StopSource
    var outer_stop_node: StopCallbackNode
    var timed_out: Bool
    var outer_stopped: Bool
    var done: Bool
    var timer_scheduled: Bool

    def __init__(out self):
        self.timer_hdr = IntrusiveOpHeader(OpKind.TIMEOUT, Self._on_timer)
        self.timer_node = TimerNode()
        self.child_stop = StopSource()
        self.outer_stop_node = StopCallbackNode()
        self.timed_out = False
        self.outer_stopped = False
        self.done = False
        self.timer_scheduled = False

    @staticmethod
    def _on_timer(
        hdr_ptr: MutPointer[IntrusiveOpHeader, MutUntrackedOrigin],
        mut worker: WorkerHandle,
        res: Int32,
        flags: UInt32,
    ):
        _ = res
        _ = flags
        var gp = hdr_ptr.unsafe_bitcast[Self]()
        gp[].timer_hdr.state = OpStateCode.DONE
        gp[].timer_scheduled = False
        if gp[].done or gp[].outer_stopped:
            return
        gp[].timed_out = True
        _ = gp[].child_stop.request_stop(worker)

    @staticmethod
    def _on_outer_stop(
        ctx: MutOpaquePointer[MutUntrackedOrigin], mut worker: WorkerHandle
    ):
        var gp = ctx.unsafe_bitcast[Self]()
        if gp[].done:
            return
        gp[].outer_stopped = True
        if gp[].timer_scheduled:
            gp[].timer_scheduled = False
            worker.cancel_timer(
                Pointer(to=gp[].timer_node).unsafe_origin_cast[
                    MutUntrackedOrigin
                ]()
            )
        _ = gp[].child_stop.request_stop(worker)


@inline(.always)
def _disarm_web_timeout[
    I: Io
](
    gp: MutPointer[_WebTimeoutGuard, MutUntrackedOrigin],
    mut io: I,
    stop_token: StopToken,
):
    gp[].done = True
    if gp[].timer_scheduled:
        gp[].timer_scheduled = False
        io.worker().cancel_timer(
            Pointer(to=gp[].timer_node).unsafe_origin_cast[MutUntrackedOrigin]()
        )
    if stop_token.stop_possible():
        stop_token.unregister_callback(
            Pointer(to=gp[].outer_stop_node).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
        )


struct TimeoutService[S: Service](
    BodyLimitAware,
    Copyable where conforms_to(S, Copyable),
    Deinitable where conforms_to(S, Deinitable),
    Movable,
    Service,
):
    """Middleware `Service` enforcing per-request `Duration` deadlines via `TimingWheel`.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _inner: Self.S
    var _duration: Duration
    var _timeout_status: StatusCode

    @inline(.always)
    def __init__(
        out self,
        var inner: Self.S,
        duration: Duration,
        timeout_status: StatusCode,
    ):
        self._inner = inner^
        self._duration = duration
        self._timeout_status = timeout_status

    def __init__(out self, *, copy: Self) where conforms_to(Self.S, Copyable):
        self._inner = rebind_var[Self.S](
            Pointer(to=copy._inner)
            .unsafe_bitcast[downcast[Self.S, Copyable]]()[]
            .copy()
        )
        self._duration = copy._duration
        self._timeout_status = copy._timeout_status

    def _run_with_timeout[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        body_limit: Int,
    ) raises HttpError -> Response:
        if tok.stop_requested():
            req.take_body().abort()
            return Rejection(
                status=self._timeout_status,
                code=WebErrorCode.TIMEOUT,
                message="request cancelled",
            ).into_response()

        var guard_state = _WebTimeoutGuard()
        var gp = Pointer(to=guard_state).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()
        inlined_assembly[
            "", NoneType, constraints="r,~{memory}", has_side_effect=True
        ](gp)

        if tok.stop_possible():
            var node_ptr = Pointer(to=gp[].outer_stop_node).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
            node_ptr[].reset(
                _WebTimeoutGuard._on_outer_stop,
                gp.unsafe_bitcast[NoneType](),
            )
            if not tok.register_callback(node_ptr, io.worker()):
                inlined_assembly[
                    "",
                    NoneType,
                    constraints="r,~{memory}",
                    has_side_effect=True,
                ](gp)
                _ = guard_state
                req.take_body().abort()
                return Rejection(
                    status=self._timeout_status,
                    code=WebErrorCode.TIMEOUT,
                    message="request cancelled",
                ).into_response()

        if not io.worker().is_standalone():
            gp[].timer_hdr.reset(OpKind.TIMEOUT, _WebTimeoutGuard._on_timer)
            gp[].timer_hdr.state = OpStateCode.SUBMITTED
            var tn_ptr = Pointer(to=gp[].timer_node).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
            tn_ptr[].header = Optional(gp.unsafe_bitcast[IntrusiveOpHeader]())
            gp[].timer_scheduled = True
            io.worker().schedule_timer(tn_ptr, self._duration.as_ns())

        var child_tok = gp[].child_stop.token()
        try:
            var resp: Response
            comptime if conforms_to(Self.S, BodyLimitAware):
                if body_limit >= 0:
                    resp = (
                        Pointer(to=self._inner)
                        .unsafe_bitcast[downcast[Self.S, BodyLimitAware]]()[]
                        .call_with_body_limit(io, req^, child_tok, body_limit)
                    )
                else:
                    resp = _call_inner_http(self._inner, io, req^, child_tok)
            else:
                resp = _call_inner_http(self._inner, io, req^, child_tok)
            _disarm_web_timeout(gp, io, tok)
            inlined_assembly[
                "", NoneType, constraints="r,~{memory}", has_side_effect=True
            ](gp)
            var was_tmo = gp[].timed_out
            _ = guard_state
            if was_tmo:
                _ = resp^
                return Rejection(
                    status=self._timeout_status,
                    code=WebErrorCode.TIMEOUT,
                    message="request timeout",
                ).into_response()
            return resp^
        except err:
            _disarm_web_timeout(gp, io, tok)
            inlined_assembly[
                "", NoneType, constraints="r,~{memory}", has_side_effect=True
            ](gp)
            var was_tmo = gp[].timed_out
            _ = guard_state
            if was_tmo:
                return Rejection(
                    status=self._timeout_status,
                    code=WebErrorCode.TIMEOUT,
                    message="request timeout",
                ).into_response()
            raise err^

    @inline(.always)
    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        return self._run_with_timeout(io, req^, tok, -1)

    def call_with_body_limit[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        body_limit: Int,
    ) raises HttpError -> Response:
        return self._run_with_timeout(io, req^, tok, body_limit)


struct TimeoutLayer(Copyable, Defaultable, Deinitable, Layer, Movable, Send):
    """Per-request deadline `Layer` (`408 Request Timeout` / `504 Gateway Timeout`).
    """

    comptime Wrapped[S: Service] = TimeoutService[S]

    var duration: Duration
    var timeout_status: StatusCode

    @inline(.always)
    def __init__(out self):
        self.duration = Duration.secs(30)
        self.timeout_status = StatusCode.REQUEST_TIMEOUT

    @inline(.always)
    def __init__(
        out self,
        duration: Duration,
        timeout_status: StatusCode = StatusCode.REQUEST_TIMEOUT,
    ):
        self.duration = duration
        self.timeout_status = timeout_status

    @inline(.always)
    def layer[S: Service](deinit self, var inner: S) -> TimeoutService[S]:
        return TimeoutService[S](inner^, self.duration, self.timeout_status)


# ===-----------------------------------------------------------------------===#
# TraceLayer (Zero-Alloc Structured Timing Hook via io.io_now_ns())
# ===-----------------------------------------------------------------------===#


comptime TraceOnRequestFn = def(Request) thin -> None
comptime TraceOnResponseFn = def(StatusCode, UInt64) thin -> None


def _noop_trace_req(req: Request):
    _ = req


def _noop_trace_resp(status: StatusCode, elapsed_ns: UInt64):
    _ = status
    _ = elapsed_ns


struct TraceService[S: Service](
    BodyLimitAware,
    Copyable where conforms_to(S, Copyable),
    Deinitable where conforms_to(S, Deinitable),
    Movable,
    Service,
):
    """Zero-alloc request/response timing hook measuring elapsed `io.io_now_ns()`.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _inner: Self.S
    var _on_request: TraceOnRequestFn
    var _on_response: TraceOnResponseFn

    def __init__(
        out self,
        var inner: Self.S,
        on_request: TraceOnRequestFn,
        on_response: TraceOnResponseFn,
    ):
        self._inner = inner^
        self._on_request = on_request
        self._on_response = on_response

    def __init__(out self, *, copy: Self) where conforms_to(Self.S, Copyable):
        self._inner = rebind_var[Self.S](
            Pointer(to=copy._inner)
            .unsafe_bitcast[downcast[Self.S, Copyable]]()[]
            .copy()
        )
        self._on_request = copy._on_request
        self._on_response = copy._on_response

    @inline(.always)
    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        self._on_request(req)
        var t0 = io.io_now_ns()
        var r = _call_inner_http(self._inner, io, req^, tok)
        var t1 = io.io_now_ns()
        self._on_response(r.status, t1 - t0 if t1 >= t0 else UInt64(0))
        return r^

    def call_with_body_limit[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        body_limit: Int,
    ) raises HttpError -> Response:
        self._on_request(req)
        var t0 = io.io_now_ns()
        var r: Response
        comptime if conforms_to(Self.S, BodyLimitAware):
            r = (
                Pointer(to=self._inner)
                .unsafe_bitcast[downcast[Self.S, BodyLimitAware]]()[]
                .call_with_body_limit(io, req^, tok, body_limit)
            )
        else:
            r = _call_inner_http(self._inner, io, req^, tok)
        var t1 = io.io_now_ns()
        self._on_response(r.status, t1 - t0 if t1 >= t0 else UInt64(0))
        return r^


struct TraceLayer(Copyable, Deinitable, Layer, Movable, Send):
    """Zero-alloc structured tracing/timing `Layer`."""

    comptime Wrapped[S: Service] = TraceService[S]

    var on_request: TraceOnRequestFn
    var on_response: TraceOnResponseFn

    @inline(.always)
    def __init__(
        out self,
        on_request: TraceOnRequestFn = _noop_trace_req,
        on_response: TraceOnResponseFn = _noop_trace_resp,
    ):
        self.on_request = on_request
        self.on_response = on_response

    @inline(.always)
    def layer[S: Service](deinit self, var inner: S) -> TraceService[S]:
        return TraceService[S](inner^, self.on_request, self.on_response)
