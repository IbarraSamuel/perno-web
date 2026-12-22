"""Request extractors (`FromRequestParts`, `FromRequest`), `RequestParts`, `PathParams`, `WebIo` (`AnyIo`), and `ShardStreamTracker`."""

from std.builtin.rebind import downcast, rebind_var
from std.collections import Array, List, Span
from std.memory import (
    Allocation,
    ArcPointer,
    ImmPointer,
    Layout,
    MaybeUninit,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
    forget_deinit,
)
from std.reflection import reflect

from perno import SockAddr, StopSource, StopToken
from perno.bytes import Bytes, BytesMut, validate_utf8
from perno.spi import AnyIo, Io, LocalNotify, Send, WorkerHandle
from perno_tls import TlsConnectionInfo, TlsVersion
from perno_http import (
    ArcConnectionInfo,
    Body,
    Extensions,
    HeaderId,
    HeaderMap,
    Method,
    Request,
    Response,
    UpgradedIo,
    Uri,
    Version,
)
from perno_http.spi import QueryPairIter, percent_decode_into
from perno_web._openapi_schema import OpenApiInput, RouteSchema, SchemaRegistry
from perno_web.error import IntoResponse, Rejection, WebErrorCode
from perno_web.response import WebLimitsConfig
from perno_web.scratch import ResponseScratchPool


# ===-----------------------------------------------------------------------===#
# WebIo (Canonical Alias to `perno.spi.AnyIo`)
# ===-----------------------------------------------------------------------===#


comptime WebIo = AnyIo
"""Compact (16 B) type-erased `Io` capability for dynamic-dispatch web boundaries."""


# ===-----------------------------------------------------------------------===#
# Compile-Time Type Key Hashing (Collision-Free via reflect[T].name())
# ===-----------------------------------------------------------------------===#


def _type_fnv1a_64(s: StaticString) -> UInt64:
    var h: UInt64 = 14695981039346656037
    var b = s.as_bytes()
    for i in range(len(b)):
        h ^= UInt64(b[i])
        h *= 1099511628211
    return h


# ===-----------------------------------------------------------------------===#
# ShardStreamTracker & WebUpgradePayload / WebUpgradeSlot
# ===-----------------------------------------------------------------------===#


struct _ShardStreamTrackerInner(Defaultable, Deinitable, not Movable):
    var refcount: Int
    var active_producers: Int
    var shutdown_stop: StopSource
    var done_notify: LocalNotify

    def __init__(out self):
        self.refcount = 1
        self.active_producers = 0
        self.shutdown_stop = StopSource()
        self.done_notify = LocalNotify()


struct ShardStreamTracker(Copyable, Defaultable, Deinitable, Movable):
    """Ref-counted shard-local (`!Send`) active `BodyStream` producer tracker & cancellation gate.
    """

    var _ptr: Optional[
        MutPointer[_ShardStreamTrackerInner, MutUnsafeUntrackedOrigin]
    ]

    def __init__(out self):
        var a = alloc(Layout[_ShardStreamTrackerInner].single())
        var p = a^.unsafe_leak()

        def _mk_inner() -> _ShardStreamTrackerInner:
            return _ShardStreamTrackerInner()

        p.unsafe_write(init_with=_mk_inner)
        self._ptr = Optional(p)

    @inline(.always)
    def __init__(out self, *, copy: Self):
        if case .some(p) = copy._ptr:
            p[].refcount += 1
        self._ptr = copy._ptr

    @inline(.always)
    def __init__(out self, *, deinit move: Self):
        self._ptr = move._ptr

    def __deinit__(deinit self):
        if case .some(p) = self._ptr:
            p[].refcount -= 1
            if p[].refcount == 0:
                p.unsafe_deinit_pointee()
                dealloc(
                    Allocation[_ShardStreamTrackerInner](
                        unsafe_owned_ptr=p,
                        layout=Layout[_ShardStreamTrackerInner].single(),
                    )
                )

    @inline(.always)
    def strong_count(self) -> Int:
        if case .some(p) = self._ptr:
            return p[].refcount
        return 0

    @inline(.always)
    def active_count(self) -> Int:
        if case .some(p) = self._ptr:
            return p[].active_producers
        return 0

    @inline(.always)
    def stop_token(self) -> StopToken:
        return self._ptr.unsafe_value()[].shutdown_stop.token()

    @inline(.always)
    def begin_producer(self):
        self._ptr.unsafe_value()[].active_producers += 1

    @inline(.always)
    def end_producer(self):
        ref inner = self._ptr.unsafe_value()[]
        if inner.active_producers > 0:
            inner.active_producers -= 1
        if inner.active_producers == 0:
            inner.done_notify.notify_all()

    def request_shutdown(self, mut worker: WorkerHandle):
        _ = self._ptr.unsafe_value()[].shutdown_stop.request_stop(worker)

    def wait_all[I: Io](self, mut io: I):
        self.request_shutdown(io.worker())
        ref inner = self._ptr.unsafe_value()[]
        while inner.active_producers > 0:
            try:
                io.async_op(inner.done_notify.notified())
            except:
                break


comptime WebUpgradeRunFn = def(
    MutOpaquePointer[MutUnsafeUntrackedOrigin],
    mut WebIo,
    var UpgradedIo,
    var Request,
    var Response,
    StopToken,
) thin raises -> None

comptime WebUpgradeDropFn = def(
    MutOpaquePointer[MutUnsafeUntrackedOrigin]
) thin -> None


struct WebUpgradePayload(Deinitable, Movable, Send):
    """`Send + Deinitable` upgrade handoff stored in `req.extensions` for `WebUpgradeHandler`.
    """

    var ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin]
    var run_fn: WebUpgradeRunFn
    var drop_fn: Optional[WebUpgradeDropFn]

    def __init__(
        out self,
        ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
        run_fn: WebUpgradeRunFn,
        drop_fn: Optional[WebUpgradeDropFn] = None,
    ):
        self.ctx = ctx
        self.run_fn = run_fn
        self.drop_fn = drop_fn

    def __init__(out self, *, deinit move: Self):
        self.ctx = move.ctx
        self.run_fn = move.run_fn
        self.drop_fn = move.drop_fn

    def __deinit__(deinit self):
        if case .some(df) = self.drop_fn:
            df(self.ctx)

    def invoke[
        I: Io
    ](
        deinit self,
        mut io: I,
        var upgraded: UpgradedIo,
        var req: Request,
        var resp: Response,
        stop_token: StopToken,
    ) raises:
        var c = self.ctx
        var f = self.run_fn
        var wio = WebIo.from_io(io)
        f(c, wio, upgraded^, req^, resp^, stop_token)


struct _WebUpgradeSlotInner(Defaultable, Deinitable, Movable, Send):
    var payload: Optional[WebUpgradePayload]

    def __init__(out self):
        self.payload = None

    def __init__(out self, *, deinit move: Self):
        self.payload = move.payload^


struct WebUpgradeSlot(Copyable, Defaultable, Deinitable, Movable, Send):
    """Shared `req.extensions` slot populated by `WebSocketUpgrade.on_upgrade(...)`.

    Because `perno-http` preserves `req.headers` and `req.extensions` across
    HTTP/1.1 `101 Switching Protocols` handoffs, inserting `WebUpgradeSlot` into
    `parts.extensions` during extraction lets `WebSocketUpgrade.on_upgrade` attach
    its upgrade callback directly to `req.extensions` with zero `resp.extensions`
    smuggling and deterministic cleanup if the response is rejected.
    """

    var _inner: ArcPointer[_WebUpgradeSlotInner]

    def __init__(out self):
        self._inner = ArcPointer(_WebUpgradeSlotInner())

    @inline(.always)
    def __init__(out self, *, copy: Self):
        self._inner = copy._inner

    @inline(.always)
    def set(self, var payload: WebUpgradePayload):
        self._inner[].payload = Optional(payload^)

    @inline(.always)
    def take(self) -> Optional[WebUpgradePayload]:
        if self._inner[].payload:
            return self._inner[].payload.unsafe_take()
        return None


# ===-----------------------------------------------------------------------===#
# PathParams (8 Inline Slots -> Zero Heap Allocs for <= 8 Params)
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct PathParamSlot(
    Copyable, Defaultable, Movable, Send, TrivialRegisterPassable
):
    """Inline path parameter slice `(name, start, length)` into `req.uri.path_span()`.
    """

    var name: StaticString
    var start: Int32
    var length: Int32

    @inline(.always)
    def __init__(out self):
        self.name = ""
        self.start = 0
        self.length = 0


struct PathParams(Copyable, Defaultable, Deinitable, Movable, Send, Sized):
    """Path parameter bag storing up to 8 parameters inline with zero heap allocations.
    """

    comptime INLINE_CAP: Int = 8

    var _inline: Array[PathParamSlot, Self.INLINE_CAP]
    var _inline_len: Int
    var _overflow: List[PathParamSlot]

    @inline(.always)
    def __init__(out self):
        self._inline = Array[PathParamSlot, Self.INLINE_CAP](
            fill=PathParamSlot()
        )
        self._inline_len = 0
        self._overflow = List[PathParamSlot]()

    @inline(.always)
    def __init__(out self, *, copy: Self):
        self._inline = copy._inline.copy()
        self._inline_len = copy._inline_len
        self._overflow = copy._overflow.copy()

    @inline(.always)
    def __len__(self) -> Int:
        return self._inline_len + len(self._overflow)

    @inline(.always)
    def is_empty(self) -> Bool:
        return self._inline_len == 0

    @inline(.always)
    def clear(mut self):
        self._inline_len = 0
        self._overflow.clear()

    @inline(.always)
    def push(mut self, name: StaticString, start: Int32, length: Int32):
        var slot = PathParamSlot(name, start, length)
        if self._inline_len < Self.INLINE_CAP:
            self._inline[self._inline_len] = slot
            self._inline_len += 1
        else:
            self._overflow.append(slot)

    @inline(.always)
    def slot_at(self, idx: Int) -> PathParamSlot:
        if idx < self._inline_len:
            return self._inline[idx]
        return self._overflow[idx - self._inline_len]

    def get_slot(self, name: StringSpan) -> Optional[PathParamSlot]:
        var nb = name.as_bytes()
        for i in range(self._inline_len):
            if self._inline[i].name.as_bytes() == nb:
                return Optional(self._inline[i])
        for i in range(len(self._overflow)):
            if self._overflow[i].name.as_bytes() == nb:
                return Optional(self._overflow[i])
        return None

    def get_raw_span[
        origin: Origin
    ](self, name: StringSpan, ref[origin] path_bytes: Bytes) -> Optional[
        Span[UInt8, ImmOrigin(origin)]
    ]:
        if case .some(slot) = self.get_slot(name):
            var s = Int(slot.start)
            var n = Int(slot.length)
            if s >= 0 and s + n <= len(path_bytes):
                return Optional(
                    path_bytes.as_span()
                    .unsafe_subspan(offset=s, length=n)
                    .unsafe_origin_cast[ImmOrigin(origin)]()
                )
        return None

    def get_raw_span[
        mut: Bool, //, origin: Origin[mut=mut]
    ](self, name: StringSpan, path_sp: Span[UInt8, origin]) -> Optional[
        Span[UInt8, ImmOrigin(origin)]
    ]:
        if case .some(slot) = self.get_slot(name):
            var s = Int(slot.start)
            var n = Int(slot.length)
            if s >= 0 and s + n <= len(path_sp):
                return Optional(
                    Span[UInt8, ImmOrigin(origin)](
                        unsafe_ptr=path_sp.unsafe_ptr()
                        .unsafe_offset(s)
                        .unsafe_mut_cast[False]()
                        .unsafe_origin_cast[ImmOrigin(origin)](),
                        length=n,
                    )
                )
        return None

    def get(self, name: StringSpan, path_bytes: Bytes) -> Optional[Bytes]:
        """Returns the slice for `name` (zero-copy when no `%` encoding is present).
        """
        if case .some(slot) = self.get_slot(name):
            var s = Int(slot.start)
            var n = Int(slot.length)
            if s < 0 or s + n > len(path_bytes):
                return None
            var sp = path_bytes.as_span().unsafe_subspan(offset=s, length=n)
            var has_pct = False
            for i in range(len(sp)):
                if sp[i] == UInt8(ord("%")):
                    has_pct = True
                    break
            if not has_pct:
                return Optional(path_bytes.slice(s, s + n))
            var bm = BytesMut(capacity=n)
            try:
                percent_decode_into(sp, bm, plus_as_space=False)
                return Optional(bm^.freeze())
            except:
                # Preserve lenient fallback for callers querying raw path bytes.
                var raw_bm = BytesMut(capacity=n)
                raw_bm.extend(sp)
                return Optional(raw_bm^.freeze())
        return None


# ===-----------------------------------------------------------------------===#
# Type-Keyed State Slots (Multi-State AppState & ShardState)
# ===-----------------------------------------------------------------------===#


struct _TypeStateSlot(Deinitable, Movable, Send):
    var ptr: MutOpaquePointer[MutUnsafeUntrackedOrigin]
    var type_hash: UInt64
    var type_name: StaticString
    var drop_fn: def(MutOpaquePointer[MutUnsafeUntrackedOrigin]) thin -> None

    def __init__(
        out self,
        ptr: MutOpaquePointer[MutUnsafeUntrackedOrigin],
        type_hash: UInt64,
        type_name: StaticString,
        drop_fn: def(MutOpaquePointer[MutUnsafeUntrackedOrigin]) thin -> None,
    ):
        self.ptr = ptr
        self.type_hash = type_hash
        self.type_name = type_name
        self.drop_fn = drop_fn

    def __init__(out self, *, deinit move: Self):
        self.ptr = move.ptr
        self.type_hash = move.type_hash
        self.type_name = move.type_name
        self.drop_fn = move.drop_fn

    def __deinit__(deinit self):
        self.drop_fn(self.ptr)


struct _ShardStateSlot(Deinitable, Movable):
    """Per-shard `!Send` type-keyed state slot."""

    var ptr: MutOpaquePointer[MutUnsafeUntrackedOrigin]
    var type_hash: UInt64
    var type_name: StaticString
    var drop_fn: def(MutOpaquePointer[MutUnsafeUntrackedOrigin]) thin -> None

    def __init__(
        out self,
        ptr: MutOpaquePointer[MutUnsafeUntrackedOrigin],
        type_hash: UInt64,
        type_name: StaticString,
        drop_fn: def(MutOpaquePointer[MutUnsafeUntrackedOrigin]) thin -> None,
    ):
        self.ptr = ptr
        self.type_hash = type_hash
        self.type_name = type_name
        self.drop_fn = drop_fn

    def __init__(out self, *, deinit move: Self):
        self.ptr = move.ptr
        self.type_hash = move.type_hash
        self.type_name = move.type_name
        self.drop_fn = move.drop_fn

    def __deinit__(deinit self):
        self.drop_fn(self.ptr)


@inline(.always)
def _lookup_app_state_ptr(
    slots_opt: Optional[
        ImmPointer[List[_TypeStateSlot], ImmUnsafeUntrackedOrigin]
    ],
    expected_hash: UInt64,
    expected_name: StaticString,
) -> Optional[MutOpaquePointer[MutUnsafeUntrackedOrigin]]:
    if case .some(slots_ptr) = slots_opt:
        ref slots = slots_ptr[]
        for i in range(len(slots)):
            if (
                slots[i].type_hash == expected_hash
                and slots[i].type_name == expected_name
            ):
                return Optional(slots[i].ptr)
    return None


@inline(.always)
def _lookup_shard_state_ptr(
    slots_opt: Optional[
        ImmPointer[List[_ShardStateSlot], ImmUnsafeUntrackedOrigin]
    ],
    expected_hash: UInt64,
    expected_name: StaticString,
) -> Optional[MutOpaquePointer[MutUnsafeUntrackedOrigin]]:
    if case .some(slots_ptr) = slots_opt:
        ref slots = slots_ptr[]
        for i in range(len(slots)):
            if (
                slots[i].type_hash == expected_hash
                and slots[i].type_name == expected_name
            ):
                return Optional(slots[i].ptr)
    return None


# ===-----------------------------------------------------------------------===#
# RequestParts
# ===-----------------------------------------------------------------------===#


struct RequestParts(Deinitable, Movable):
    """Non-body HTTP request metadata passed to `FromRequestParts` and `FromRequest`.
    """

    var method: Method
    var uri: Uri
    var version: Version
    var headers: HeaderMap
    var extensions: Extensions
    var connection_info: Optional[ArcConnectionInfo]
    var path_params: PathParams
    var limits: WebLimitsConfig
    var body_limit: Int
    var body_limit_explicit: Bool
    var shard_id: Int
    var stop_token: StopToken
    var _app_states: Optional[
        ImmPointer[List[_TypeStateSlot], ImmUnsafeUntrackedOrigin]
    ]
    var _shard_states: Optional[
        ImmPointer[List[_ShardStateSlot], ImmUnsafeUntrackedOrigin]
    ]
    var _scratch: Optional[
        MutPointer[ResponseScratchPool, MutUnsafeUntrackedOrigin]
    ]
    var _stream_tracker: Optional[
        MutPointer[ShardStreamTracker, MutUnsafeUntrackedOrigin]
    ]
    var _io: Optional[WebIo]
    var _wall_now_ns: UInt64

    def __init__(
        out self,
        var method: Method = Method.GET,
        var uri: Uri = Uri(),
        version: Version = Version.HTTP_1_1,
        var headers: HeaderMap = HeaderMap(),
        var extensions: Extensions = Extensions(),
        var connection_info: Optional[ArcConnectionInfo] = None,
        var path_params: PathParams = PathParams(),
        limits: WebLimitsConfig = WebLimitsConfig(),
        body_limit: Int = 4 * 1024 * 1024,
        body_limit_explicit: Bool = False,
        shard_id: Int = 0,
        stop_token: StopToken = StopToken(),
    ):
        self.method = method^
        self.uri = uri^
        self.version = version
        self.headers = headers^
        self.extensions = extensions^
        self.connection_info = connection_info^
        self.path_params = path_params^
        self.limits = limits
        self.body_limit = body_limit
        self.body_limit_explicit = body_limit_explicit
        self.shard_id = shard_id
        self.stop_token = stop_token.copy()
        self._app_states = None
        self._shard_states = None
        self._scratch = None
        self._stream_tracker = None
        self._io = None
        self._wall_now_ns = 0

    @inline(.always)
    def try_wall_now_ns(mut self) -> Optional[UInt64]:
        """Returns wall-clock time in nanoseconds from `_wall_now_ns` or `_io` (`SimProactor` DST safe), or `None` when unavailable.
        """
        if self._wall_now_ns != 0:
            return Optional(self._wall_now_ns)
        if case .some(ref io) = self._io:
            var wio = io.copy()
            var now = wio.io_wall_now_ns()
            if now != 0:
                return Optional(now)
        return None

    @inline(.always)
    def wall_now_ns(mut self) -> UInt64:
        """Returns wall-clock time in nanoseconds from the request's `Io` (`SimProactor` DST safe), or `0` when unavailable.
        """
        return self.try_wall_now_ns().or_else(0)

    @inline(.always)
    def mono_now_ns(mut self) -> UInt64:
        """Returns monotonic time in nanoseconds from the request's `Io` (`SimProactor` DST safe).
        """
        if case .some(ref io) = self._io:
            var wio = io.copy()
            return wio.io_now_ns()
        return 0

    @inline(.always)
    def io_opt(self) -> Optional[WebIo]:
        """Returns a copy of the request's `WebIo` capability when wired by the router/server.
        """
        return self._io.copy()

    @inline(.always)
    def _find_app_state[
        S: Copyable & Deinitable & Send
    ](self) -> Optional[ImmPointer[S, ImmUnsafeUntrackedOrigin]]:
        comptime tname = reflect[S].name()
        comptime thash = _type_fnv1a_64(tname)
        var raw = _lookup_app_state_ptr(self._app_states, thash, tname)
        if case .some(p) = raw:
            return Optional(
                p.unsafe_bitcast[S]()
                .unsafe_mut_cast[False]()
                .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
            )
        return None

    @staticmethod
    def from_request(
        var req: Request,
        var path_params: PathParams = PathParams(),
        body_limit: Int = 4 * 1024 * 1024,
        body_limit_explicit: Bool = False,
        shard_id: Int = 0,
        stop_token: StopToken = StopToken(),
        limits: WebLimitsConfig = WebLimitsConfig(),
    ) -> Tuple[RequestParts, Body]:
        """Moves `Request` fields into `(RequestParts, Body)` with zero copies.
        """
        var ver = req.version
        var m = Pointer(to=req.method).unsafe_take_pointee()
        var u = Pointer(to=req.uri).unsafe_take_pointee()
        var h = Pointer(to=req.headers).unsafe_take_pointee()
        var b = Pointer(to=req.body).unsafe_take_pointee()
        var e = Pointer(to=req.extensions).unsafe_take_pointee()
        var ci = Pointer(to=req.connection_info).unsafe_take_pointee()
        forget_deinit(req^)
        var parts = RequestParts(
            method=m^,
            uri=u^,
            version=ver,
            headers=h^,
            extensions=e^,
            connection_info=ci^,
            path_params=path_params^,
            limits=limits,
            body_limit=body_limit,
            body_limit_explicit=body_limit_explicit,
            shard_id=shard_id,
            stop_token=stop_token,
        )
        return (parts^, b^)

    @inline(.always)
    def effective_json_limit(self) -> Int:
        var limit = self.limits.json_max_bytes
        if self.body_limit_explicit and self.body_limit < limit:
            return self.body_limit
        if (
            self.body_limit < limit
            and self.limits.json_max_bytes == 2 * 1024 * 1024
        ):
            return self.body_limit
        return limit

    @inline(.always)
    def effective_form_limit(self) -> Int:
        var limit = self.limits.form_max_bytes
        if self.body_limit_explicit and self.body_limit < limit:
            return self.body_limit
        if (
            self.body_limit < limit
            and self.limits.form_max_bytes == 2 * 1024 * 1024
        ):
            return self.body_limit
        return limit

    @inline(.always)
    def effective_multipart_limit(self, default_max: Int) -> Int:
        if self.body_limit_explicit and self.body_limit < default_max:
            return self.body_limit
        return default_max

    def into_request(deinit self, var body: Body = Body.empty()) -> Request:
        return Request(
            method=self.method^,
            uri=self.uri^,
            version=self.version,
            headers=self.headers^,
            body=body^,
            extensions=self.extensions^,
            connection_info=self.connection_info^,
        )

    @inline(.always)
    def scratch_ptr(
        self,
    ) -> Optional[MutPointer[ResponseScratchPool, MutUnsafeUntrackedOrigin]]:
        return self._scratch

    @inline(.always)
    def stream_tracker_ptr(
        self,
    ) -> Optional[MutPointer[ShardStreamTracker, MutUnsafeUntrackedOrigin]]:
        return self._stream_tracker


# ===-----------------------------------------------------------------------===#
# Extractor Traits (`FromRequestParts` & `FromRequest`)
# ===-----------------------------------------------------------------------===#


trait FromRequest(Deinitable, Movable):
    """Body-consuming (or general) HTTP request extractor."""

    comptime RejectionType: IntoResponse & Deinitable = Rejection

    @staticmethod
    def from_request[
        I: Io
    ](mut io: I, mut parts: RequestParts, var body: Body) raises (
        Self.RejectionType
    ) -> Self:
        ...


trait FromRequestParts(FromRequest):
    """Non-body HTTP request extractor (may appear multiple times before final `FromRequest`).
    """

    @staticmethod
    def from_request_parts(
        mut parts: RequestParts,
    ) raises Self.RejectionType -> Self:
        ...

    @staticmethod
    @inline(.always)
    def from_request[
        I: Io
    ](mut io: I, mut parts: RequestParts, var body: Body) raises (
        Self.RejectionType
    ) -> Self:
        _ = io
        _ = body^
        return Self.from_request_parts(parts)


# ===-----------------------------------------------------------------------===#
# Percent Decoding & Scalar Parsing Helpers (Backed by `perno_http.spi`)
# ===-----------------------------------------------------------------------===#


def percent_decode_span(
    raw: Span[UInt8, _],
    plus_as_space: Bool = False,
    err_code: WebErrorCode = WebErrorCode.BAD_REQUEST,
) raises Rejection -> String:
    """Percent-decodes `raw`, validating hex escapes and strict RFC 3629 UTF-8.
    """
    var n = len(raw)
    if n == 0:
        return String()
    var has_pct_or_plus = False
    for i in range(n):
        var b = raw[i]
        if b == UInt8(ord("%")) or (plus_as_space and b == UInt8(ord("+"))):
            has_pct_or_plus = True
            break
    if not has_pct_or_plus:
        if not validate_utf8(raw):
            raise Rejection.bad_request("invalid utf-8 in parameter", err_code)
        return String(unsafe_from_utf8=raw)

    var bm = BytesMut(capacity=n)
    try:
        percent_decode_into(raw, bm, plus_as_space=plus_as_space)
    except err:
        raise Rejection.bad_request(err.message, err_code)
    var dec_sp = bm.as_span()
    if not validate_utf8(dec_sp):
        raise Rejection.bad_request("invalid utf-8 in parameter", err_code)
    return String(unsafe_from_utf8=dec_sp)


def _parse_i64_span(
    sp: Span[UInt8, _], err_code: WebErrorCode
) raises Rejection -> Int64:
    var n = len(sp)
    if n == 0:
        raise Rejection.bad_request("empty integer parameter", err_code)
    var i = 0
    var neg = False
    if sp[0] == UInt8(ord("-")):
        neg = True
        i = 1
    elif sp[0] == UInt8(ord("+")):
        i = 1
    if i >= n:
        raise Rejection.bad_request("invalid integer parameter", err_code)
    var acc: UInt64 = 0
    var limit: UInt64 = UInt64(9223372036854775808) if neg else UInt64(
        9223372036854775807
    )
    while i < n:
        var b = sp[i]
        if b < UInt8(ord("0")) or b > UInt8(ord("9")):
            raise Rejection.bad_request("invalid integer parameter", err_code)
        var d = UInt64(b - UInt8(ord("0")))
        if acc > (limit - d) // UInt64(10):
            raise Rejection.bad_request("integer parameter overflow", err_code)
        acc = acc * UInt64(10) + d
        i += 1
    if neg:
        if acc == UInt64(9223372036854775808):
            return Int64.min
        return -Int64(acc)
    return Int64(acc)


def _parse_u64_span(
    sp: Span[UInt8, _], err_code: WebErrorCode
) raises Rejection -> UInt64:
    var n = len(sp)
    if n == 0:
        raise Rejection.bad_request(
            "empty unsigned integer parameter", err_code
        )
    var acc: UInt64 = 0
    for i in range(n):
        var b = sp[i]
        if b < UInt8(ord("0")) or b > UInt8(ord("9")):
            raise Rejection.bad_request("invalid unsigned integer", err_code)
        var d = UInt64(b - UInt8(ord("0")))
        if acc > (UInt64.max - d) // UInt64(10):
            raise Rejection.bad_request("unsigned integer overflow", err_code)
        acc = acc * UInt64(10) + d
    return acc


def _parse_bool_span(
    sp: Span[UInt8, _], err_code: WebErrorCode
) raises Rejection -> Bool:
    if sp == "true".as_bytes() or sp == "1".as_bytes():
        return True
    if sp == "false".as_bytes() or sp == "0".as_bytes():
        return False
    raise Rejection.bad_request("invalid boolean parameter", err_code)


def _parse_f64_span(
    sp: Span[UInt8, _], err_code: WebErrorCode
) raises Rejection -> Float64:
    var n = len(sp)
    if n == 0:
        raise Rejection.bad_request("empty float parameter", err_code)
    if not validate_utf8(sp):
        raise Rejection.bad_request("invalid float parameter", err_code)
    var s = String(unsafe_from_utf8=sp)
    try:
        return atof(s)
    except:
        raise Rejection.bad_request("invalid float parameter", err_code)


def _parse_scalar_value[
    T: Deinitable & Movable
](
    raw: Span[UInt8, _],
    plus_as_space: Bool,
    err_code: WebErrorCode,
) raises Rejection -> T:
    comptime if T == Int:
        var v = Int(_parse_i64_span(raw, err_code))
        return rebind_var[T](v)
    elif T == Int64:
        var v = _parse_i64_span(raw, err_code)
        return rebind_var[T](v)
    elif T == Int32:
        var v = _parse_i64_span(raw, err_code)
        if v < Int64(Int32.min) or v > Int64(Int32.max):
            raise Rejection.bad_request("int32 overflow", err_code)
        var out = Int32(v)
        return rebind_var[T](out)
    elif T == Int16:
        var v = _parse_i64_span(raw, err_code)
        if v < Int64(Int16.min) or v > Int64(Int16.max):
            raise Rejection.bad_request("int16 overflow", err_code)
        var out = Int16(v)
        return rebind_var[T](out)
    elif T == Int8:
        var v = _parse_i64_span(raw, err_code)
        if v < Int64(Int8.min) or v > Int64(Int8.max):
            raise Rejection.bad_request("int8 overflow", err_code)
        var out = Int8(v)
        return rebind_var[T](out)
    elif T == UInt:
        var v = UInt(_parse_u64_span(raw, err_code))
        return rebind_var[T](v)
    elif T == UInt64:
        var v = _parse_u64_span(raw, err_code)
        return rebind_var[T](v)
    elif T == UInt32:
        var v = _parse_u64_span(raw, err_code)
        if v > UInt64(UInt32.max):
            raise Rejection.bad_request("uint32 overflow", err_code)
        var out = UInt32(v)
        return rebind_var[T](out)
    elif T == UInt16:
        var v = _parse_u64_span(raw, err_code)
        if v > UInt64(UInt16.max):
            raise Rejection.bad_request("uint16 overflow", err_code)
        var out = UInt16(v)
        return rebind_var[T](out)
    elif T == UInt8:
        var v = _parse_u64_span(raw, err_code)
        if v > UInt64(UInt8.max):
            raise Rejection.bad_request("uint8 overflow", err_code)
        var out = UInt8(v)
        return rebind_var[T](out)
    elif T == Float64:
        var v = _parse_f64_span(raw, err_code)
        return rebind_var[T](v)
    elif T == Float32:
        var v = Float32(_parse_f64_span(raw, err_code))
        return rebind_var[T](v)
    elif T == Bool:
        var v = _parse_bool_span(raw, err_code)
        return rebind_var[T](v)
    elif T == String:
        var decoded = percent_decode_span(raw, plus_as_space, err_code)
        return rebind_var[T](decoded^)
    elif T == Bytes:
        var decoded = percent_decode_span(raw, plus_as_space, err_code)
        var out = Bytes.copy_from(decoded.as_bytes())
        return rebind_var[T](out^)
    else:
        raise Rejection.bad_request(
            "unsupported extractor field type", err_code
        )


def _destroy_partial_extractor_struct[
    T: Deinitable & Movable, count: Int
](mut uninit: MaybeUninit[T], ref seen: Array[Bool, count]):
    """Destroys only initialized fields of `uninit` on extraction failure."""
    comptime for idx in range(count):
        comptime FT = reflect[T].FieldAt[idx].T
        comptime assert conforms_to(FT, Deinitable) and conforms_to(
            FT, Movable
        ), "extractor struct fields must be Deinitable & Movable"
        if seen[idx]:
            MutPointer(
                to=reflect[T].field_ref[idx](uninit.unsafe_ptr()[])
            ).unsafe_bitcast[
                downcast[FT, Deinitable & Movable]
            ]().unsafe_deinit_pointee()


def _parse_optional_scalar_value[
    OptT: Deinitable & Movable
](
    raw: Span[UInt8, _],
    plus_as_space: Bool,
    err_code: WebErrorCode,
) raises Rejection -> OptT:
    """Parses `raw` into any `Optional[Scalar]` without requiring `Defaultable`.
    """
    comptime if reflect[OptT].base_name() == "Optional" and conforms_to(
        OptT, IterableOwned
    ):
        comptime Elem = downcast[OptT, IterableOwned].IteratorOwnedType.Element
        comptime if (
            OptT == Optional[Elem]
            and _is_scalar_field_type[Elem]()
            and conforms_to(Elem, Deinitable)
            and conforms_to(Elem, Movable)
        ):
            comptime ScalarElem = downcast[Elem, Deinitable & Movable]
            var v = _parse_scalar_value[ScalarElem](
                raw, plus_as_space, err_code
            )
            var opt = Optional(rebind_var[downcast[Elem, Movable]](v^))
            return rebind_var[OptT](opt^)
    raise Rejection.bad_request(
        "unsupported optional extractor field", err_code
    )


def _none_optional_value[OptT: Deinitable & Movable]() -> OptT:
    """Constructs `None` for any `Optional[Scalar]` field."""
    comptime if reflect[OptT].base_name() == "Optional" and conforms_to(
        OptT, IterableOwned
    ):
        comptime Elem = downcast[OptT, IterableOwned].IteratorOwnedType.Element
        comptime if OptT == Optional[Elem]:
            var opt = Optional[downcast[Elem, Movable]](None)
            return rebind_var[OptT](opt^)
    var uninit = MaybeUninit[OptT]()
    var out = uninit.unsafe_ptr().unsafe_take_pointee()
    forget_deinit(uninit^)
    return out^


def _is_scalar_field_type[T: AnyType]() -> Bool:
    return (
        T == Int
        or T == Int64
        or T == Int32
        or T == Int16
        or T == Int8
        or T == UInt
        or T == UInt64
        or T == UInt32
        or T == UInt16
        or T == UInt8
        or T == Float64
        or T == Float32
        or T == Bool
        or T == String
        or T == Bytes
    )


# ===-----------------------------------------------------------------------===#
# Path[T] Extractor
# ===-----------------------------------------------------------------------===#


struct Path[T: Deinitable & Movable](
    Copyable where conforms_to(T, Copyable),
    Deinitable,
    FromRequestParts,
    Movable,
    OpenApiInput,
    Send where conforms_to(T, Send),
):
    """Typed path parameter extractor (`Path[Int]`, `Path[String]`, or any struct via `reflect[T]` without `Defaultable`).
    """

    var value: Self.T

    @inline(.always)
    def __init__(out self, var value: Self.T):
        self.value = value^

    @inline(.always)
    def into_value(deinit self) -> Self.T:
        return self.value^

    @staticmethod
    def openapi_input(mut reg: SchemaRegistry, mut route: RouteSchema):
        comptime if _is_scalar_field_type[Self.T]():
            var s = reg.schema_for[Self.T]()
            # Empty name marks a scalar single-path-param schema override
            # merged into `RouteRecord.param_names[0]` by `OpenApiBuilder`.
            route.add_param("", "path", True, s)
        elif reflect[Self.T].is_struct():
            comptime count = reflect[Self.T].field_count()
            comptime names = reflect[Self.T].field_names()
            comptime for idx in range(count):
                comptime fname = materialize[names[idx]]()
                comptime FT = reflect[Self.T].FieldAt[idx].T
                var s = reg.schema_for[FT]()
                route.add_param(fname, "path", True, s)

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        var path_sp = parts.uri.path_span()

        comptime if _is_scalar_field_type[Self.T]():
            if len(parts.path_params) == 0:
                raise Rejection.bad_request(
                    "missing path parameter", WebErrorCode.INVALID_PATH_PARAM
                )
            var slot = parts.path_params.slot_at(0)
            var s = Int(slot.start)
            var n = Int(slot.length)
            if s < 0 or s + n > len(path_sp):
                raise Rejection.bad_request(
                    "invalid path parameter span",
                    WebErrorCode.INVALID_PATH_PARAM,
                )
            var raw = path_sp.unsafe_subspan(offset=s, length=n)
            var out = _parse_scalar_value[Self.T](
                raw, False, WebErrorCode.INVALID_PATH_PARAM
            )
            return Self(out^)
        elif reflect[Self.T].is_struct():
            var uninit = MaybeUninit[Self.T]()
            comptime count = reflect[Self.T].field_count()
            comptime names = reflect[Self.T].field_names()
            var seen = Array[Bool, count](fill=False)
            try:
                comptime for idx in range(count):
                    comptime fname = materialize[names[idx]]()
                    comptime FT = reflect[Self.T].FieldAt[idx].T
                    comptime assert conforms_to(FT, Deinitable) and conforms_to(
                        FT, Movable
                    ), "Path[T] struct fields must be Deinitable & Movable"
                    var slot_opt = parts.path_params.get_slot(fname)
                    if not slot_opt:
                        raise Rejection.bad_request(
                            "missing path parameter",
                            WebErrorCode.INVALID_PATH_PARAM,
                        )
                    var slot = slot_opt.unsafe_take()
                    var s = Int(slot.start)
                    var n = Int(slot.length)
                    if s < 0 or s + n > len(path_sp):
                        raise Rejection.bad_request(
                            "invalid path parameter span",
                            WebErrorCode.INVALID_PATH_PARAM,
                        )
                    var raw = path_sp.unsafe_subspan(offset=s, length=n)
                    comptime FieldT = downcast[FT, Deinitable & Movable]
                    var parsed = _parse_scalar_value[FieldT](
                        raw, False, WebErrorCode.INVALID_PATH_PARAM
                    )
                    var dst_ptr = MutPointer(
                        to=reflect[Self.T].field_ref[idx](uninit.unsafe_ptr()[])
                    ).unsafe_bitcast[FieldT]()
                    dst_ptr.unsafe_write(parsed^)
                    seen[idx] = True
            except rej:
                _destroy_partial_extractor_struct(uninit, seen)
                forget_deinit(uninit^)
                raise rej^
            var out = uninit.unsafe_ptr().unsafe_take_pointee()
            forget_deinit(uninit^)
            return Self(out^)
        else:
            raise Rejection.bad_request(
                "unsupported Path[T] type", WebErrorCode.INVALID_PATH_PARAM
            )


# ===-----------------------------------------------------------------------===#
# Query[T] & QueryParams
# ===-----------------------------------------------------------------------===#


struct QueryParams(
    Copyable, Defaultable, Deinitable, FromRequestParts, Movable, Send
):
    """Raw query-string view offering zero-alloc iteration and on-demand percent decoding.
    """

    var raw_query: Bytes

    @inline(.always)
    def __init__(out self):
        self.raw_query = Bytes()

    @inline(.always)
    def __init__(out self, var raw_query: Bytes):
        self.raw_query = raw_query^

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        if case .some(q) = parts.uri.query():
            return Self(q.copy())
        return Self()

    def get(self, key: StringSpan) raises Rejection -> Optional[String]:
        var qsp = self.raw_query.as_span()
        if len(qsp) == 0:
            return None
        var key_b = key.as_bytes()
        var q_imm = Span[UInt8, ImmUnsafeUntrackedOrigin](
            unsafe_ptr=qsp.unsafe_ptr()
            .unsafe_mut_cast[False]()
            .unsafe_origin_cast[ImmUnsafeUntrackedOrigin](),
            length=len(qsp),
        )
        var it = QueryPairIter[ImmUnsafeUntrackedOrigin](q_imm)
        while True:
            var pair_opt = it.next()
            if not pair_opt:
                break
            var pair = pair_opt.value()
            if pair[0] == key_b:
                return Optional(
                    percent_decode_span(
                        pair[1],
                        plus_as_space=True,
                        err_code=WebErrorCode.INVALID_QUERY,
                    )
                )
        return None


def _is_optional_query_type[T: AnyType]() -> Bool:
    comptime if reflect[T].base_name() == "Optional" and conforms_to(
        T, IterableOwned
    ):
        comptime Elem = downcast[T, IterableOwned].IteratorOwnedType.Element
        return T == Optional[Elem] and _is_scalar_field_type[Elem]()
    return False


struct Query[T: Deinitable & Movable](
    Copyable where conforms_to(T, Copyable),
    Deinitable,
    FromRequestParts,
    Movable,
    OpenApiInput,
    Send where conforms_to(T, Send),
):
    """Typed query-string extractor decoding `application/x-www-form-urlencoded` pairs via `reflect[T]` (without `Defaultable`).
    """

    var value: Self.T

    @inline(.always)
    def __init__(out self, var value: Self.T):
        self.value = value^

    @inline(.always)
    def into_value(deinit self) -> Self.T:
        return self.value^

    @staticmethod
    def openapi_input(mut reg: SchemaRegistry, mut route: RouteSchema):
        comptime if Self.T != QueryParams and reflect[Self.T].is_struct():
            comptime count = reflect[Self.T].field_count()
            comptime names = reflect[Self.T].field_names()
            comptime for idx in range(count):
                comptime fname = materialize[names[idx]]()
                comptime FT = reflect[Self.T].FieldAt[idx].T
                var s = reg.schema_for[FT]()
                var req_param = not _is_optional_query_type[FT]()
                route.add_param(fname, "query", req_param, s)

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        comptime if Self.T == QueryParams:
            var qp = QueryParams.from_request_parts(parts)
            return Self(rebind_var[Self.T](qp^))
        comptime if not reflect[Self.T].is_struct():
            raise Rejection.bad_request(
                "Query[T] requires a struct type", WebErrorCode.INVALID_QUERY
            )
        var uninit = MaybeUninit[Self.T]()
        comptime count = reflect[Self.T].field_count()
        comptime names = reflect[Self.T].field_names()
        var seen = Array[Bool, count](fill=False)

        try:
            if case .some(qsp) = parts.uri.query_span():
                var q_imm = Span[UInt8, ImmUnsafeUntrackedOrigin](
                    unsafe_ptr=qsp.unsafe_ptr()
                    .unsafe_mut_cast[False]()
                    .unsafe_origin_cast[ImmUnsafeUntrackedOrigin](),
                    length=len(qsp),
                )
                var it = QueryPairIter[ImmUnsafeUntrackedOrigin](q_imm)
                while True:
                    var pair_opt = it.next()
                    if not pair_opt:
                        break
                    var pair = pair_opt.value()
                    var k_sp = pair[0]
                    var v_sp = pair[1]
                    # Validate key percent-encoding even if unknown.
                    var k_dec = percent_decode_span(
                        k_sp,
                        plus_as_space=True,
                        err_code=WebErrorCode.INVALID_QUERY,
                    )
                    comptime for idx in range(count):
                        comptime fname = materialize[names[idx]]()
                        comptime FT = reflect[Self.T].FieldAt[idx].T
                        comptime assert conforms_to(
                            FT, Deinitable
                        ) and conforms_to(
                            FT, Movable
                        ), "Query[T] fields must be Deinitable & Movable"
                        if k_dec.as_bytes() == fname.as_bytes():
                            comptime FieldT = downcast[FT, Deinitable & Movable]
                            var parsed: FieldT
                            comptime if _is_optional_query_type[FT]():
                                parsed = _parse_optional_scalar_value[FieldT](
                                    v_sp, True, WebErrorCode.INVALID_QUERY
                                )
                            else:
                                parsed = _parse_scalar_value[FieldT](
                                    v_sp, True, WebErrorCode.INVALID_QUERY
                                )
                            var dst_ptr = MutPointer(
                                to=reflect[Self.T].field_ref[idx](
                                    uninit.unsafe_ptr()[]
                                )
                            ).unsafe_bitcast[FieldT]()
                            if seen[idx]:
                                dst_ptr[] = parsed^
                            else:
                                dst_ptr.unsafe_write(parsed^)
                                seen[idx] = True

            comptime for idx in range(count):
                comptime FT = reflect[Self.T].FieldAt[idx].T
                comptime if _is_optional_query_type[FT]():
                    if not seen[idx]:
                        comptime FieldT = downcast[FT, Deinitable & Movable]
                        var dst_ptr = MutPointer(
                            to=reflect[Self.T].field_ref[idx](
                                uninit.unsafe_ptr()[]
                            )
                        ).unsafe_bitcast[FieldT]()
                        dst_ptr.unsafe_write(_none_optional_value[FieldT]())
                        seen[idx] = True
                else:
                    if not seen[idx]:
                        raise Rejection.bad_request(
                            "missing required query parameter",
                            WebErrorCode.INVALID_QUERY,
                        )
        except rej:
            _destroy_partial_extractor_struct(uninit, seen)
            forget_deinit(uninit^)
            raise rej^

        var out = uninit.unsafe_ptr().unsafe_take_pointee()
        forget_deinit(uninit^)
        return Self(out^)


# ===-----------------------------------------------------------------------===#
# Headers, State[S], StateRef[S], ShardState[S], Extension[T], ConnInfo
# ===-----------------------------------------------------------------------===#


struct Headers(
    Copyable, Defaultable, Deinitable, FromRequestParts, Movable, Send
):
    """Snapshot of request `HeaderMap`."""

    var inner: HeaderMap

    @inline(.always)
    def __init__(out self):
        self.inner = HeaderMap()

    @inline(.always)
    def __init__(out self, var inner: HeaderMap):
        self.inner = inner^

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        return Self(parts.headers.copy())

    @inline(.always)
    def get(self, id: HeaderId) -> Optional[Bytes]:
        return self.inner.get(id)

    @inline(.always)
    def get(self, name: StringSpan) -> Optional[Bytes]:
        return self.inner.get(name)

    @inline(.always)
    def get_span(
        ref self, id: HeaderId
    ) -> Optional[Span[UInt8, ImmOrigin(origin_of(self.inner))]]:
        return self.inner.get_span(id)

    @inline(.always)
    def contains(self, id: HeaderId) -> Bool:
        return self.inner.contains(id)

    @inline(.always)
    def get_all_into(self, id: HeaderId, mut out: List[Bytes]):
        self.inner.get_all_into(id, out)


struct State[S: Copyable & Deinitable & Send](
    Copyable,
    Deinitable,
    FromRequestParts,
    Movable,
    Send,
):
    """Shared `Send + Copyable` application state extractor (supports multiple registered state types).
    """

    var value: Self.S

    @inline(.always)
    def __init__(out self, var value: Self.S):
        self.value = value^

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        comptime expected_name: StaticString = reflect[Self.S].name()
        comptime expected_hash: UInt64 = _type_fnv1a_64(expected_name)
        if case .some(raw) = _lookup_app_state_ptr(
            parts._app_states, expected_hash, expected_name
        ):
            var ptr = raw.unsafe_bitcast[Self.S]()
            return Self(ptr[].copy())
        raise Rejection.internal("application state not configured")

    @inline(.always)
    def get(ref self) -> ref[self] Self.S:
        return self.value


struct StateRef[S: Deinitable & Send](
    Copyable,
    Deinitable,
    FromRequestParts,
    Movable,
    Send,
):
    """Zero-copy borrowed view of shared `Send` application state (no per-request clone).
    """

    var _ptr: ImmPointer[Self.S, ImmUnsafeUntrackedOrigin]

    @doc_hidden
    @inline(.always)
    def __init__(out self, ptr: ImmPointer[Self.S, ImmUnsafeUntrackedOrigin]):
        self._ptr = ptr

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        comptime expected_name: StaticString = reflect[Self.S].name()
        comptime expected_hash: UInt64 = _type_fnv1a_64(expected_name)
        if case .some(raw) = _lookup_app_state_ptr(
            parts._app_states, expected_hash, expected_name
        ):
            var ptr = (
                raw.unsafe_bitcast[Self.S]()
                .unsafe_mut_cast[False]()
                .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
            )
            return Self(ptr)
        raise Rejection.internal("application state not configured")

    @inline(.always)
    def get(self) -> ref[self] Self.S:
        return self._ptr.unsafe_origin_cast[origin_of(self)]()[]

    @inline(.always)
    def as_ptr(self) -> ImmPointer[Self.S, ImmUnsafeUntrackedOrigin]:
        return self._ptr


struct ShardState[S: Movable & Deinitable](
    Copyable, Deinitable, FromRequestParts, Movable
):
    """Per-shard `!Send` state extractor (zero locks, zero atomics, compile-time `!Send`).
    """

    var _ptr: MutPointer[Self.S, MutUnsafeUntrackedOrigin]

    @doc_hidden
    @inline(.always)
    def __init__(out self, ptr: MutPointer[Self.S, MutUnsafeUntrackedOrigin]):
        self._ptr = ptr

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        comptime expected_name: StaticString = reflect[Self.S].name()
        comptime expected_hash: UInt64 = _type_fnv1a_64(expected_name)
        if case .some(raw) = _lookup_shard_state_ptr(
            parts._shard_states, expected_hash, expected_name
        ):
            return Self(raw.unsafe_bitcast[Self.S]())
        raise Rejection.internal("shard state not configured")

    @inline(.always)
    def get(ref self) -> ref[self] Self.S:
        return self._ptr[]

    @inline(.always)
    def get_mut(mut self) -> ref[self] Self.S:
        return self._ptr[]

    @inline(.always)
    def as_mut_ptr(self) -> MutPointer[Self.S, MutUnsafeUntrackedOrigin]:
        return self._ptr


struct Extension[T: Copyable & Send & Deinitable](
    Copyable, Deinitable, FromRequestParts, Movable, Send
):
    """Extracts a `T` previously inserted into `req.extensions` by middleware.
    """

    var value: Self.T

    @inline(.always)
    def __init__(out self, var value: Self.T):
        self.value = value^

    @inline(.always)
    def into_value(deinit self) -> Self.T:
        return self.value^

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        if case .some(ptr) = parts.extensions.get[Self.T]():
            return Self(ptr[].copy())
        raise Rejection.internal("missing request extension")


struct ConnInfo(Copyable, Deinitable, FromRequestParts, Movable, Send):
    """Extracts per-connection peer/local address and typed TLS/mTLS metadata (`ArcConnectionInfo`).
    """

    var info: ArcConnectionInfo

    @inline(.always)
    def __init__(out self, var info: ArcConnectionInfo):
        self.info = info^

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        if case .some(ref ci) = parts.connection_info:
            return Self(ci.copy())
        raise Rejection.internal("missing connection info")

    @inline(.always)
    def peer_addr(self) -> SockAddr:
        """Returns the remote peer socket address."""
        return self.info.peer_addr()

    @inline(.always)
    def local_addr(self) -> SockAddr:
        """Returns the local bound socket address."""
        return self.info.local_addr()

    @inline(.always)
    def is_tls(self) -> Bool:
        """Returns `True` when this connection is protected by TLS."""
        return self.info.is_tls()

    @inline(.always)
    def alpn(self) -> Optional[String]:
        """Returns the negotiated ALPN protocol (e.g. `"h2"`, `"http/1.1"`)."""
        return self.info.alpn()

    @inline(.always)
    def tls_info(self) -> Optional[TlsConnectionInfo]:
        """Returns a snapshot of the full post-handshake `TlsConnectionInfo`."""
        return self.info.tls()

    @inline(.always)
    def sni(self) -> Optional[String]:
        """Returns the client SNI hostname if TLS negotiated one."""
        if case .some(ref t) = self.info.get().tls:
            return t.sni
        return None

    @inline(.always)
    def tls_version(self) -> Optional[TlsVersion]:
        """Returns the negotiated TLS protocol version (`TLS_1_2` / `TLS_1_3`).
        """
        if case .some(ref t) = self.info.get().tls:
            return Optional(t.version)
        return None

    @inline(.always)
    def cipher_name(self) -> Optional[String]:
        """Returns the negotiated TLS cipher suite name."""
        if case .some(ref t) = self.info.get().tls:
            return Optional(t.cipher_name)
        return None

    @inline(.always)
    def is_resumed(self) -> Bool:
        """Returns `True` if this TLS session was resumed via session ticket."""
        if case .some(ref t) = self.info.get().tls:
            return t.resumed
        return False

    @inline(.always)
    def peer_verified(self) -> Bool:
        """Returns `True` if an mTLS client certificate was presented and verified.
        """
        if case .some(ref t) = self.info.get().tls:
            return t.peer_verified
        return False

    @inline(.always)
    def peer_subject(self) -> Optional[String]:
        """Returns the peer certificate subject as an unbounded RFC 4514 DN."""
        if case .some(ref t) = self.info.get().tls:
            return t.peer_subject
        return None

    @inline(.always)
    def peer_issuer(self) -> Optional[String]:
        """Returns the peer certificate issuer as an unbounded RFC 4514 DN."""
        if case .some(ref t) = self.info.get().tls:
            return t.peer_issuer
        return None

    def peer_cert_der(self) -> Optional[List[UInt8]]:
        """Returns the peer leaf X.509 certificate in DER encoding, if presented.
        """
        if case .some(ref t) = self.info.get().tls:
            if case .some(ref der) = t.peer_cert_der:
                var out = List[UInt8](capacity=len(der))
                for i in range(len(der)):
                    out.append(der[i])
                return Optional(out^)
        return None

    def peer_cert_chain_der(self) -> List[List[UInt8]]:
        """Returns the full verified peer certificate chain (leaf-first DER)."""
        var out = List[List[UInt8]]()
        if case .some(ref t) = self.info.get().tls:
            out.reserve(len(t.peer_cert_chain_der))
            for ci in range(len(t.peer_cert_chain_der)):
                ref cert = t.peer_cert_chain_der[ci]
                var copy_c = List[UInt8](capacity=len(cert))
                for bi in range(len(cert)):
                    copy_c.append(cert[bi])
                out.append(copy_c^)
        return out^


# ===-----------------------------------------------------------------------===#
# Body Limit Pre-Check & Body-Consuming Extractors (`RawBytes`, `Text`)
# ===-----------------------------------------------------------------------===#


def parse_decimal_int(sp: Span[UInt8, _]) -> Optional[Int]:
    var n = len(sp)
    if n == 0:
        return None
    var acc: Int = 0
    for i in range(n):
        var b = sp[i]
        if b < UInt8(ord("0")) or b > UInt8(ord("9")):
            return None
        var d = Int(b - UInt8(ord("0")))
        if acc > (Int.max - d) // 10:
            return None
        acc = acc * 10 + d
    return Optional(acc)


def check_content_length_and_collect[
    I: Io
](
    mut io: I, mut parts: RequestParts, var body: Body, max_bytes: Int
) raises Rejection -> Bytes:
    """Enforces `Content-Length` pre-check before reading, aborting unread streams on rejection.
    """
    if case .some(cl_span) = parts.headers.get_span(HeaderId.CONTENT_LENGTH):
        if case .some(cl) = parse_decimal_int(cl_span):
            if cl > max_bytes:
                body^.abort()
                raise Rejection.payload_too_large()
        else:
            body^.abort()
            var all_digits = len(cl_span) > 0
            for i in range(len(cl_span)):
                var b = cl_span[i]
                if b < UInt8(ord("0")) or b > UInt8(ord("9")):
                    all_digits = False
                    break
            if all_digits:
                raise Rejection.payload_too_large()
            raise Rejection.bad_request("invalid Content-Length")

    if body.is_empty():
        _ = body^
        return Bytes()
    if case .some(klen) = body.known_len():
        if klen > max_bytes:
            body^.abort()
            raise Rejection.payload_too_large()
    try:
        return body^.collect(io, max_bytes=max_bytes)
    except err:
        raise Rejection.from_http_error(err)


struct RawBytes(
    Copyable, Defaultable, Deinitable, FromRequest, Movable, OpenApiInput, Send
):
    """Body-consuming extractor returning raw `Bytes` bounded by `parts.body_limit`.
    """

    var bytes: Bytes

    @inline(.always)
    def __init__(out self):
        self.bytes = Bytes()

    @inline(.always)
    def __init__(out self, var bytes: Bytes):
        self.bytes = bytes^

    @inline(.always)
    def into_bytes(deinit self) -> Bytes:
        return self.bytes^

    @staticmethod
    def openapi_input(mut reg: SchemaRegistry, mut route: RouteSchema):
        _ = reg
        route.set_request_body(
            "application/octet-stream",
            '{"type":"string","format":"binary"}',
            True,
        )

    @staticmethod
    def from_request[
        I: Io
    ](
        mut io: I, mut parts: RequestParts, var body: Body
    ) raises Rejection -> Self:
        var b = check_content_length_and_collect(
            io, parts, body^, parts.body_limit
        )
        return Self(b^)


struct Text(
    Copyable, Defaultable, Deinitable, FromRequest, Movable, OpenApiInput, Send
):
    """Body-consuming extractor validating strict RFC 3629 UTF-8 into a `String`.
    """

    var text: String

    @inline(.always)
    def __init__(out self):
        self.text = String()

    @inline(.always)
    def __init__(out self, var text: String):
        self.text = text^

    @inline(.always)
    def into_string(deinit self) -> String:
        return self.text^

    @staticmethod
    def openapi_input(mut reg: SchemaRegistry, mut route: RouteSchema):
        _ = reg
        route.set_request_body("text/plain", '{"type":"string"}', True)

    @staticmethod
    def from_request[
        I: Io
    ](
        mut io: I, mut parts: RequestParts, var body: Body
    ) raises Rejection -> Self:
        var b = check_content_length_and_collect(
            io, parts, body^, parts.body_limit
        )
        if len(b) == 0:
            return Self(String())
        if not validate_utf8(b.as_span()):
            raise Rejection.bad_request("invalid utf-8 in request body")
        return Self(String(unsafe_from_utf8=b.as_span()))
