"""Radix-tree HTTP router, `MethodFilter`, `RouteMeta`, `WebContext`, `RouterService`, and `App`."""

from std.builtin.rebind import downcast, rebind_var
from std.builtin.tuple import __TupleLike
from std.builtin.variadics import TypeList
from std.collections import Array, List, Span
from std.memory import (
    Allocation,
    ArcPointer,
    ImmPointer,
    Layout,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
    forget_deinit,
)
from std.reflection import reflect
from std.sys import size_of

from perno import LocalRc, StopToken
from perno.bytes import Bytes, BytesMut
from perno.service import Layer, MakeService, Service
from perno.spi import Io, Send, Sync
from perno_http import (
    ArcConnectionInfo,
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
from perno_web._openapi_schema import (
    RouteSchemaFn,
    capture_route_schema_0,
    capture_route_schema_1,
    capture_route_schema_2,
    capture_route_schema_3,
    capture_route_schema_4,
)
from perno_web.error import (
    IntoResponse,
    Rejection,
    WebError,
    WebErrorCode,
    _format_rejection_json_span,
)
from perno_web.extract import (
    ConnInfo,
    Extension,
    FromRequest,
    FromRequestParts,
    Headers,
    Path,
    PathParamSlot,
    PathParams,
    Query,
    RawBytes,
    RequestParts,
    ShardState,
    ShardStreamTracker,
    State,
    StateRef,
    Text,
    WebIo,
    _ShardStateSlot,
    _TypeStateSlot,
    _type_fnv1a_64,
)
from perno_web.metrics import MetricsRegistry
from perno_web.json import Json
from perno_web.response import (
    BodyLimitAware,
    PooledIntoResponse,
    WebLimitsConfig,
    _DeferHeadBodyStrip,
    _PendingHeadBodyStrip,
    to_http_response,
    to_http_response_pooled,
)
from perno_web.scratch import ResponseScratchPool


# ===-----------------------------------------------------------------------===#
# MethodFilter & Allow Header Formatting
# ===-----------------------------------------------------------------------===#


struct MethodFilter(
    Copyable, Defaultable, Equatable, Send, TrivialRegisterPassable
):
    """Bitmask over standard HTTP methods for fast O(1) route dispatch."""

    var bits: UInt16

    comptime NONE = Self(0)
    comptime GET = Self(1 << 0)
    comptime HEAD = Self(1 << 1)
    comptime POST = Self(1 << 2)
    comptime PUT = Self(1 << 3)
    comptime DELETE = Self(1 << 4)
    comptime OPTIONS = Self(1 << 5)
    comptime PATCH = Self(1 << 6)
    comptime TRACE = Self(1 << 7)
    comptime CONNECT = Self(1 << 8)
    comptime ANY = Self(0x01FF)

    @inline(.always)
    def __init__(out self):
        self.bits = 0

    @inline(.always)
    def __init__(out self, bits: UInt16):
        self.bits = bits

    @inline(.always)
    def __or__(self, other: Self) -> Self:
        return Self(self.bits | other.bits)

    @inline(.always)
    def contains(self, other: Self) -> Bool:
        return (self.bits & other.bits) == other.bits

    @staticmethod
    @inline(.always)
    def method_bit_index(m: Method) -> Int:
        if m == Method.GET:
            return 0
        if m == Method.HEAD:
            return 1
        if m == Method.POST:
            return 2
        if m == Method.PUT:
            return 3
        if m == Method.DELETE:
            return 4
        if m == Method.OPTIONS:
            return 5
        if m == Method.PATCH:
            return 6
        if m == Method.TRACE:
            return 7
        if m == Method.CONNECT:
            return 8
        return -1

    @staticmethod
    @inline(.always)
    def from_method(m: Method) -> Self:
        var idx = Self.method_bit_index(m)
        if idx < 0:
            return Self.NONE
        return Self(UInt16(1 << idx))

    @staticmethod
    def format_allow_header(mask: UInt16) -> String:
        # Include HEAD automatically whenever GET is allowed.
        var eff = mask
        if (eff & UInt16(1)) != 0:
            eff |= UInt16(1 << 1)
        var out = String()
        var first = True
        var names: Array[StaticString, 9] = [
            "GET",
            "HEAD",
            "POST",
            "PUT",
            "DELETE",
            "OPTIONS",
            "PATCH",
            "TRACE",
            "CONNECT",
        ]
        for i in range(9):
            if (eff & UInt16(1 << i)) != 0:
                if not first:
                    out += ", "
                out += String(names[i])
                first = False
        return out^


# ===-----------------------------------------------------------------------===#
# RouteMeta & RouteRecord (OpenAPI v0.2 Introspection Hooks)
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct RouteMeta(Copyable, Defaultable, Deinitable, Movable, Send):
    """Route metadata stored for v0.2 OpenAPI/introspection without schema codegen.
    """

    var summary: StaticString
    var description: StaticString
    var tag: StaticString
    var deprecated: Bool
    var request_type: StaticString
    var response_type: StaticString

    @inline(.always)
    def __init__(out self):
        self.summary = ""
        self.description = ""
        self.tag = ""
        self.deprecated = False
        self.request_type = ""
        self.response_type = ""


struct RouteRecord(Copyable, Deinitable, Movable, Send):
    """Registered route catalog entry for runtime inspection and OpenAPI 3.1."""

    var id: Int
    var method_mask: UInt16
    var pattern: String
    var meta: RouteMeta
    var param_names: List[String]
    var schema_fn: Optional[RouteSchemaFn]

    def __init__(
        out self,
        id: Int,
        method_mask: UInt16,
        var pattern: String,
        var meta: RouteMeta,
        var param_names: List[String],
        schema_fn: Optional[RouteSchemaFn] = None,
    ):
        self.id = id
        self.method_mask = method_mask
        self.pattern = pattern^
        self.meta = meta^
        self.param_names = param_names^
        self.schema_fn = schema_fn

    def __init__(out self, *, copy: Self):
        self.id = copy.id
        self.method_mask = copy.method_mask
        self.pattern = copy.pattern
        self.meta = copy.meta.copy()
        self.param_names = copy.param_names.copy()
        self.schema_fn = copy.schema_fn


# ===-----------------------------------------------------------------------===#
# WebContext[I: Io = WebIo]
# ===-----------------------------------------------------------------------===#


struct WebContext[I: Io = WebIo](Deinitable, Movable):
    """Ergonomic request context combining `I: Io`, `RequestParts`, `Body`, and pooled response helpers.
    """

    var _io: MutPointer[Self.I, MutUnsafeUntrackedOrigin]
    var parts: RequestParts
    var _body: Body
    var _body_consumed: Bool
    var stop_token: StopToken

    @doc_hidden
    @inline(.always)
    def __init__(
        out self,
        io: MutPointer[Self.I, MutUnsafeUntrackedOrigin],
        var parts: RequestParts,
        var body: Body,
        stop_token: StopToken,
    ):
        self._io = io
        self.parts = parts^
        self._body = body^
        self._body_consumed = False
        self.stop_token = stop_token.copy()

    @inline(.always)
    def io_ref(mut self) -> ref[self._io[]] Self.I:
        return self._io[]

    @inline(.always)
    def method(self) -> Method:
        return self.parts.method.copy()

    @inline(.always)
    def uri(ref self) -> ref[self] Uri:
        return self.parts.uri

    @inline(.always)
    def headers(ref self) -> ref[self] HeaderMap:
        return self.parts.headers

    @inline(.always)
    def path_params(ref self) -> ref[self] PathParams:
        return self.parts.path_params

    @inline(.always)
    def scratch_pool(
        self,
    ) -> Optional[MutPointer[ResponseScratchPool, MutUnsafeUntrackedOrigin]]:
        return self.parts._scratch

    @inline(.always)
    def stream_tracker(
        self,
    ) -> Optional[MutPointer[ShardStreamTracker, MutUnsafeUntrackedOrigin]]:
        return self.parts._stream_tracker

    @inline(.always)
    def extract[E: FromRequestParts](mut self) raises E.RejectionType -> E:
        return E.from_request_parts(self.parts)

    def extract_body[E: FromRequest](mut self) raises E.RejectionType -> E:
        if self._body_consumed:
            self._body^.abort()
            self._body = Body.empty()
        self._body_consumed = True
        var b = self._body^
        self._body = Body.empty()
        return E.from_request(self._io[], self.parts, b^)

    @inline(.always)
    def path[
        T: Defaultable & Deinitable & Movable
    ](mut self) raises Rejection -> T:
        return Path[T].from_request_parts(self.parts).into_value()

    @inline(.always)
    def query[
        T: Defaultable & Deinitable & Movable
    ](mut self) raises Rejection -> T:
        return Query[T].from_request_parts(self.parts).into_value()

    @inline(.always)
    def state[S: Copyable & Deinitable & Send](mut self) raises Rejection -> S:
        var s = State[S].from_request_parts(self.parts)
        return s.value.copy()

    @inline(.always)
    def shard_state[
        S: Movable & Deinitable
    ](mut self) raises Rejection -> ShardState[S]:
        return ShardState[S].from_request_parts(self.parts)

    @inline(.always)
    def extension[
        T: Copyable & Send & Deinitable
    ](mut self) raises Rejection -> T:
        var ext = Extension[T].from_request_parts(self.parts)
        return ext.value.copy()

    @inline(.always)
    def conn_info(mut self) raises Rejection -> ArcConnectionInfo:
        var ci = ConnInfo.from_request_parts(self.parts)
        return ci.info.copy()

    @inline(.always)
    def raw_bytes(mut self) raises Rejection -> Bytes:
        return self.extract_body[RawBytes]().into_bytes()

    @inline(.always)
    def text(mut self) raises Rejection -> String:
        return self.extract_body[Text]().into_string()

    @inline(.always)
    def json[
        T: Defaultable & Deinitable & Movable
    ](mut self) raises Rejection -> T:
        return self.extract_body[Json[T]]().into_value()

    def json_resp[
        T: Defaultable & Deinitable & Movable
    ](mut self, var val: T, status: StatusCode = StatusCode.OK) -> Response:
        var j = Json[T](val^)
        var resp: Response
        if case .some(pool_ptr) = self.parts._scratch:
            resp = j^.into_response_pooled(pool_ptr[])
        else:
            resp = j^.into_response()
        resp.status = status
        return resp^

    def take_body(mut self) -> Body:
        self._body_consumed = True
        var b = self._body^
        self._body = Body.empty()
        return b^

    def into_request(deinit self) -> Request:
        return self.parts^.into_request(self._body^)


# ===-----------------------------------------------------------------------===#
# RadixTree (Static > {param} > {*wildcard}, Zero-Alloc Match)
# ===-----------------------------------------------------------------------===#


struct _ParsedSeg(Copyable, Deinitable, Movable):
    var kind: UInt8  # 0 = static, 1 = param, 2 = wildcard
    var text: String
    var static_view: StaticString
    var pinned_bytes: Bytes

    def __init__(
        out self,
        kind: UInt8,
        var text: String,
        static_view: StaticString,
        var pinned_bytes: Bytes,
    ):
        self.kind = kind
        self.text = text^
        self.static_view = static_view
        self.pinned_bytes = pinned_bytes^

    def __init__(out self, *, copy: Self):
        self.kind = copy.kind
        self.text = copy.text
        self.static_view = copy.static_view
        self.pinned_bytes = copy.pinned_bytes.copy()


def _pin_static_string(s: StringSpan) -> Tuple[StaticString, Bytes]:
    if s.byte_length() == 0:
        return ("", Bytes())
    var b = Bytes.copy_from(s.as_bytes())
    var ss = StaticString(
        unsafe_from_utf8=Span[UInt8, ImmStaticOrigin](
            unsafe_ptr=b.unsafe_ptr()
            .unsafe_mut_cast[False]()
            .unsafe_origin_cast[ImmStaticOrigin](),
            length=len(b),
        )
    )
    return (ss, b^)


def _parse_route_pattern(
    pattern: StringSpan, is_static: Bool = False
) raises WebError -> Tuple[List[_ParsedSeg], List[String]]:
    var sp = pattern.as_bytes()
    var n = len(sp)
    if n == 0 or sp[0] != UInt8(ord("/")):
        raise WebError.simple(
            WebErrorCode.INVALID_ROUTE, "route pattern must start with '/'"
        )
    var segs = List[_ParsedSeg]()
    var pnames = List[String]()
    if n == 1:
        return (segs^, pnames^)

    var i = 1
    while i < n:
        var slash = i
        while slash < n and sp[slash] != UInt8(ord("/")):
            slash += 1
        var slen = slash - i
        if slen == 0:
            raise WebError.simple(
                WebErrorCode.INVALID_ROUTE,
                (
                    "route pattern cannot contain empty '//' segment or"
                    " trailing '/'"
                ),
            )
        var seg_sp = sp.unsafe_subspan(offset=i, length=slen)
        if seg_sp[0] == UInt8(ord("{")):
            if seg_sp[slen - 1] != UInt8(ord("}")):
                raise WebError.simple(
                    WebErrorCode.INVALID_ROUTE,
                    "unclosed '{' in route parameter",
                )
            if slen >= 4 and seg_sp[1] == UInt8(ord("*")):
                if slash < n:
                    raise WebError.simple(
                        WebErrorCode.INVALID_ROUTE,
                        "wildcard '{*name}' must be the terminal segment",
                    )
                var name_sp = sp.unsafe_subspan(offset=i + 2, length=slen - 3)
                for k in range(len(name_sp)):
                    if (
                        name_sp[k] == UInt8(ord("{"))
                        or name_sp[k] == UInt8(ord("}"))
                        or name_sp[k] == UInt8(ord("*"))
                    ):
                        raise WebError.simple(
                            WebErrorCode.INVALID_ROUTE,
                            "invalid character in wildcard name",
                        )
                var name_str = String(unsafe_from_utf8=name_sp)
                var sv: StaticString
                var pb: Bytes
                if is_static:
                    sv = StaticString(
                        unsafe_from_utf8=Span[UInt8, ImmStaticOrigin](
                            unsafe_ptr=name_sp.unsafe_ptr().unsafe_origin_cast[
                                ImmStaticOrigin
                            ](),
                            length=len(name_sp),
                        )
                    )
                    pb = Bytes()
                else:
                    sv, pb = _pin_static_string(name_str)
                segs.append(_ParsedSeg(2, name_str, sv, pb^))
                pnames.append(name_str)
            else:
                if slen <= 2:
                    raise WebError.simple(
                        WebErrorCode.INVALID_ROUTE, "empty '{}' route parameter"
                    )
                var name_sp = sp.unsafe_subspan(offset=i + 1, length=slen - 2)
                for k in range(len(name_sp)):
                    if (
                        name_sp[k] == UInt8(ord("{"))
                        or name_sp[k] == UInt8(ord("}"))
                        or name_sp[k] == UInt8(ord("*"))
                    ):
                        raise WebError.simple(
                            WebErrorCode.INVALID_ROUTE,
                            "invalid character in parameter name",
                        )
                var name_str = String(unsafe_from_utf8=name_sp)
                var sv: StaticString
                var pb: Bytes
                if is_static:
                    sv = StaticString(
                        unsafe_from_utf8=Span[UInt8, ImmStaticOrigin](
                            unsafe_ptr=name_sp.unsafe_ptr().unsafe_origin_cast[
                                ImmStaticOrigin
                            ](),
                            length=len(name_sp),
                        )
                    )
                    pb = Bytes()
                else:
                    sv, pb = _pin_static_string(name_str)
                segs.append(_ParsedSeg(1, name_str, sv, pb^))
                pnames.append(name_str)
        elif seg_sp[0] == UInt8(ord(":")):
            if slen <= 1:
                raise WebError.simple(
                    WebErrorCode.INVALID_ROUTE, "empty ':' route parameter"
                )
            var name_sp = sp.unsafe_subspan(offset=i + 1, length=slen - 1)
            var name_str = String(unsafe_from_utf8=name_sp)
            var sv: StaticString
            var pb: Bytes
            if is_static:
                sv = StaticString(
                    unsafe_from_utf8=Span[UInt8, ImmStaticOrigin](
                        unsafe_ptr=name_sp.unsafe_ptr().unsafe_origin_cast[
                            ImmStaticOrigin
                        ](),
                        length=len(name_sp),
                    )
                )
                pb = Bytes()
            else:
                sv, pb = _pin_static_string(name_str)
            segs.append(_ParsedSeg(1, name_str, sv, pb^))
            pnames.append(name_str)
        else:
            for k in range(slen):
                if seg_sp[k] == UInt8(ord("{")) or seg_sp[k] == UInt8(ord("}")):
                    raise WebError.simple(
                        WebErrorCode.INVALID_ROUTE,
                        "partial-segment brace parameter is not supported",
                    )
            var seg_str = String(unsafe_from_utf8=seg_sp)
            segs.append(_ParsedSeg(0, seg_str, "", Bytes()))
        i = slash + 1
    return (segs^, pnames^)


@fieldwise_init
struct _StaticChildEntry(
    Copyable, Defaultable, Movable, Send, TrivialRegisterPassable
):
    """Compact 8-byte static child dispatch entry sorted by `(first_byte, seg_len)`.
    """

    var first_byte: UInt8
    var seg_len: UInt16
    var child_id: Int32

    @inline(.always)
    def __init__(out self):
        self.first_byte = 0
        self.seg_len = 0
        self.child_id = -1

    @inline(.always)
    def key(self) -> UInt32:
        return (UInt32(self.first_byte) << UInt32(16)) | UInt32(self.seg_len)


struct _RadixNode(Copyable, Defaultable, Deinitable, Movable, Send):
    var kind: UInt8  # 0=root/static, 1=param, 2=wildcard
    var segment: String
    var param_name: StaticString
    var param_pinned: Bytes
    var static_children: List[_StaticChildEntry]
    var param_child: Int
    var wildcard_child: Int
    var method_mask: UInt16
    var handlers: Array[Int, 9]
    var any_handler: Int
    var allow_header: String

    def __init__(out self):
        self.kind = 0
        self.segment = String()
        self.param_name = ""
        self.param_pinned = Bytes()
        self.static_children = List[_StaticChildEntry]()
        self.param_child = -1
        self.wildcard_child = -1
        self.method_mask = 0
        self.handlers = Array[Int, 9](fill=-1)
        self.any_handler = -1
        self.allow_header = String()

    def __init__(
        out self,
        kind: UInt8,
        var segment: String,
        param_name: StaticString,
        var param_pinned: Bytes,
    ):
        self.kind = kind
        self.segment = segment^
        self.param_name = param_name
        self.param_pinned = param_pinned^
        self.static_children = List[_StaticChildEntry]()
        self.param_child = -1
        self.wildcard_child = -1
        self.method_mask = 0
        self.handlers = Array[Int, 9](fill=-1)
        self.any_handler = -1
        self.allow_header = String()

    def __init__(out self, *, copy: Self):
        self.kind = copy.kind
        self.segment = copy.segment
        self.param_name = copy.param_name
        self.param_pinned = copy.param_pinned.copy()
        self.static_children = copy.static_children.copy()
        self.param_child = copy.param_child
        self.wildcard_child = copy.wildcard_child
        self.method_mask = copy.method_mask
        self.handlers = copy.handlers.copy()
        self.any_handler = copy.any_handler
        self.allow_header = copy.allow_header


@fieldwise_init
struct RouteMatch(Copyable, Defaultable, Deinitable, Movable, Send):
    """Result of matching a path + method against `RadixTree`."""

    comptime KIND_NOT_FOUND: UInt8 = 0
    comptime KIND_MATCHED: UInt8 = 1
    comptime KIND_METHOD_NOT_ALLOWED: UInt8 = 2

    var kind: UInt8
    var handler_idx: Int
    var effective_head: Bool
    var allowed_mask: UInt16
    var allow_header: String

    @inline(.always)
    def __init__(out self):
        self.kind = Self.KIND_NOT_FOUND
        self.handler_idx = -1
        self.effective_head = False
        self.allowed_mask = 0
        self.allow_header = String()

    @inline(.always)
    def take_allow_header(deinit self) -> String:
        return self.allow_header^


struct RadixTree(Copyable, Defaultable, Deinitable, Movable, Send):
    """Zero-alloc segment radix tree supporting static, `{param}`, and `{*wildcard}` routes.
    """

    var _nodes: List[_RadixNode]

    def __init__(out self):
        self._nodes = List[_RadixNode]()
        self._nodes.append(_RadixNode())

    def __init__(out self, *, copy: Self):
        self._nodes = copy._nodes.copy()

    def insert(
        mut self,
        method_mask: UInt16,
        segs: List[_ParsedSeg],
        handler_idx: Int,
    ) raises WebError:
        if method_mask == 0:
            raise WebError.simple(
                WebErrorCode.INVALID_ROUTE, "empty method mask on route"
            )
        var cur = 0
        for s_idx in range(len(segs)):
            ref seg = segs[s_idx]
            if seg.kind == 0:
                var sb = seg.text.as_bytes()
                var b0 = sb[0] if len(sb) > 0 else UInt8(0)
                var slen_u16 = UInt16(len(sb)) if len(sb) <= 65535 else UInt16(
                    65535
                )
                var found = -1
                for c in range(len(self._nodes[cur].static_children)):
                    var ent = self._nodes[cur].static_children[c]
                    if (
                        ent.first_byte == b0
                        and ent.seg_len == slen_u16
                        and self._nodes[Int(ent.child_id)].segment == seg.text
                    ):
                        found = Int(ent.child_id)
                        break
                if found < 0:
                    var new_id = len(self._nodes)
                    self._nodes.append(_RadixNode(0, seg.text, "", Bytes()))
                    var new_ent = _StaticChildEntry(b0, slen_u16, Int32(new_id))
                    var new_key = new_ent.key()
                    ref sc_mut = self._nodes[cur].static_children
                    sc_mut.append(new_ent)
                    var ins = len(sc_mut) - 1
                    while ins > 0 and sc_mut[ins - 1].key() > new_key:
                        sc_mut[ins] = sc_mut[ins - 1]
                        ins -= 1
                    sc_mut[ins] = new_ent
                    cur = new_id
                else:
                    cur = found
            elif seg.kind == 1:
                var pid = self._nodes[cur].param_child
                if pid < 0:
                    var new_id = len(self._nodes)
                    self._nodes.append(
                        _RadixNode(
                            1,
                            seg.text,
                            seg.static_view,
                            seg.pinned_bytes.copy(),
                        )
                    )
                    self._nodes[cur].param_child = new_id
                    cur = new_id
                else:
                    if self._nodes[pid].segment != seg.text:
                        raise WebError.simple(
                            WebErrorCode.INVALID_ROUTE,
                            "conflicting parameter names at same route level",
                        )
                    cur = pid
            else:
                var wid = self._nodes[cur].wildcard_child
                if wid < 0:
                    var new_id = len(self._nodes)
                    self._nodes.append(
                        _RadixNode(
                            2,
                            seg.text,
                            seg.static_view,
                            seg.pinned_bytes.copy(),
                        )
                    )
                    self._nodes[cur].wildcard_child = new_id
                    cur = new_id
                else:
                    if self._nodes[wid].segment != seg.text:
                        raise WebError.simple(
                            WebErrorCode.INVALID_ROUTE,
                            "conflicting wildcard names at same route level",
                        )
                    cur = wid

        if method_mask == MethodFilter.ANY.bits:
            if self._nodes[cur].any_handler >= 0:
                raise WebError.simple(
                    WebErrorCode.INVALID_ROUTE, "duplicate ANY route"
                )
            self._nodes[cur].any_handler = handler_idx
            self._nodes[cur].method_mask |= MethodFilter.ANY.bits
            self._nodes[cur].allow_header = MethodFilter.format_allow_header(
                self._nodes[cur].method_mask
            )
            return

        if (self._nodes[cur].method_mask & method_mask) != 0:
            raise WebError.simple(
                WebErrorCode.INVALID_ROUTE,
                "duplicate method + route pattern",
            )
        for bit in range(9):
            if (method_mask & UInt16(1 << bit)) != 0:
                self._nodes[cur].handlers[bit] = handler_idx
        self._nodes[cur].method_mask |= method_mask
        self._nodes[cur].allow_header = MethodFilter.format_allow_header(
            self._nodes[cur].method_mask
        )

    def _match_node(
        self,
        node_idx: Int,
        path_sp: Span[UInt8, _],
        pos: Int,
        mut out_params: PathParams,
    ) -> Int:
        var n = len(path_sp)
        if pos >= n:
            if (
                self._nodes[node_idx].method_mask != 0
                or self._nodes[node_idx].any_handler >= 0
            ):
                return node_idx
            return -1

        # Find end of current path segment [pos, seg_end)
        var seg_end = pos
        while seg_end < n and path_sp[seg_end] != UInt8(ord("/")):
            seg_end += 1
        var seg_len = seg_end - pos
        if seg_len == 0:
            return -1
        var seg_sp = path_sp.unsafe_subspan(offset=pos, length=seg_len)
        var next_pos = seg_end + 1 if seg_end < n else n

        # 1. Exact static child (highest priority; sorted `(first_byte, seg_len)` filter)
        ref sc = self._nodes[node_idx].static_children
        var sc_len = len(sc)
        if sc_len > 0:
            var b0 = seg_sp[0]
            var slen_u16 = UInt16(seg_len) if seg_len <= 65535 else UInt16(
                65535
            )
            var target_key = (UInt32(b0) << UInt32(16)) | UInt32(slen_u16)
            var start_idx = 0
            if sc_len > 8:
                var lo = 0
                var hi = sc_len
                while lo < hi:
                    var mid = (lo + hi) >> 1
                    if sc[mid].key() < target_key:
                        lo = mid + 1
                    else:
                        hi = mid
                start_idx = lo
            for i in range(start_idx, sc_len):
                var ent = sc[i]
                var ek = ent.key()
                if ek < target_key:
                    continue
                if ek > target_key:
                    break
                var cid = Int(ent.child_id)
                if self._nodes[cid].segment.as_bytes() == seg_sp:
                    var res = self._match_node(
                        cid, path_sp, next_pos, out_params
                    )
                    if res >= 0:
                        return res

        # 2. Parameter child `{name}`
        var pid = self._nodes[node_idx].param_child
        if pid >= 0:
            var saved_inline = out_params._inline_len
            var saved_over = len(out_params._overflow)
            out_params.push(
                self._nodes[pid].param_name, Int32(pos), Int32(seg_len)
            )
            var res = self._match_node(pid, path_sp, next_pos, out_params)
            if res >= 0:
                return res
            out_params._inline_len = saved_inline
            if len(out_params._overflow) > saved_over:
                out_params._overflow.resize(saved_over, PathParamSlot())

        # 3. Catch-all wildcard child `{*rest}` (consumes remaining path `[pos, n)`)
        var wid = self._nodes[node_idx].wildcard_child
        if wid >= 0:
            if (
                self._nodes[wid].method_mask != 0
                or self._nodes[wid].any_handler >= 0
            ):
                out_params.push(
                    self._nodes[wid].param_name, Int32(pos), Int32(n - pos)
                )
                return wid

        return -1

    def match_path(
        self,
        path_sp: Span[UInt8, _],
        method: Method,
        mut out_params: PathParams,
    ) -> RouteMatch:
        out_params.clear()
        var n = len(path_sp)
        if n == 0 or path_sp[0] != UInt8(ord("/")):
            return RouteMatch()

        var matched_node = self._match_node(0, path_sp, 1, out_params)
        if matched_node < 0:
            return RouteMatch()

        ref node = self._nodes[matched_node]
        var bit = MethodFilter.method_bit_index(method)
        if bit >= 0:
            var h = node.handlers[bit]
            if h >= 0:
                return RouteMatch(
                    RouteMatch.KIND_MATCHED,
                    h,
                    False,
                    node.method_mask,
                    String(),
                )
            # Automatic HEAD fallback to GET
            if bit == 1 and node.handlers[0] >= 0:
                return RouteMatch(
                    RouteMatch.KIND_MATCHED,
                    node.handlers[0],
                    True,
                    node.method_mask,
                    String(),
                )
        if node.any_handler >= 0:
            return RouteMatch(
                RouteMatch.KIND_MATCHED,
                node.any_handler,
                method == Method.HEAD,
                node.method_mask,
                String(),
            )
        return RouteMatch(
            RouteMatch.KIND_METHOD_NOT_ALLOWED,
            -1,
            False,
            node.method_mask,
            node.allow_header,
        )


# ===-----------------------------------------------------------------------===#
# Handler Storage & Dispatch Thunks
# ===-----------------------------------------------------------------------===#


comptime _HandlerInvokeFn = def(
    MutOpaquePointer[MutUnsafeUntrackedOrigin],
    mut WebIo,
    var RequestParts,
    var Body,
    StopToken,
) thin -> Response

comptime _HandlerDropFn = def(
    MutOpaquePointer[MutUnsafeUntrackedOrigin]
) thin -> None


struct _HandlerEntry(Copyable, Deinitable, Movable, Send):
    var ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin]
    var invoke_fn: _HandlerInvokeFn
    var drop_fn: _HandlerDropFn
    var refcount_box: ArcPointer[Int]
    var layer_spec_idx: Int

    def __init__(
        out self,
        ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
        invoke_fn: _HandlerInvokeFn,
        drop_fn: _HandlerDropFn,
        layer_spec_idx: Int = -1,
    ):
        self.ctx = ctx
        self.invoke_fn = invoke_fn
        self.drop_fn = drop_fn
        self.refcount_box = ArcPointer(1)
        self.layer_spec_idx = layer_spec_idx

    def __init__(out self, *, copy: Self):
        self.ctx = copy.ctx
        self.invoke_fn = copy.invoke_fn
        self.drop_fn = copy.drop_fn
        self.refcount_box = copy.refcount_box
        self.layer_spec_idx = copy.layer_spec_idx


struct _BoxedHandler[F: Movable & Deinitable](Deinitable, Movable):
    var func: Self.F
    var drop_fn: _HandlerDropFn

    def __init__(out self, var f: Self.F, drop_fn: _HandlerDropFn):
        self.func = f^
        self.drop_fn = drop_fn


# Track handler boxes in _RouterInner so they are freed exactly once on router drop.
struct _OwnedHandlerBox(Deinitable, Movable, Send):
    var ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin]
    var drop_fn: _HandlerDropFn

    def __init__(
        out self,
        ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
        drop_fn: _HandlerDropFn,
    ):
        self.ctx = ctx
        self.drop_fn = drop_fn

    def __deinit__(deinit self):
        self.drop_fn(self.ctx)


def _drop_boxed_fn[F: Movable](raw: MutOpaquePointer[MutUnsafeUntrackedOrigin]):
    var p = raw.unsafe_bitcast[F]()
    var val = p.unsafe_take_pointee()
    comptime if conforms_to(F, Deinitable):
        _ = (
            Pointer(to=val)
            .unsafe_bitcast[downcast[F, Deinitable]]()
            .unsafe_take_pointee()
        )
    forget_deinit(val^)
    dealloc(Allocation[F](unsafe_owned_ptr=p, layout=Layout[F].single()))


def _box_fn[
    F: Movable
](var f: F) -> Tuple[
    MutOpaquePointer[MutUnsafeUntrackedOrigin], _HandlerDropFn
]:
    var a = alloc(Layout[F].single())
    var p = a^.unsafe_leak()
    p.unsafe_write(f^)
    return (p.unsafe_bitcast[NoneType](), _drop_boxed_fn[F])


@inline(.always)
def _dispatch_return[
    R: Movable & Deinitable
](var val: R, mut parts: RequestParts) -> Response:
    comptime if R == Response:
        return rebind_var[Response](val^)
    elif R == StatusCode:
        return Response(status=rebind_var[StatusCode](val^), body=Body.empty())
    elif R == StaticString:
        return Response.text(rebind_var[StaticString](val^))
    elif R == String:
        var s = rebind_var[String](val^)
        if case .some(pool_ptr) = parts._scratch:
            return to_http_response_pooled(s^, pool_ptr[])
        return to_http_response(s^)
    elif R == Bytes:
        var b = rebind_var[Bytes](val^)
        var hdrs = HeaderMap()
        hdrs.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/octet-stream"),
        )
        return Response(status=StatusCode.OK, headers=hdrs^, body=Body.full(b^))
    elif conforms_to(R, PooledIntoResponse):
        if case .some(pool_ptr) = parts._scratch:
            return rebind_var[downcast[R, PooledIntoResponse]](
                val^
            ).into_response_pooled(pool_ptr[])
        return rebind_var[downcast[R, PooledIntoResponse]](val^).into_response()
    elif conforms_to(R, IntoResponse):
        return rebind_var[downcast[R, IntoResponse]](val^).into_response()
    elif conforms_to(R, __TupleLike):
        comptime elems = TypeList[
            Trait=AnyType, downcast[R, __TupleLike].__element_types
        ]()
        comptime if elems.length == 2 and elems[0] == StatusCode:
            comptime Inner = elems[1]
            comptime assert conforms_to(Inner, Movable & Deinitable), (
                "Tuple[StatusCode, V] response element must be Movable &"
                " Deinitable"
            )
            ref tup = Pointer(to=val).unsafe_bitcast[
                downcast[R, __TupleLike]
            ]()[]
            var status = rebind[StatusCode](tup.__getitem_param__[0]())
            var inner = (
                Pointer(to=tup.__getitem_param__[1]())
                .unsafe_bitcast[downcast[Inner, Movable & Deinitable]]()
                .unsafe_take_pointee()
            )
            forget_deinit(val^)
            var resp = _dispatch_return(inner^, parts)
            resp.status = status
            return resp^
        else:
            return Response.ok()
    else:
        return Response.ok()


def _trim_ascii_ws[
    origin: Origin
](sp: Span[UInt8, origin]) -> Span[UInt8, origin]:
    var lo = 0
    var hi = len(sp)
    while lo < hi and sp[lo] == UInt8(ord(" ")):
        lo += 1
    while hi > lo and sp[hi - 1] == UInt8(ord(" ")):
        hi -= 1
    return sp.unsafe_subspan(offset=lo, length=hi - lo)


def _parse_error_status_code(sp: Span[UInt8, _]) -> Optional[StatusCode]:
    var s = _trim_ascii_ws(sp)
    if len(s) != 3:
        return None
    var acc = 0
    for i in range(3):
        var b = s[i]
        if b < UInt8(ord("0")) or b > UInt8(ord("9")):
            return None
        acc = acc * 10 + Int(b - UInt8(ord("0")))
    if acc < 400 or acc >= 600:
        return None
    return Optional(StatusCode(UInt16(acc)))


def _parse_web_error_code(sp: Span[UInt8, _]) -> Optional[WebErrorCode]:
    var s = _trim_ascii_ws(sp)
    if s == "BAD_REQUEST".as_bytes():
        return Optional(WebErrorCode.BAD_REQUEST)
    if s == "UNAUTHORIZED".as_bytes():
        return Optional(WebErrorCode.UNAUTHORIZED)
    if s == "FORBIDDEN".as_bytes():
        return Optional(WebErrorCode.FORBIDDEN)
    if s == "NOT_FOUND".as_bytes():
        return Optional(WebErrorCode.NOT_FOUND)
    if s == "METHOD_NOT_ALLOWED".as_bytes():
        return Optional(WebErrorCode.METHOD_NOT_ALLOWED)
    if s == "PAYLOAD_TOO_LARGE".as_bytes():
        return Optional(WebErrorCode.PAYLOAD_TOO_LARGE)
    if s == "UNSUPPORTED_MEDIA_TYPE".as_bytes():
        return Optional(WebErrorCode.UNSUPPORTED_MEDIA_TYPE)
    if s == "RANGE_NOT_SATISFIABLE".as_bytes():
        return Optional(WebErrorCode.RANGE_NOT_SATISFIABLE)
    if s == "INVALID_JSON".as_bytes():
        return Optional(WebErrorCode.INVALID_JSON)
    if s == "INVALID_FORM".as_bytes():
        return Optional(WebErrorCode.INVALID_FORM)
    if s == "INVALID_MULTIPART".as_bytes():
        return Optional(WebErrorCode.INVALID_MULTIPART)
    if s == "INVALID_PATH_PARAM".as_bytes():
        return Optional(WebErrorCode.INVALID_PATH_PARAM)
    if s == "INVALID_QUERY".as_bytes():
        return Optional(WebErrorCode.INVALID_QUERY)
    if s == "INVALID_COOKIE".as_bytes():
        return Optional(WebErrorCode.INVALID_COOKIE)
    if s == "DECOMPRESSION_LIMIT".as_bytes():
        return Optional(WebErrorCode.DECOMPRESSION_LIMIT)
    if s == "CORRUPT_COMPRESSED_BODY".as_bytes():
        return Optional(WebErrorCode.CORRUPT_COMPRESSED_BODY)
    if s == "PATH_TRAVERSAL".as_bytes():
        return Optional(WebErrorCode.PATH_TRAVERSAL)
    if s == "WS_HANDSHAKE_FAILED".as_bytes():
        return Optional(WebErrorCode.WS_HANDSHAKE_FAILED)
    if s == "WS_PROTOCOL_ERROR".as_bytes():
        return Optional(WebErrorCode.WS_PROTOCOL_ERROR)
    if s == "WS_INVALID_UTF8".as_bytes():
        return Optional(WebErrorCode.WS_INVALID_UTF8)
    if s == "WS_MESSAGE_TOO_BIG".as_bytes():
        return Optional(WebErrorCode.WS_MESSAGE_TOO_BIG)
    if s == "TIMEOUT".as_bytes():
        return Optional(WebErrorCode.TIMEOUT)
    if s == "INTERNAL".as_bytes():
        return Optional(WebErrorCode.INTERNAL)
    if s == "INVALID_ROUTE".as_bytes():
        return Optional(WebErrorCode.INVALID_ROUTE)
    if s == "UPGRADE_REQUIRED".as_bytes():
        return Optional(WebErrorCode.UPGRADE_REQUIRED)
    if s == "IO".as_bytes():
        return Optional(WebErrorCode.IO)
    if s == "HTTP".as_bytes():
        return Optional(WebErrorCode.HTTP)
    if s == "TOO_MANY_REQUESTS".as_bytes():
        return Optional(WebErrorCode.TOO_MANY_REQUESTS)
    if s == "CSRF_FAILED".as_bytes():
        return Optional(WebErrorCode.CSRF_FAILED)
    if s == "INVALID_TOKEN".as_bytes():
        return Optional(WebErrorCode.INVALID_TOKEN)
    if s == "SESSION_ERROR".as_bytes():
        return Optional(WebErrorCode.SESSION_ERROR)
    if s == "DISK_SPOOL_LIMIT".as_bytes():
        return Optional(WebErrorCode.DISK_SPOOL_LIMIT)
    return None


def _default_message_for_code(code: WebErrorCode) -> StaticString:
    if code == WebErrorCode.BAD_REQUEST:
        return "bad request"
    if code == WebErrorCode.UNAUTHORIZED:
        return "unauthorized"
    if code == WebErrorCode.FORBIDDEN:
        return "forbidden"
    if code == WebErrorCode.NOT_FOUND:
        return "not found"
    if code == WebErrorCode.METHOD_NOT_ALLOWED:
        return "method not allowed"
    if code == WebErrorCode.PAYLOAD_TOO_LARGE:
        return "payload too large"
    if code == WebErrorCode.UNSUPPORTED_MEDIA_TYPE:
        return "unsupported media type"
    if code == WebErrorCode.RANGE_NOT_SATISFIABLE:
        return "range not satisfiable"
    if code == WebErrorCode.INVALID_JSON:
        return "invalid json"
    if code == WebErrorCode.INVALID_FORM:
        return "invalid form"
    if code == WebErrorCode.INVALID_MULTIPART:
        return "invalid multipart"
    if code == WebErrorCode.INVALID_PATH_PARAM:
        return "invalid path parameter"
    if code == WebErrorCode.INVALID_QUERY:
        return "invalid query"
    if code == WebErrorCode.INVALID_COOKIE:
        return "invalid cookie"
    if code == WebErrorCode.DECOMPRESSION_LIMIT:
        return "decompressed payload exceeds limit"
    if code == WebErrorCode.CORRUPT_COMPRESSED_BODY:
        return "corrupt compressed body"
    if code == WebErrorCode.PATH_TRAVERSAL:
        return "forbidden"
    if code == WebErrorCode.TIMEOUT:
        return "request timeout"
    if code == WebErrorCode.UPGRADE_REQUIRED:
        return "upgrade required"
    if code == WebErrorCode.INTERNAL:
        return "internal server error"
    if code == WebErrorCode.TOO_MANY_REQUESTS:
        return "too many requests"
    if code == WebErrorCode.CSRF_FAILED:
        return "csrf validation failed"
    if code == WebErrorCode.INVALID_TOKEN:
        return "invalid token"
    if code == WebErrorCode.SESSION_ERROR:
        return "session error"
    if code == WebErrorCode.DISK_SPOOL_LIMIT:
        return "disk spool limit exceeded"
    return code.slug()


def _find_delim(sp: Span[UInt8, _], start: Int, end: Int) -> Int:
    for i in range(start, end):
        if sp[i] == UInt8(ord(",")) or sp[i] == UInt8(ord(")")):
            return i
    return -1


def _span_matches_at(
    sp: Span[UInt8, _], pos: Int, end: Int, needle: StaticString
) -> Bool:
    var nb = needle.as_bytes()
    var nlen = len(nb)
    if pos + nlen > end:
        return False
    for i in range(nlen):
        if sp[pos + i] != nb[i]:
            return False
    return True


def _find_next_err_meta(
    sp: Span[UInt8, _], start: Int, end: Int
) -> Tuple[Int, Int, Int]:
    """Finds the next structured metadata marker in `Rejection`/`WebError` string form.

    Returns `(pos, tag_id, tag_len)` where `tag_id` is:
      0 = none (`pos == end`), 1 = `, allow=`, 2 = `, content_range=`,
      3 = `, retry_after=`, 4 = `, www_authenticate=`, 5 = `, detail=`.
    """
    var i = start
    while i < end:
        if sp[i] == UInt8(ord(",")):
            if _span_matches_at(sp, i, end, ", allow="):
                return (i, 1, 8)
            if _span_matches_at(sp, i, end, ", content_range="):
                return (i, 2, 16)
            if _span_matches_at(sp, i, end, ", retry_after="):
                return (i, 3, 14)
            if _span_matches_at(sp, i, end, ", www_authenticate="):
                return (i, 4, 19)
            if _span_matches_at(sp, i, end, ", detail="):
                return (i, 5, 9)
        i += 1
    return (end, 0, 0)


def _build_parsed_error_response(
    status: StatusCode,
    code: WebErrorCode,
    sp: Span[UInt8, _],
    after_delim_pos: Int,
    body_end: Int,
) -> Response:
    var hdrs = HeaderMap()
    hdrs.append_validated(
        HeaderId.CONTENT_TYPE,
        Bytes(),
        Bytes.from_static("application/json; charset=utf-8"),
    )

    var msg_start = after_delim_pos
    var msg_end = after_delim_pos
    var scan_pos = body_end
    var cur_tag = 0
    var cur_tag_len = 0

    if after_delim_pos < body_end and sp[after_delim_pos] == UInt8(ord(",")):
        var p, tag, tlen = _find_next_err_meta(sp, after_delim_pos, body_end)
        if p == after_delim_pos and tag != 0:
            # No custom message; metadata tag immediately follows the 2nd field.
            scan_pos = p
            cur_tag = tag
            cur_tag_len = tlen
        else:
            msg_start = after_delim_pos + 1
            msg_end = p
            scan_pos = p
            cur_tag = tag
            cur_tag_len = tlen

    while cur_tag != 0 and scan_pos < body_end:
        var val_start = scan_pos + cur_tag_len
        var next_p, next_tag, next_tlen = _find_next_err_meta(
            sp, val_start, body_end
        )
        if cur_tag != 5:
            var val_sp = _trim_ascii_ws(
                sp.unsafe_subspan(offset=val_start, length=next_p - val_start)
            )
            if len(val_sp) > 0:
                var val_str = String(from_utf8_lossy=val_sp)
                try:
                    if cur_tag == 1:
                        hdrs.append(HeaderId.ALLOW, val_str)
                    elif cur_tag == 2:
                        hdrs.append(HeaderId.CONTENT_RANGE, val_str)
                    elif cur_tag == 3:
                        hdrs.append(HeaderId.RETRY_AFTER, val_str)
                    elif cur_tag == 4:
                        hdrs.append(HeaderId.WWW_AUTHENTICATE, val_str)
                except:
                    pass
        scan_pos = next_p
        cur_tag = next_tag
        cur_tag_len = next_tlen

    var msg_sp = _trim_ascii_ws(
        sp.unsafe_subspan(offset=msg_start, length=msg_end - msg_start)
    )
    var body_bytes: Bytes
    if len(msg_sp) > 0:
        body_bytes = _format_rejection_json_span(code, msg_sp)
    else:
        body_bytes = _format_rejection_json_span(
            code, _default_message_for_code(code).as_bytes()
        )
    return Response(
        status=status,
        headers=hdrs^,
        body=Body.full(body_bytes^),
    )


def _error_to_response(var err: Error) -> Response:
    var s = String(err)
    _ = err^
    var sp = s.as_bytes()
    var n = len(sp)
    var body_end = n - 1 if (n > 0 and sp[n - 1] == UInt8(ord(")"))) else n
    var rej_prefix = "Rejection(".as_bytes()
    if (
        n > len(rej_prefix)
        and sp.unsafe_subspan(offset=0, length=len(rej_prefix)) == rej_prefix
    ):
        var c1 = _find_delim(sp, len(rej_prefix), n)
        if c1 > len(rej_prefix):
            var st_opt = _parse_error_status_code(
                sp.unsafe_subspan(
                    offset=len(rej_prefix), length=c1 - len(rej_prefix)
                )
            )
            if st_opt and sp[c1] == UInt8(ord(",")):
                var c2 = _find_delim(sp, c1 + 1, n)
                if c2 > c1 + 1:
                    var code_opt = _parse_web_error_code(
                        sp.unsafe_subspan(offset=c1 + 1, length=c2 - (c1 + 1))
                    )
                    if code_opt:
                        return _build_parsed_error_response(
                            st_opt.value(),
                            code_opt.value(),
                            sp,
                            c2,
                            body_end,
                        )

    var we_prefix = "WebError(".as_bytes()
    if (
        n > len(we_prefix)
        and sp.unsafe_subspan(offset=0, length=len(we_prefix)) == we_prefix
    ):
        var c1 = _find_delim(sp, len(we_prefix), n)
        if c1 > len(we_prefix) and sp[c1] == UInt8(ord(",")):
            var code_opt = _parse_web_error_code(
                sp.unsafe_subspan(
                    offset=len(we_prefix), length=c1 - len(we_prefix)
                )
            )
            if code_opt:
                var c2 = _find_delim(sp, c1 + 1, n)
                if c2 > c1 + 1:
                    var st_opt = _parse_error_status_code(
                        sp.unsafe_subspan(offset=c1 + 1, length=c2 - (c1 + 1))
                    )
                    if st_opt:
                        return _build_parsed_error_response(
                            st_opt.value(),
                            code_opt.value(),
                            sp,
                            c2,
                            body_end,
                        )

    return Rejection.internal("handler failed").into_response()


@inline(.always)
def _map_handler_error[E: Movable & Deinitable](var err: E) -> Response:
    """Typed handler error mapping preserving `IntoResponse`, `Rejection`, `WebError`, and `HttpError`.
    """
    comptime if conforms_to(E, IntoResponse):
        return rebind_var[downcast[E, IntoResponse]](err^).into_response()
    elif E == HttpError:
        return Rejection.from_http_error(
            rebind_var[HttpError](err^)
        ).into_response()
    elif E == Error:
        return _error_to_response(rebind_var[Error](err^))
    else:
        _ = err^
        return Rejection.internal("handler failed").into_response()


def _invoke_req[
    E: Movable & Deinitable,
    //,
    R: Movable & Deinitable,
    F: def(var Request) raises E -> R,
](
    ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    mut io: WebIo,
    var parts: RequestParts,
    var body: Body,
    tok: StopToken,
) -> Response:
    _ = tok
    var f_ptr = ctx.unsafe_bitcast[F]()
    var scratch = parts._scratch
    var req = parts^.into_request(body^)
    var tmp_parts = RequestParts()
    tmp_parts._scratch = scratch
    tmp_parts._io = Optional(io.copy())
    try:
        var res = f_ptr[](req^)
        return _dispatch_return(res^, tmp_parts)
    except err:
        return _map_handler_error(err^)


def _invoke_ctx[
    E: Movable & Deinitable,
    //,
    R: Movable & Deinitable,
    F: def(mut WebContext[WebIo]) raises E -> R,
](
    ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    mut io: WebIo,
    var parts: RequestParts,
    var body: Body,
    tok: StopToken,
) -> Response:
    var f_ptr = ctx.unsafe_bitcast[F]()
    var wctx = WebContext[WebIo](
        Pointer(to=io).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        parts^,
        body^,
        tok,
    )
    try:
        var res = f_ptr[](wctx)
        return _dispatch_return(res^, wctx.parts)
    except err:
        return _map_handler_error(err^)


def _invoke_0[
    E: Movable & Deinitable,
    //,
    R: Movable & Deinitable,
    F: def() raises E -> R,
](
    ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    mut io: WebIo,
    var parts: RequestParts,
    var body: Body,
    tok: StopToken,
) -> Response:
    _ = io
    _ = tok
    _ = body^
    var f_ptr = ctx.unsafe_bitcast[F]()
    try:
        var res = f_ptr[]()
        return _dispatch_return(res^, parts)
    except err:
        return _map_handler_error(err^)


def _invoke_1[
    E: Movable & Deinitable,
    //,
    E1: FromRequest,
    R: Movable & Deinitable,
    F: def(var E1) raises E -> R,
](
    ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    mut io: WebIo,
    var parts: RequestParts,
    var body: Body,
    tok: StopToken,
) -> Response:
    _ = tok
    var f_ptr = ctx.unsafe_bitcast[F]()
    var e1: E1
    try:
        e1 = E1.from_request(io, parts, body^)
    except rej:
        return rej^.into_response()
    try:
        var res = f_ptr[](e1^)
        return _dispatch_return(res^, parts)
    except err:
        return _map_handler_error(err^)


def _invoke_2[
    E: Movable & Deinitable,
    //,
    E1: FromRequestParts,
    E2: FromRequest,
    R: Movable & Deinitable,
    F: def(var E1, var E2) raises E -> R,
](
    ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    mut io: WebIo,
    var parts: RequestParts,
    var body: Body,
    tok: StopToken,
) -> Response:
    _ = tok
    var f_ptr = ctx.unsafe_bitcast[F]()
    var e1: E1
    try:
        e1 = E1.from_request_parts(parts)
    except rej:
        body^.abort()
        return rej^.into_response()
    var e2: E2
    try:
        e2 = E2.from_request(io, parts, body^)
    except rej:
        _ = e1^
        return rej^.into_response()
    try:
        var res = f_ptr[](e1^, e2^)
        return _dispatch_return(res^, parts)
    except err:
        return _map_handler_error(err^)


def _invoke_3[
    E: Movable & Deinitable,
    //,
    E1: FromRequestParts,
    E2: FromRequestParts,
    E3: FromRequest,
    R: Movable & Deinitable,
    F: def(var E1, var E2, var E3) raises E -> R,
](
    ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    mut io: WebIo,
    var parts: RequestParts,
    var body: Body,
    tok: StopToken,
) -> Response:
    _ = tok
    var f_ptr = ctx.unsafe_bitcast[F]()
    var e1: E1
    try:
        e1 = E1.from_request_parts(parts)
    except rej:
        body^.abort()
        return rej^.into_response()
    var e2: E2
    try:
        e2 = E2.from_request_parts(parts)
    except rej:
        _ = e1^
        body^.abort()
        return rej^.into_response()
    var e3: E3
    try:
        e3 = E3.from_request(io, parts, body^)
    except rej:
        _ = e1^
        _ = e2^
        return rej^.into_response()
    try:
        var res = f_ptr[](e1^, e2^, e3^)
        return _dispatch_return(res^, parts)
    except err:
        return _map_handler_error(err^)


def _invoke_4[
    E: Movable & Deinitable,
    //,
    E1: FromRequestParts,
    E2: FromRequestParts,
    E3: FromRequestParts,
    E4: FromRequest,
    R: Movable & Deinitable,
    F: def(var E1, var E2, var E3, var E4) raises E -> R,
](
    ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    mut io: WebIo,
    var parts: RequestParts,
    var body: Body,
    tok: StopToken,
) -> Response:
    _ = tok
    var f_ptr = ctx.unsafe_bitcast[F]()
    var e1: E1
    try:
        e1 = E1.from_request_parts(parts)
    except rej:
        body^.abort()
        return rej^.into_response()
    var e2: E2
    try:
        e2 = E2.from_request_parts(parts)
    except rej:
        _ = e1^
        body^.abort()
        return rej^.into_response()
    var e3: E3
    try:
        e3 = E3.from_request_parts(parts)
    except rej:
        _ = e1^
        _ = e2^
        body^.abort()
        return rej^.into_response()
    var e4: E4
    try:
        e4 = E4.from_request(io, parts, body^)
    except rej:
        _ = e1^
        _ = e2^
        _ = e3^
        return rej^.into_response()
    try:
        var res = f_ptr[](e1^, e2^, e3^, e4^)
        return _dispatch_return(res^, parts)
    except err:
        return _map_handler_error(err^)


# ===-----------------------------------------------------------------------===#
# Per-Route / Sub-Router Middleware (`Router.layer`) & Content-Length Helper
# ===-----------------------------------------------------------------------===#


def _format_cl_bytes(val: Int, mut scratch: ResponseScratchPool) -> Bytes:
    if val <= 0:
        return Bytes.from_static("0")
    var tmp = Array[UInt8, 24](fill=UInt8(0))
    var pos = 24
    var mag = UInt64(val)
    while mag > 0:
        pos -= 1
        tmp[pos] = UInt8(ord("0")) + UInt8(mag % UInt64(10))
        mag //= UInt64(10)
    var n = 24 - pos
    var slab = scratch.acquire_slab(32)
    slab[].extend(Span(tmp).unsafe_subspan(offset=pos, length=n))
    return slab[].split_to(n).freeze()


struct _LayeredBodyLimit(Deinitable, Movable, Send):
    """Fallback per-request body limit carrier used only when concurrent fibers
    traverse the same non-`BodyLimitAware` route layer with differing dynamic limits.
    """

    var body_limit: Int
    var body_limit_explicit: Bool

    def __init__(
        out self,
        body_limit: Int,
        body_limit_explicit: Bool,
    ):
        self.body_limit = body_limit
        self.body_limit_explicit = body_limit_explicit


struct _RouteLeafService(
    BodyLimitAware, Copyable, Deinitable, Movable, Service
):
    """Zero-alloc leaf `Service` bridging `Router.layer` middleware to a `_HandlerEntry`.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _entry: _HandlerEntry
    var _rt_ptr: MutPointer[_ShardRuntime, MutUnsafeUntrackedOrigin]
    var _shard_id: Int
    var _slot_idx: Int

    @inline(.always)
    def __init__(
        out self,
        entry: _HandlerEntry,
        rt_ptr: MutPointer[_ShardRuntime, MutUnsafeUntrackedOrigin],
        shard_id: Int,
        slot_idx: Int,
    ):
        self._entry = entry.copy()
        self._rt_ptr = rt_ptr
        self._shard_id = shard_id
        self._slot_idx = slot_idx

    @inline(.always)
    def __init__(out self, *, copy: Self):
        self._entry = copy._entry.copy()
        self._rt_ptr = copy._rt_ptr
        self._shard_id = copy._shard_id
        self._slot_idx = copy._slot_idx

    def _dispatch[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        layer_body_limit: Int,
        layer_limit_set: Bool,
    ) raises HttpError -> Response:
        var wio = WebIo.from_io(io)
        ref rt = self._rt_ptr[]
        ref shared = rt.shared.unsafe_value()[]
        var path_params = PathParams()
        _ = shared.tree.match_path(req.uri.path_span(), req.method, path_params)
        var eff_limit = shared.limits.max_body_bytes
        var explicit = False
        if self._slot_idx >= 0 and self._slot_idx < len(rt.layered_svcs):
            ref slot = rt.layered_svcs[self._slot_idx]
            if slot.active_blim_count > 0 and slot.active_blim_explicit:
                eff_limit = slot.active_blim
                explicit = True
        if not req.extensions.is_empty():
            if case .some(bl) = req.extensions.remove[_LayeredBodyLimit]():
                eff_limit = bl.body_limit
                explicit = bl.body_limit_explicit
        if layer_limit_set:
            if not explicit or layer_body_limit < eff_limit:
                eff_limit = layer_body_limit
            explicit = True

        var app_states_ptr: Optional[
            ImmPointer[List[_TypeStateSlot], ImmUnsafeUntrackedOrigin]
        ] = None
        if len(shared.app_states) > 0:
            app_states_ptr = Optional(
                Pointer(to=shared.app_states)
                .unsafe_mut_cast[False]()
                .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
            )
        var shard_states_ptr: Optional[
            ImmPointer[List[_ShardStateSlot], ImmUnsafeUntrackedOrigin]
        ] = None
        if len(rt.shard_states) > 0:
            shard_states_ptr = Optional(
                Pointer(to=rt.shard_states)
                .unsafe_mut_cast[False]()
                .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
            )

        var parts, body = RequestParts.from_request(
            req^,
            path_params^,
            eff_limit,
            explicit,
            self._shard_id,
            tok,
            shared.limits,
        )
        parts._app_states = app_states_ptr
        parts._shard_states = shard_states_ptr
        parts._scratch = Optional(
            Pointer(to=rt.scratch).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()
        )
        parts._stream_tracker = rt.stream_tracker
        parts._io = Optional(wio.copy())
        return _dispatch_entry(
            self._entry, self._rt_ptr, wio, parts^, body^, tok
        )

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        return self._dispatch(io, req^, tok, 0, False)

    def call_with_body_limit[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        body_limit: Int,
    ) raises HttpError -> Response:
        return self._dispatch(io, req^, tok, body_limit, True)


comptime _LayeredCallFn = def(
    MutOpaquePointer[MutUnsafeUntrackedOrigin],
    mut WebIo,
    var Request,
    StopToken,
    Int,
    Bool,
) thin raises HttpError -> Response

comptime _LayeredShutdownFn = def(
    MutOpaquePointer[MutUnsafeUntrackedOrigin],
    mut WebIo,
) thin -> None

comptime _LayeredInitFn = def(
    MutOpaquePointer[MutUnsafeUntrackedOrigin],
    _HandlerEntry,
    MutPointer[_ShardRuntime, MutUnsafeUntrackedOrigin],
    Int,
    Int,
) thin -> Tuple[
    MutOpaquePointer[MutUnsafeUntrackedOrigin],
    _LayeredCallFn,
    _LayeredShutdownFn,
    _HandlerDropFn,
    Bool,
]


struct _LayerSpec(Copyable, Deinitable, Movable, Send):
    var layer_ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin]
    var inner_entry: _HandlerEntry
    var init_fn: _LayeredInitFn

    def __init__(
        out self,
        layer_ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
        inner_entry: _HandlerEntry,
        init_fn: _LayeredInitFn,
    ):
        self.layer_ctx = layer_ctx
        self.inner_entry = inner_entry.copy()
        self.init_fn = init_fn

    def __init__(out self, *, copy: Self):
        self.layer_ctx = copy.layer_ctx
        self.inner_entry = copy.inner_entry.copy()
        self.init_fn = copy.init_fn


struct _ShardLayeredSlot(Deinitable, Movable):
    var svc_ptr: MutOpaquePointer[MutUnsafeUntrackedOrigin]
    var call_fn: _LayeredCallFn
    var shutdown_fn: _LayeredShutdownFn
    var drop_fn: _HandlerDropFn
    var is_body_limit_aware: Bool
    var active_blim_count: Int
    var active_blim: Int
    var active_blim_explicit: Bool

    def __init__(
        out self,
        svc_ptr: MutOpaquePointer[MutUnsafeUntrackedOrigin],
        call_fn: _LayeredCallFn,
        shutdown_fn: _LayeredShutdownFn,
        drop_fn: _HandlerDropFn,
        is_body_limit_aware: Bool,
    ):
        self.svc_ptr = svc_ptr
        self.call_fn = call_fn
        self.shutdown_fn = shutdown_fn
        self.drop_fn = drop_fn
        self.is_body_limit_aware = is_body_limit_aware
        self.active_blim_count = 0
        self.active_blim = 0
        self.active_blim_explicit = False

    def __init__(out self, *, deinit move: Self):
        self.svc_ptr = move.svc_ptr
        self.call_fn = move.call_fn
        self.shutdown_fn = move.shutdown_fn
        self.drop_fn = move.drop_fn
        self.is_body_limit_aware = move.is_body_limit_aware
        self.active_blim_count = move.active_blim_count
        self.active_blim = move.active_blim
        self.active_blim_explicit = move.active_blim_explicit

    def __deinit__(deinit self):
        self.drop_fn(self.svc_ptr)


def _call_layered_svc[
    S: Service & Deinitable
](
    raw_svc: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    mut wio: WebIo,
    var req: Request,
    tok: StopToken,
    body_limit: Int,
    body_limit_explicit: Bool,
) raises HttpError -> Response:
    comptime assert (
        S.Request == Request
    ), "Router.layer Service.Request must be Request"
    comptime assert (
        S.Response == Response
    ), "Router.layer Service.Response must be Response"
    comptime assert (
        S.Error == HttpError
    ), "Router.layer Service.Error must be HttpError"
    var svc_ptr = raw_svc.unsafe_bitcast[S]()
    comptime if conforms_to(S, BodyLimitAware):
        if body_limit_explicit:
            return svc_ptr.unsafe_bitcast[
                downcast[S, BodyLimitAware]
            ]()[].call_with_body_limit(wio, req^, tok, body_limit)
    try:
        var res = svc_ptr[].call(wio, rebind_var[S.Request](req^), tok)
        return rebind_var[Response](res^)
    except err:
        raise rebind_var[HttpError](err^)


def _shutdown_layered_svc[
    S: Service & Deinitable
](raw_svc: MutOpaquePointer[MutUnsafeUntrackedOrigin], mut wio: WebIo):
    raw_svc.unsafe_bitcast[S]()[].on_shard_shutdown(wio)


def _init_layered_shard_svc[
    L: Layer & Copyable & Deinitable & Send
](
    layer_ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    inner_entry: _HandlerEntry,
    rt_ptr: MutPointer[_ShardRuntime, MutUnsafeUntrackedOrigin],
    shard_idx: Int,
    slot_idx: Int,
) -> Tuple[
    MutOpaquePointer[MutUnsafeUntrackedOrigin],
    _LayeredCallFn,
    _LayeredShutdownFn,
    _HandlerDropFn,
    Bool,
]:
    comptime WrappedT = L.Wrapped[_RouteLeafService]
    comptime assert conforms_to(
        WrappedT, Service & Deinitable
    ), "Router.layer wrapped service must conform to Service & Deinitable"
    comptime SvcT = downcast[WrappedT, Service & Deinitable]
    comptime bla = conforms_to(SvcT, BodyLimitAware)
    var l_copy = layer_ctx.unsafe_bitcast[L]()[].copy()
    var wrapped = l_copy^.layer_for_shard(
        _RouteLeafService(inner_entry, rt_ptr, shard_idx, slot_idx), shard_idx
    )
    var svc_val = rebind_var[SvcT](wrapped^)
    var a = alloc(Layout[SvcT].single())
    var p = a^.unsafe_leak()
    p.unsafe_write(svc_val^)
    return (
        p.unsafe_bitcast[NoneType](),
        _call_layered_svc[SvcT],
        _shutdown_layered_svc[SvcT],
        _drop_boxed_fn[SvcT],
        bla,
    )


def _noop_layered_invoke(
    ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
    mut io: WebIo,
    var parts: RequestParts,
    var body: Body,
    tok: StopToken,
) -> Response:
    _ = ctx
    _ = io
    _ = parts^
    body^.abort()
    _ = tok
    return Rejection.internal("uninitialized route layer").into_response()


def _noop_drop(ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin]):
    _ = ctx


def _dispatch_entry(
    entry: _HandlerEntry,
    rt_ptr: MutPointer[_ShardRuntime, MutUnsafeUntrackedOrigin],
    mut wio: WebIo,
    var parts: RequestParts,
    var body: Body,
    tok: StopToken,
) -> Response:
    if entry.layer_spec_idx < 0:
        return entry.invoke_fn(entry.ctx, wio, parts^, body^, tok)
    var slot_idx = entry.layer_spec_idx
    var blim = parts.body_limit
    var bexp = parts.body_limit_explicit
    var req = parts^.into_request(body^)
    var svc_ptr = rt_ptr[].layered_svcs[slot_idx].svc_ptr
    var call_fn = rt_ptr[].layered_svcs[slot_idx].call_fn
    var is_bla = rt_ptr[].layered_svcs[slot_idx].is_body_limit_aware
    var used_slot_blim = False
    if bexp and not is_bla:
        ref slot = rt_ptr[].layered_svcs[slot_idx]
        if slot.active_blim_count == 0 or (
            slot.active_blim == blim and slot.active_blim_explicit
        ):
            slot.active_blim = blim
            slot.active_blim_explicit = True
            slot.active_blim_count += 1
            used_slot_blim = True
        else:
            _ = req.extensions.insert(_LayeredBodyLimit(blim, True))
    try:
        var resp = call_fn(svc_ptr, wio, req^, tok, blim, bexp)
        if used_slot_blim:
            ref slot = rt_ptr[].layered_svcs[slot_idx]
            slot.active_blim_count -= 1
            if slot.active_blim_count == 0:
                slot.active_blim_explicit = False
        return resp^
    except err:
        if used_slot_blim:
            ref slot = rt_ptr[].layered_svcs[slot_idx]
            slot.active_blim_count -= 1
            if slot.active_blim_count == 0:
                slot.active_blim_explicit = False
        return Rejection.from_http_error(err).into_response()


# ===-----------------------------------------------------------------------===#
# Router & RouterInner
# ===-----------------------------------------------------------------------===#


struct _RouterInner(Defaultable, Deinitable, Movable, Send):
    var tree: RadixTree
    var records: List[RouteRecord]
    var handlers: List[_HandlerEntry]
    var owned_boxes: List[_OwnedHandlerBox]
    var layer_specs: List[_LayerSpec]
    var fallback_handler: Optional[_HandlerEntry]
    var limits: WebLimitsConfig
    var limits_explicit: Bool
    var app_states: List[_TypeStateSlot]
    var metrics: Optional[MetricsRegistry]

    def __init__(out self):
        self.tree = RadixTree()
        self.records = List[RouteRecord]()
        self.handlers = List[_HandlerEntry]()
        self.owned_boxes = List[_OwnedHandlerBox]()
        self.layer_specs = List[_LayerSpec]()
        self.fallback_handler = None
        self.limits = WebLimitsConfig()
        self.limits_explicit = False
        self.app_states = List[_TypeStateSlot]()
        self.metrics = None

    def insert_app_state[
        S: Copyable & Deinitable & Send
    ](mut self, var state: S):
        var a = alloc(Layout[S].single())
        var p = a^.unsafe_leak()
        p.unsafe_write(state^)
        comptime name: StaticString = reflect[S].name()
        comptime h: UInt64 = _type_fnv1a_64(name)
        var slot = _TypeStateSlot(
            p.unsafe_bitcast[NoneType](), h, name, _drop_boxed_any[S]
        )
        for i in range(len(self.app_states)):
            if (
                self.app_states[i].type_hash == h
                and self.app_states[i].type_name == name
            ):
                self.app_states[i] = slot^
                return
        self.app_states.append(slot^)


struct _ShardRuntime(Defaultable, Deinitable, Movable):
    var shared: Optional[ArcPointer[_RouterInner]]
    var scratch: ResponseScratchPool
    var stream_tracker: Optional[
        MutPointer[ShardStreamTracker, MutUnsafeUntrackedOrigin]
    ]
    var shard_states: List[_ShardStateSlot]
    var layered_svcs: List[_ShardLayeredSlot]

    def __init__(out self):
        self = Self(0)

    def __init__(
        out self,
        shard_id: Int,
        var shared: Optional[ArcPointer[_RouterInner]] = None,
    ):
        self.shared = shared^
        self.scratch = ResponseScratchPool(
            slab_size=ResponseScratchPool.DEFAULT_SLAB_SIZE,
            ring_size=ResponseScratchPool.DEFAULT_RING_SIZE,
            shard_id=shard_id,
        )
        var ta = alloc(Layout[ShardStreamTracker].single())
        var tp = ta^.unsafe_leak()

        def _mk_tracker() -> ShardStreamTracker:
            return ShardStreamTracker()

        tp.unsafe_write(init_with=_mk_tracker)
        self.stream_tracker = Optional(tp)
        self.shard_states = List[_ShardStateSlot]()
        self.layered_svcs = List[_ShardLayeredSlot]()

    def init_layered_svcs(
        mut self,
        rt_ptr: MutPointer[_ShardRuntime, MutUnsafeUntrackedOrigin],
        shard_id: Int,
    ):
        """Instantiates per-route `Router.layer` services once `_ShardRuntime` is heap-pinned.
        """
        if case .some(ref sh) = self.shared:
            ref specs = sh[].layer_specs
            for i in range(len(specs)):
                var s_ptr, c_fn, sh_fn, d_fn, bla = specs[i].init_fn(
                    specs[i].layer_ctx,
                    specs[i].inner_entry,
                    rt_ptr,
                    shard_id,
                    i,
                )
                self.layered_svcs.append(
                    _ShardLayeredSlot(s_ptr, c_fn, sh_fn, d_fn, bla)
                )

    def __init__(out self, *, deinit move: Self):
        self.shared = move.shared^
        self.scratch = move.scratch^
        self.stream_tracker = move.stream_tracker
        self.shard_states = move.shard_states^
        self.layered_svcs = move.layered_svcs^

    def __deinit__(deinit self):
        # Drop layered services before dropping shared router boxes / tracker.
        self.layered_svcs.clear()
        if case .some(tp) = self.stream_tracker:
            tp.unsafe_deinit_pointee()
            dealloc(
                Allocation[ShardStreamTracker](
                    unsafe_owned_ptr=tp,
                    layout=Layout[ShardStreamTracker].single(),
                )
            )
        self.shard_states.clear()

    def insert_shard_state(mut self, var slot: _ShardStateSlot):
        for i in range(len(self.shard_states)):
            if (
                self.shard_states[i].type_hash == slot.type_hash
                and self.shard_states[i].type_name == slot.type_name
            ):
                self.shard_states[i] = slot^
                return
        self.shard_states.append(slot^)


struct RouterService(BodyLimitAware, Copyable, Deinitable, Movable, Service):
    """Compact (`<= 256` B, 24 B actual), `Copyable` per-shard HTTP `Service` with zero atomic RMWs on `copy()`.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _shard: LocalRc[_ShardRuntime]
    var _shard_id: Int
    var _body_limit: Int

    @doc_hidden
    def __init__(
        out self,
        var shard: LocalRc[_ShardRuntime],
        shard_id: Int,
        body_limit: Int,
    ):
        comptime assert (
            size_of[Self]() <= 256
        ), "RouterService must stay <= 256 bytes for H2 SlabAllocator"
        self._shard = shard^
        self._shard_id = shard_id
        self._body_limit = body_limit

    @inline(.always)
    def __init__(out self, *, copy: Self):
        self._shard = copy._shard.copy()
        self._shard_id = copy._shard_id
        self._body_limit = copy._body_limit

    def on_shard_shutdown[I: Io](mut self, mut io: I):
        """Drains active per-route layered services and shard-local SSE/`ServeDir` streams.
        """
        var rt_ptr = self._shard.as_mut_ptr()
        var wio = WebIo.from_io(io)
        for i in range(len(rt_ptr[].layered_svcs)):
            ref slot = rt_ptr[].layered_svcs[i]
            slot.shutdown_fn(slot.svc_ptr, wio)
        if case .some(tp) = rt_ptr[].stream_tracker:
            tp[].wait_all(io)

    @inline(.always)
    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        return self._call_impl(io, req^, tok, self._body_limit, False)

    def call_with_body_limit[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        body_limit: Int,
    ) raises HttpError -> Response:
        var eff_limit = body_limit if body_limit < self._body_limit else (
            self._body_limit
        )
        return self._call_impl(io, req^, tok, eff_limit, True)

    def _call_impl[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        eff_limit: Int,
        body_limit_explicit: Bool,
    ) raises HttpError -> Response:
        var rt_ptr = self._shard.as_mut_ptr()
        ref shared = rt_ptr[].shared.unsafe_value()[]
        var params = PathParams()
        var m = shared.tree.match_path(req.uri.path_span(), req.method, params)

        if m.kind == RouteMatch.KIND_METHOD_NOT_ALLOWED:
            if case .some(ref met) = shared.metrics:
                met.record_method_not_allowed(self._shard_id)
            req.take_body().abort()
            return Rejection.method_not_allowed(
                m^.take_allow_header()
            ).into_response()

        var app_states_ptr: Optional[
            ImmPointer[List[_TypeStateSlot], ImmUnsafeUntrackedOrigin]
        ] = None
        if len(shared.app_states) > 0:
            app_states_ptr = Optional(
                Pointer(to=shared.app_states)
                .unsafe_mut_cast[False]()
                .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
            )
        var shard_states_ptr: Optional[
            ImmPointer[List[_ShardStateSlot], ImmUnsafeUntrackedOrigin]
        ] = None
        if len(rt_ptr[].shard_states) > 0:
            shard_states_ptr = Optional(
                Pointer(to=rt_ptr[].shard_states)
                .unsafe_mut_cast[False]()
                .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
            )

        if m.kind == RouteMatch.KIND_NOT_FOUND:
            if case .some(ref met) = shared.metrics:
                met.record_not_found(self._shard_id)
            if case .some(ref fb) = shared.fallback_handler:
                var parts, body = RequestParts.from_request(
                    req^,
                    params^,
                    eff_limit,
                    body_limit_explicit,
                    self._shard_id,
                    tok,
                    shared.limits,
                )
                parts._app_states = app_states_ptr
                parts._shard_states = shard_states_ptr
                parts._scratch = Optional(
                    Pointer(to=rt_ptr[].scratch).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ]()
                )
                parts._stream_tracker = rt_ptr[].stream_tracker
                var wio = WebIo.from_io(io)
                parts._io = Optional(wio.copy())
                return _dispatch_entry(fb, rt_ptr, wio, parts^, body^, tok)
            req.take_body().abort()
            return Rejection.not_found().into_response()

        if case .some(ref met) = shared.metrics:
            met.record_match(self._shard_id)
        var is_h2_ws_connect = req.method == Method.CONNECT and Bool(
            req.headers.get_span(HeaderId.SEC_WEBSOCKET_VERSION)
        )
        var defer_head_strip = (
            m.effective_head
            and (not req.extensions.is_empty())
            and req.extensions.contains[_DeferHeadBodyStrip]()
        )
        ref entry = shared.handlers[m.handler_idx]
        var parts, body = RequestParts.from_request(
            req^,
            params^,
            eff_limit,
            body_limit_explicit,
            self._shard_id,
            tok,
            shared.limits,
        )
        parts._app_states = app_states_ptr
        parts._shard_states = shard_states_ptr
        parts._scratch = Optional(
            Pointer(to=rt_ptr[].scratch).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()
        )
        parts._stream_tracker = rt_ptr[].stream_tracker
        var wio = WebIo.from_io(io)
        parts._io = Optional(wio.copy())
        var resp = _dispatch_entry(entry, rt_ptr, wio, parts^, body^, tok)
        if case .some(ref met) = shared.metrics:
            if resp.status == StatusCode.SWITCHING_PROTOCOLS or (
                is_h2_ws_connect and resp.status == StatusCode.OK
            ):
                met.record_ws_upgrade(self._shard_id)
            elif resp.status.as_u16() >= 400 and resp.status.as_u16() < 500:
                met.record_rejection(self._shard_id)
            if case .some(ct_sp) = resp.headers.get_span(HeaderId.CONTENT_TYPE):
                if (
                    len(ct_sp) >= 17
                    and ct_sp.unsafe_subspan(offset=0, length=17)
                    == "text/event-stream".as_bytes()
                ):
                    met.record_sse_open(self._shard_id)
        if m.effective_head:
            if defer_head_strip:
                _ = resp.extensions.insert(_PendingHeadBodyStrip())
            else:
                if (
                    not resp.status.must_omit_body()
                    and not resp.headers.contains(HeaderId.CONTENT_LENGTH)
                ):
                    if case .some(klen) = resp.body.known_len():
                        resp.headers.append_validated(
                            HeaderId.CONTENT_LENGTH,
                            Bytes(),
                            _format_cl_bytes(klen, rt_ptr[].scratch),
                        )
                resp.take_body().abort()
        return resp^


struct Router(Defaultable, Deinitable, Movable):
    """Composable HTTP radix router with typed 0..4 extractor handlers and OpenAPI metadata hooks.
    """

    var _inner: _RouterInner

    def __init__(out self):
        self._inner = _RouterInner()

    def _register(
        mut self,
        method_mask: UInt16,
        pattern: StaticString,
        ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
        invoke_fn: _HandlerInvokeFn,
        drop_fn: _HandlerDropFn,
        meta: RouteMeta,
        schema_fn: Optional[RouteSchemaFn] = None,
    ) raises WebError:
        var segs, pnames = _parse_route_pattern(pattern, is_static=True)
        var h_idx = len(self._inner.handlers)
        try:
            self._inner.tree.insert(method_mask, segs, h_idx)
        except err:
            drop_fn(ctx)
            raise err^
        self._inner.handlers.append(_HandlerEntry(ctx, invoke_fn, drop_fn))
        self._inner.owned_boxes.append(_OwnedHandlerBox(ctx, drop_fn))
        var rec_id = len(self._inner.records)
        self._inner.records.append(
            RouteRecord(
                rec_id,
                method_mask,
                String(pattern),
                meta.copy(),
                pnames^,
                schema_fn,
            )
        )

    def _register_dynamic(
        mut self,
        method_mask: UInt16,
        pattern: StringSpan,
        ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
        invoke_fn: _HandlerInvokeFn,
        drop_fn: _HandlerDropFn,
        meta: RouteMeta,
        schema_fn: Optional[RouteSchemaFn] = None,
    ) raises WebError:
        var segs, pnames = _parse_route_pattern(pattern, is_static=False)
        var h_idx = len(self._inner.handlers)
        try:
            self._inner.tree.insert(method_mask, segs, h_idx)
        except err:
            drop_fn(ctx)
            raise err^
        self._inner.handlers.append(_HandlerEntry(ctx, invoke_fn, drop_fn))
        self._inner.owned_boxes.append(_OwnedHandlerBox(ctx, drop_fn))
        var rec_id = len(self._inner.records)
        self._inner.records.append(
            RouteRecord(
                rec_id,
                method_mask,
                String(pattern),
                meta.copy(),
                pnames^,
                schema_fn,
            )
        )

    def route_records(ref self) -> ref[self] List[RouteRecord]:
        """Returns the registered route table for inspection or OpenAPI 3.1."""
        return self._inner.records

    def with_metrics(mut self, metrics: MetricsRegistry):
        """Attaches an all-shard `MetricsRegistry` to record route stats automatically.
        """
        self._inner.metrics = Optional(metrics.copy())

    def with_limits(mut self, limits: WebLimitsConfig):
        """Configures `WebLimitsConfig` on this router (preserved across `nest`/`merge`).
        """
        self._inner.limits = limits
        self._inner.limits_explicit = True

    def with_state[S: Copyable & Deinitable & Send](mut self, var state: S):
        """Registers shared `Send` state of type `S` on this router (multi-state safe).
        """
        self._inner.insert_app_state(state^)

    def layer[
        L: Layer & Copyable & Deinitable & Send
    ](mut self, var layer_val: L):
        """Wraps all currently registered routes (and fallback, if set) on this router with `layer_val`.

        Zero-alloc on request hot paths (`alloc_spy == 0`), fiber-safe, and multi-shard TSan-safe.
        """
        var lctx, ldf = _box_fn(layer_val^)
        self._inner.owned_boxes.append(_OwnedHandlerBox(lctx, ldf))
        for i in range(len(self._inner.handlers)):
            var old_entry = self._inner.handlers[i].copy()
            var spec_idx = len(self._inner.layer_specs)
            self._inner.layer_specs.append(
                _LayerSpec(lctx, old_entry, _init_layered_shard_svc[L])
            )
            self._inner.handlers[i] = _HandlerEntry(
                lctx, _noop_layered_invoke, _noop_drop, spec_idx
            )
        if case .some(ref old_fb) = self._inner.fallback_handler:
            var spec_idx = len(self._inner.layer_specs)
            self._inner.layer_specs.append(
                _LayerSpec(lctx, old_fb.copy(), _init_layered_shard_svc[L])
            )
            self._inner.fallback_handler = Optional(
                _HandlerEntry(lctx, _noop_layered_invoke, _noop_drop, spec_idx)
            )

    # --- Raw `Request` escape hatch ---
    def route_request[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(var Request) raises E -> R,
    ](
        mut self,
        method_mask: MethodFilter,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        var m = meta.copy()
        if m.response_type.byte_length() == 0:
            m.response_type = reflect[R].name()
        var ctx, df = _box_fn(handler^)
        self._register(
            method_mask.bits,
            pattern,
            ctx,
            _invoke_req[R, F],
            df,
            m,
            Optional[RouteSchemaFn](capture_route_schema_0[R]),
        )

    # --- `WebContext[WebIo]` handler ---
    def route_ctx[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises E -> R,
    ](
        mut self,
        method_mask: MethodFilter,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        var m = meta.copy()
        if m.response_type.byte_length() == 0:
            m.response_type = reflect[R].name()
        var ctx, df = _box_fn(handler^)
        self._register(
            method_mask.bits,
            pattern,
            ctx,
            _invoke_ctx[R, F],
            df,
            m,
            Optional[RouteSchemaFn](capture_route_schema_0[R]),
        )

    # --- 0..4 Typed Extractor Handlers ---
    def route[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def() raises E -> R,
    ](
        mut self,
        method_mask: MethodFilter,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        var m = meta.copy()
        if m.response_type.byte_length() == 0:
            m.response_type = reflect[R].name()
        var ctx, df = _box_fn(handler^)
        self._register(
            method_mask.bits,
            pattern,
            ctx,
            _invoke_0[R, F],
            df,
            m,
            Optional[RouteSchemaFn](capture_route_schema_0[R]),
        )

    def route[
        E: Movable & Deinitable,
        //,
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises E -> R,
    ](
        mut self,
        method_mask: MethodFilter,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        var m = meta.copy()
        if m.request_type.byte_length() == 0:
            m.request_type = reflect[E1].name()
        if m.response_type.byte_length() == 0:
            m.response_type = reflect[R].name()
        var ctx, df = _box_fn(handler^)
        self._register(
            method_mask.bits,
            pattern,
            ctx,
            _invoke_1[E1, R, F],
            df,
            m,
            Optional[RouteSchemaFn](capture_route_schema_1[E1, R]),
        )

    def route[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises E -> R,
    ](
        mut self,
        method_mask: MethodFilter,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        var m = meta.copy()
        if m.request_type.byte_length() == 0:
            m.request_type = reflect[E2].name()
        if m.response_type.byte_length() == 0:
            m.response_type = reflect[R].name()
        var ctx, df = _box_fn(handler^)
        self._register(
            method_mask.bits,
            pattern,
            ctx,
            _invoke_2[E1, E2, R, F],
            df,
            m,
            Optional[RouteSchemaFn](capture_route_schema_2[E1, E2, R]),
        )

    def route[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises E -> R,
    ](
        mut self,
        method_mask: MethodFilter,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        var m = meta.copy()
        if m.request_type.byte_length() == 0:
            m.request_type = reflect[E3].name()
        if m.response_type.byte_length() == 0:
            m.response_type = reflect[R].name()
        var ctx, df = _box_fn(handler^)
        self._register(
            method_mask.bits,
            pattern,
            ctx,
            _invoke_3[E1, E2, E3, R, F],
            df,
            m,
            Optional[RouteSchemaFn](capture_route_schema_3[E1, E2, E3, R]),
        )

    def route[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises E -> R,
    ](
        mut self,
        method_mask: MethodFilter,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        var m = meta.copy()
        if m.request_type.byte_length() == 0:
            m.request_type = reflect[E4].name()
        if m.response_type.byte_length() == 0:
            m.response_type = reflect[R].name()
        var ctx, df = _box_fn(handler^)
        self._register(
            method_mask.bits,
            pattern,
            ctx,
            _invoke_4[E1, E2, E3, E4, R, F],
            df,
            m,
            Optional[RouteSchemaFn](capture_route_schema_4[E1, E2, E3, E4, R]),
        )

    # --- HTTP Method Shorthands (GET/POST/PUT/DELETE/PATCH/OPTIONS/HEAD/ANY) ---
    def get[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def() raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route(MethodFilter.GET, pattern, handler^, meta)

    def get[
        E: Movable & Deinitable,
        //,
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, R, F](MethodFilter.GET, pattern, handler^, meta)

    def get[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, R, F](MethodFilter.GET, pattern, handler^, meta)

    def get[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, E3, R, F](MethodFilter.GET, pattern, handler^, meta)

    def get[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, E3, E4, R, F](
            MethodFilter.GET, pattern, handler^, meta
        )

    def get_ctx[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route_ctx[R, F](MethodFilter.GET, pattern, handler^, meta)

    def get_req[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(var Request) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route_request[R, F](MethodFilter.GET, pattern, handler^, meta)

    def post[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def() raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route(MethodFilter.POST, pattern, handler^, meta)

    def post[
        E: Movable & Deinitable,
        //,
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, R, F](MethodFilter.POST, pattern, handler^, meta)

    def post[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, R, F](MethodFilter.POST, pattern, handler^, meta)

    def post[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, E3, R, F](MethodFilter.POST, pattern, handler^, meta)

    def post[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, E3, E4, R, F](
            MethodFilter.POST, pattern, handler^, meta
        )

    def post_ctx[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route_ctx[R, F](MethodFilter.POST, pattern, handler^, meta)

    def post_req[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(var Request) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route_request[R, F](MethodFilter.POST, pattern, handler^, meta)

    def put[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def() raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route(MethodFilter.PUT, pattern, handler^, meta)

    def put[
        E: Movable & Deinitable,
        //,
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, R, F](MethodFilter.PUT, pattern, handler^, meta)

    def put[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, R, F](MethodFilter.PUT, pattern, handler^, meta)

    def put[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, E3, R, F](MethodFilter.PUT, pattern, handler^, meta)

    def put[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, E3, E4, R, F](
            MethodFilter.PUT, pattern, handler^, meta
        )

    def put_ctx[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route_ctx[R, F](MethodFilter.PUT, pattern, handler^, meta)

    def put_req[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(var Request) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route_request[R, F](MethodFilter.PUT, pattern, handler^, meta)

    def delete[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def() raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route(MethodFilter.DELETE, pattern, handler^, meta)

    def delete[
        E: Movable & Deinitable,
        //,
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, R, F](MethodFilter.DELETE, pattern, handler^, meta)

    def delete[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, R, F](MethodFilter.DELETE, pattern, handler^, meta)

    def delete[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, E3, R, F](
            MethodFilter.DELETE, pattern, handler^, meta
        )

    def delete[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, E3, E4, R, F](
            MethodFilter.DELETE, pattern, handler^, meta
        )

    def delete_ctx[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route_ctx[R, F](MethodFilter.DELETE, pattern, handler^, meta)

    def delete_req[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(var Request) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route_request[R, F](MethodFilter.DELETE, pattern, handler^, meta)

    def patch[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def() raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route(MethodFilter.PATCH, pattern, handler^, meta)

    def patch[
        E: Movable & Deinitable,
        //,
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, R, F](MethodFilter.PATCH, pattern, handler^, meta)

    def patch[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, R, F](MethodFilter.PATCH, pattern, handler^, meta)

    def patch[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, E3, R, F](
            MethodFilter.PATCH, pattern, handler^, meta
        )

    def patch[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, E3, E4, R, F](
            MethodFilter.PATCH, pattern, handler^, meta
        )

    def patch_ctx[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route_ctx[R, F](MethodFilter.PATCH, pattern, handler^, meta)

    def patch_req[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(var Request) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route_request[R, F](MethodFilter.PATCH, pattern, handler^, meta)

    def options[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def() raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route(MethodFilter.OPTIONS, pattern, handler^, meta)

    def options[
        E: Movable & Deinitable,
        //,
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, R, F](MethodFilter.OPTIONS, pattern, handler^, meta)

    def options[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, R, F](MethodFilter.OPTIONS, pattern, handler^, meta)

    def options[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, E3, R, F](
            MethodFilter.OPTIONS, pattern, handler^, meta
        )

    def options[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, E3, E4, R, F](
            MethodFilter.OPTIONS, pattern, handler^, meta
        )

    def options_ctx[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route_ctx[R, F](MethodFilter.OPTIONS, pattern, handler^, meta)

    def head[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def() raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route(MethodFilter.HEAD, pattern, handler^, meta)

    def head[
        E: Movable & Deinitable,
        //,
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, R, F](MethodFilter.HEAD, pattern, handler^, meta)

    def head[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, R, F](MethodFilter.HEAD, pattern, handler^, meta)

    def head[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, E3, R, F](MethodFilter.HEAD, pattern, handler^, meta)

    def head[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, E3, E4, R, F](
            MethodFilter.HEAD, pattern, handler^, meta
        )

    def head_ctx[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route_ctx[R, F](MethodFilter.HEAD, pattern, handler^, meta)

    def any[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route_ctx[R, F](MethodFilter.ANY, pattern, handler^, meta)

    def any[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def() raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route(MethodFilter.ANY, pattern, handler^, meta)

    def fallback[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises E -> R,
    ](mut self, var handler: F):
        var ctx, df = _box_fn(handler^)
        self._inner.owned_boxes.append(_OwnedHandlerBox(ctx, df))
        self._inner.fallback_handler = Optional(
            _HandlerEntry(ctx, _invoke_ctx[R, F], df)
        )

    def nest(mut self, prefix: StringSpan, var sub: Router) raises WebError:
        """Atomically mounts all routes of `sub` under `prefix` (preserving fallback, limits, state, and layers).
        """
        var pstr = String(prefix)
        var pb = pstr.as_bytes()
        if len(pb) == 0 or pb[0] != UInt8(ord("/")):
            raise WebError.simple(
                WebErrorCode.INVALID_ROUTE, "nest prefix must start with '/'"
            )
        if len(pb) > 1 and pb[len(pb) - 1] == UInt8(ord("/")):
            raise WebError.simple(
                WebErrorCode.INVALID_ROUTE,
                "nest prefix cannot end with '/'",
            )

        # Stage all route insertions on a shadow RadixTree first so conflicts leave `self` untouched.
        var base_h = len(self._inner.handlers)
        var tmp_tree = self._inner.tree.copy()
        var staged_records = List[RouteRecord](capacity=len(sub._inner.records))
        for i in range(len(sub._inner.records)):
            ref rec = sub._inner.records[i]
            var full_pat: String
            if pstr == "/":
                full_pat = rec.pattern
            elif rec.pattern == "/":
                full_pat = pstr
            else:
                full_pat = pstr + rec.pattern
            var segs, pnames = _parse_route_pattern(full_pat, is_static=False)
            tmp_tree.insert(rec.method_mask, segs, base_h + rec.id)
            var new_id = len(self._inner.records) + i
            staged_records.append(
                RouteRecord(
                    new_id,
                    rec.method_mask,
                    full_pat^,
                    rec.meta.copy(),
                    pnames^,
                    rec.schema_fn,
                )
            )

        # All validations passed — commit atomically.
        self._inner.tree = tmp_tree^
        var base_layer = len(self._inner.layer_specs)
        for i in range(len(sub._inner.layer_specs)):
            var sp = sub._inner.layer_specs[i].copy()
            if sp.inner_entry.layer_spec_idx >= 0:
                sp.inner_entry.layer_spec_idx += base_layer
            self._inner.layer_specs.append(sp^)

        for i in range(len(sub._inner.handlers)):
            var ent = sub._inner.handlers[i].copy()
            if ent.layer_spec_idx >= 0:
                ent.layer_spec_idx += base_layer
            self._inner.handlers.append(ent^)

        while len(sub._inner.owned_boxes) > 0:
            self._inner.owned_boxes.append(sub._inner.owned_boxes.pop())

        for i in range(len(staged_records)):
            self._inner.records.append(staged_records[i].copy())

        if not self._inner.fallback_handler:
            if case .some(ref sub_fb) = sub._inner.fallback_handler:
                var fb = sub_fb.copy()
                if fb.layer_spec_idx >= 0:
                    fb.layer_spec_idx += base_layer
                self._inner.fallback_handler = Optional(fb^)

        if not self._inner.limits_explicit and sub._inner.limits_explicit:
            self._inner.limits = sub._inner.limits
            self._inner.limits_explicit = True
        if not self._inner.metrics and sub._inner.metrics:
            self._inner.metrics = sub._inner.metrics.copy()

        while len(sub._inner.app_states) > 0:
            var st = sub._inner.app_states.pop()
            var exists = False
            for j in range(len(self._inner.app_states)):
                if (
                    self._inner.app_states[j].type_hash == st.type_hash
                    and self._inner.app_states[j].type_name == st.type_name
                ):
                    exists = True
                    break
            if not exists:
                self._inner.app_states.append(st^)

    def merge(mut self, var other: Router) raises WebError:
        """Atomically merges all routes, fallback, limits, state, and layers from `other` into `self`.
        """
        self.nest("/", other^)

    def into_inner(deinit self) -> _RouterInner:
        return self._inner^

    def into_service(deinit self, shard_id: Int = 0) -> RouterService:
        var lim = self._inner.limits.max_body_bytes
        var shared = ArcPointer(self._inner^)
        var shard = LocalRc(_ShardRuntime(shard_id, Optional(shared^)))
        var rt_ptr = shard.as_mut_ptr()
        rt_ptr[].init_layered_svcs(rt_ptr, shard_id)
        return RouterService(shard^, shard_id, lim)


# ===-----------------------------------------------------------------------===#
# App & AppMakeService (Multi-State Send AppState + Sound !Send ShardState)
# ===-----------------------------------------------------------------------===#


comptime _ShardStateInitFn = def(
    MutOpaquePointer[MutUnsafeUntrackedOrigin], Int
) thin raises -> Tuple[
    MutOpaquePointer[MutUnsafeUntrackedOrigin],
    UInt64,
    StaticString,
    def(MutOpaquePointer[MutUnsafeUntrackedOrigin]) thin -> None,
]


def _drop_boxed_any[
    T: Movable & Deinitable
](raw: MutOpaquePointer[MutUnsafeUntrackedOrigin]):
    var p = raw.unsafe_bitcast[T]()
    _ = p.unsafe_take_pointee()
    dealloc(Allocation[T](unsafe_owned_ptr=p, layout=Layout[T].single()))


comptime _OpaqueDropFn = def(
    MutOpaquePointer[MutUnsafeUntrackedOrigin]
) thin -> None


struct _ShardFactoryEntry(Copyable, Deinitable, Movable, Send, Sync):
    var type_hash: UInt64
    var type_name: StaticString
    var ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin]
    var init_fn: _ShardStateInitFn
    var box_holder: ArcPointer[_OwnedHandlerBox]

    def __init__(
        out self,
        type_hash: UInt64,
        type_name: StaticString,
        ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin],
        init_fn: _ShardStateInitFn,
        var box_holder: ArcPointer[_OwnedHandlerBox],
    ):
        self.type_hash = type_hash
        self.type_name = type_name
        self.ctx = ctx
        self.init_fn = init_fn
        self.box_holder = box_holder^

    def __init__(out self, *, copy: Self):
        self.type_hash = copy.type_hash
        self.type_name = copy.type_name
        self.ctx = copy.ctx
        self.init_fn = copy.init_fn
        self.box_holder = copy.box_holder


struct AppMakeService(Copyable, Deinitable, MakeService, Movable, Send, Sync):
    """`MakeService & Sync` factory initializing per-shard `ResponseScratchPool`, layers, and `!Send` `ShardState`.
    """

    comptime Svc = RouterService

    var _shared: ArcPointer[_RouterInner]
    var _shard_factories: List[_ShardFactoryEntry]

    @doc_hidden
    def __init__(
        out self,
        var shared: ArcPointer[_RouterInner],
        var shard_factories: List[_ShardFactoryEntry],
    ):
        self._shared = shared^
        self._shard_factories = shard_factories^

    def __init__(out self, *, copy: Self):
        self._shared = copy._shared
        self._shard_factories = copy._shard_factories.copy()

    def make_service(mut self, shard_idx: Int) raises -> RouterService:
        var lim = self._shared[].limits.max_body_bytes
        var rt = _ShardRuntime(shard_idx, Optional(self._shared))
        for i in range(len(self._shard_factories)):
            ref ent = self._shard_factories[i]
            var res = ent.init_fn(ent.ctx, shard_idx)
            rt.insert_shard_state(
                _ShardStateSlot(res[0], res[1], res[2], res[3])
            )
        var shard_rc = LocalRc(rt^)
        var rt_ptr = shard_rc.as_mut_ptr()
        rt_ptr[].init_layered_svcs(rt_ptr, shard_idx)
        return RouterService(shard_rc^, shard_idx, lim)


def _init_shard_state_thin_nr[
    S: Movable & Deinitable,
](
    factory_ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin], shard_idx: Int
) raises -> Tuple[
    MutOpaquePointer[MutUnsafeUntrackedOrigin],
    UInt64,
    StaticString,
    def(MutOpaquePointer[MutUnsafeUntrackedOrigin]) thin -> None,
]:
    var f_ptr = factory_ctx.unsafe_bitcast[def(Int) thin -> S]()
    var st = f_ptr[](shard_idx)
    var a = alloc(Layout[S].single())
    var sp = a^.unsafe_leak()
    sp.unsafe_write(st^)
    comptime name: StaticString = reflect[S].name()
    comptime h: UInt64 = _type_fnv1a_64(name)
    return (sp.unsafe_bitcast[NoneType](), h, name, _drop_boxed_any[S])


def _init_shard_state_thin_raises[
    S: Movable & Deinitable,
](
    factory_ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin], shard_idx: Int
) raises -> Tuple[
    MutOpaquePointer[MutUnsafeUntrackedOrigin],
    UInt64,
    StaticString,
    def(MutOpaquePointer[MutUnsafeUntrackedOrigin]) thin -> None,
]:
    var f_ptr = factory_ctx.unsafe_bitcast[def(Int) thin raises -> S]()
    var st = f_ptr[](shard_idx)
    var a = alloc(Layout[S].single())
    var sp = a^.unsafe_leak()
    sp.unsafe_write(st^)
    comptime name: StaticString = reflect[S].name()
    comptime h: UInt64 = _type_fnv1a_64(name)
    return (sp.unsafe_bitcast[NoneType](), h, name, _drop_boxed_any[S])


def _init_shard_state_thunk[
    S: Movable & Deinitable,
    F: (def(Int) raises -> S) & Send & Sync,
](
    factory_ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin], shard_idx: Int
) raises -> Tuple[
    MutOpaquePointer[MutUnsafeUntrackedOrigin],
    UInt64,
    StaticString,
    def(MutOpaquePointer[MutUnsafeUntrackedOrigin]) thin -> None,
]:
    var f_ptr = factory_ctx.unsafe_bitcast[F]()
    var st = f_ptr[](shard_idx)
    var a = alloc(Layout[S].single())
    var sp = a^.unsafe_leak()
    sp.unsafe_write(st^)
    comptime name: StaticString = reflect[S].name()
    comptime h: UInt64 = _type_fnv1a_64(name)
    return (sp.unsafe_bitcast[NoneType](), h, name, _drop_boxed_any[S])


struct _SeededShardFactory[
    S: Movable & Deinitable,
    C: Copyable & Deinitable & Send & Sync,
](Deinitable, Movable, Send, Sync):
    var seed: Self.C
    var factory: def(Self.C, Int) thin raises -> Self.S

    def __init__(
        out self,
        var seed: Self.C,
        factory: def(Self.C, Int) thin raises -> Self.S,
    ):
        self.seed = seed^
        self.factory = factory


def _init_shard_state_seeded[
    S: Movable & Deinitable,
    C: Copyable & Deinitable & Send & Sync,
](
    factory_ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin], shard_idx: Int
) raises -> Tuple[
    MutOpaquePointer[MutUnsafeUntrackedOrigin],
    UInt64,
    StaticString,
    def(MutOpaquePointer[MutUnsafeUntrackedOrigin]) thin -> None,
]:
    var box_ptr = factory_ctx.unsafe_bitcast[_SeededShardFactory[S, C]]()
    var st = box_ptr[].factory(box_ptr[].seed.copy(), shard_idx)
    var a = alloc(Layout[S].single())
    var sp = a^.unsafe_leak()
    sp.unsafe_write(st^)
    comptime name: StaticString = reflect[S].name()
    comptime h: UInt64 = _type_fnv1a_64(name)
    return (sp.unsafe_bitcast[NoneType](), h, name, _drop_boxed_any[S])


struct _SeededShardFactoryNoRaise[
    S: Movable & Deinitable,
    C: Copyable & Deinitable & Send & Sync,
](Deinitable, Movable, Send, Sync):
    var seed: Self.C
    var factory: def(Self.C, Int) thin -> Self.S

    def __init__(
        out self,
        var seed: Self.C,
        factory: def(Self.C, Int) thin -> Self.S,
    ):
        self.seed = seed^
        self.factory = factory


def _init_shard_state_seeded_noraise[
    S: Movable & Deinitable,
    C: Copyable & Deinitable & Send & Sync,
](
    factory_ctx: MutOpaquePointer[MutUnsafeUntrackedOrigin], shard_idx: Int
) raises -> Tuple[
    MutOpaquePointer[MutUnsafeUntrackedOrigin],
    UInt64,
    StaticString,
    def(MutOpaquePointer[MutUnsafeUntrackedOrigin]) thin -> None,
]:
    var box_ptr = factory_ctx.unsafe_bitcast[_SeededShardFactoryNoRaise[S, C]]()
    var st = box_ptr[].factory(box_ptr[].seed.copy(), shard_idx)
    var a = alloc(Layout[S].single())
    var sp = a^.unsafe_leak()
    sp.unsafe_write(st^)
    comptime name: StaticString = reflect[S].name()
    comptime h: UInt64 = _type_fnv1a_64(name)
    return (sp.unsafe_bitcast[NoneType](), h, name, _drop_boxed_any[S])


struct App(Defaultable, Deinitable, Movable):
    """Top-level `perno-web` application builder owning `Router`, multi-state `AppState`, and `ShardState` factories.
    """

    var router: Router
    var _shard_factories: List[_ShardFactoryEntry]

    def __init__(out self):
        self.router = Router()
        self._shard_factories = List[_ShardFactoryEntry]()

    def __init__(out self, var router: Router):
        self.router = router^
        self._shard_factories = List[_ShardFactoryEntry]()

    def with_limits(mut self, limits: WebLimitsConfig):
        self.router.with_limits(limits)

    def with_state[S: Copyable & Deinitable & Send](mut self, var state: S):
        """Registers shared `Send` application state (supports multiple distinct types `S`).
        """
        self.router.with_state(state^)

    def _upsert_shard_factory(mut self, var entry: _ShardFactoryEntry):
        for i in range(len(self._shard_factories)):
            if (
                self._shard_factories[i].type_hash == entry.type_hash
                and self._shard_factories[i].type_name == entry.type_name
            ):
                self._shard_factories[i] = entry^
                return
        self._shard_factories.append(entry^)

    def with_shard_state[
        S: Movable & Deinitable,
    ](mut self, factory: def(Int) thin -> S):
        """Registers a zero-capture (`thin`, `Send & Sync`) per-shard `!Send` state factory.
        """
        var ctx, df = _box_fn(factory)
        comptime name: StaticString = reflect[S].name()
        comptime h: UInt64 = _type_fnv1a_64(name)
        self._upsert_shard_factory(
            _ShardFactoryEntry(
                h,
                name,
                ctx,
                _init_shard_state_thin_nr[S],
                ArcPointer(_OwnedHandlerBox(ctx, df)),
            )
        )

    def with_shard_state[
        S: Movable & Deinitable,
    ](mut self, factory: def(Int) thin raises -> S):
        """Registers a raising zero-capture (`thin`, `Send & Sync`) per-shard `!Send` state factory.
        """
        var ctx, df = _box_fn(factory)
        comptime name: StaticString = reflect[S].name()
        comptime h: UInt64 = _type_fnv1a_64(name)
        self._upsert_shard_factory(
            _ShardFactoryEntry(
                h,
                name,
                ctx,
                _init_shard_state_thin_raises[S],
                ArcPointer(_OwnedHandlerBox(ctx, df)),
            )
        )

    def with_shard_state[
        S: Movable & Deinitable,
        F: (def(Int) raises -> S) & Send & Sync,
    ](mut self, var factory: F):
        """Registers a `Send & Sync` per-shard `!Send` state factory."""
        var ctx, df = _box_fn(factory^)
        comptime name: StaticString = reflect[S].name()
        comptime h: UInt64 = _type_fnv1a_64(name)
        self._upsert_shard_factory(
            _ShardFactoryEntry(
                h,
                name,
                ctx,
                _init_shard_state_thunk[S, F],
                ArcPointer(_OwnedHandlerBox(ctx, df)),
            )
        )

    def with_shard_state_with[
        S: Movable & Deinitable,
        C: Copyable & Deinitable & Send & Sync,
    ](mut self, var seed: C, factory: def(C, Int) thin -> S):
        """Registers a non-raising per-shard `!Send` state factory initialized from a `Send & Sync` seed.
        """
        var seeded = _SeededShardFactoryNoRaise[S, C](seed^, factory)
        var ctx, df = _box_fn(seeded^)
        comptime name: StaticString = reflect[S].name()
        comptime h: UInt64 = _type_fnv1a_64(name)
        self._upsert_shard_factory(
            _ShardFactoryEntry(
                h,
                name,
                ctx,
                _init_shard_state_seeded_noraise[S, C],
                ArcPointer(_OwnedHandlerBox(ctx, df)),
            )
        )

    def with_shard_state_with[
        S: Movable & Deinitable,
        C: Copyable & Deinitable & Send & Sync,
    ](mut self, var seed: C, factory: def(C, Int) thin raises -> S):
        """Registers a per-shard `!Send` state factory initialized from a `Send & Sync` seed.
        """
        var seeded = _SeededShardFactory[S, C](seed^, factory)
        var ctx, df = _box_fn(seeded^)
        comptime name: StaticString = reflect[S].name()
        comptime h: UInt64 = _type_fnv1a_64(name)
        self._upsert_shard_factory(
            _ShardFactoryEntry(
                h,
                name,
                ctx,
                _init_shard_state_seeded[S, C],
                ArcPointer(_OwnedHandlerBox(ctx, df)),
            )
        )

    def layer[
        L: Layer & Copyable & Deinitable & Send
    ](mut self, var layer_val: L):
        """Applies middleware `layer_val` to all routes currently registered on this `App`.
        """
        self.router.layer(layer_val^)

    def route_records(ref self) -> ref[self] List[RouteRecord]:
        return self.router.route_records()

    def with_metrics(mut self, metrics: MetricsRegistry):
        """Attaches an all-shard `MetricsRegistry` to record route stats automatically.
        """
        self.router.with_metrics(metrics)

    # --- Delegated generic route helpers on `App` ---
    def route_request[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(var Request) raises E -> R,
    ](
        mut self,
        method_mask: MethodFilter,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.route_request[R, F](method_mask, pattern, handler^, meta)

    def route_ctx[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises E -> R,
    ](
        mut self,
        method_mask: MethodFilter,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.route_ctx[R, F](method_mask, pattern, handler^, meta)

    def route[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def() raises E -> R,
    ](
        mut self,
        method_mask: MethodFilter,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.route(method_mask, pattern, handler^, meta)

    def route[
        E: Movable & Deinitable,
        //,
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises E -> R,
    ](
        mut self,
        method_mask: MethodFilter,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.route[E1, R, F](method_mask, pattern, handler^, meta)

    def route[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises E -> R,
    ](
        mut self,
        method_mask: MethodFilter,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.route[E1, E2, R, F](method_mask, pattern, handler^, meta)

    def route[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises E -> R,
    ](
        mut self,
        method_mask: MethodFilter,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.route[E1, E2, E3, R, F](
            method_mask, pattern, handler^, meta
        )

    def route[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises E -> R,
    ](
        mut self,
        method_mask: MethodFilter,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.route[E1, E2, E3, E4, R, F](
            method_mask, pattern, handler^, meta
        )

    # --- Delegated HTTP method shorthands on `App` (full parity with `Router`) ---
    def get[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def() raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.get(pattern, handler^, meta)

    def get[
        E: Movable & Deinitable,
        //,
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.get[E1, R, F](pattern, handler^, meta)

    def get[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.get[E1, E2, R, F](pattern, handler^, meta)

    def get[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.get[E1, E2, E3, R, F](pattern, handler^, meta)

    def get[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.get[E1, E2, E3, E4, R, F](pattern, handler^, meta)

    def get_ctx[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.get_ctx[R, F](pattern, handler^, meta)

    def get_req[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(var Request) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.get_req[R, F](pattern, handler^, meta)

    def post[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def() raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.post(pattern, handler^, meta)

    def post[
        E: Movable & Deinitable,
        //,
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.post[E1, R, F](pattern, handler^, meta)

    def post[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.post[E1, E2, R, F](pattern, handler^, meta)

    def post[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.post[E1, E2, E3, R, F](pattern, handler^, meta)

    def post[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.post[E1, E2, E3, E4, R, F](pattern, handler^, meta)

    def post_ctx[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.post_ctx[R, F](pattern, handler^, meta)

    def post_req[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(var Request) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.post_req[R, F](pattern, handler^, meta)

    def put[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def() raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.put(pattern, handler^, meta)

    def put[
        E: Movable & Deinitable,
        //,
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.put[E1, R, F](pattern, handler^, meta)

    def put[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.put[E1, E2, R, F](pattern, handler^, meta)

    def put[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.put[E1, E2, E3, R, F](pattern, handler^, meta)

    def put[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.put[E1, E2, E3, E4, R, F](pattern, handler^, meta)

    def put_ctx[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.put_ctx[R, F](pattern, handler^, meta)

    def put_req[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(var Request) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.put_req[R, F](pattern, handler^, meta)

    def delete[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def() raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.delete(pattern, handler^, meta)

    def delete[
        E: Movable & Deinitable,
        //,
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.delete[E1, R, F](pattern, handler^, meta)

    def delete[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.delete[E1, E2, R, F](pattern, handler^, meta)

    def delete[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.delete[E1, E2, E3, R, F](pattern, handler^, meta)

    def delete[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.delete[E1, E2, E3, E4, R, F](pattern, handler^, meta)

    def delete_ctx[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.delete_ctx[R, F](pattern, handler^, meta)

    def delete_req[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(var Request) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.delete_req[R, F](pattern, handler^, meta)

    def patch[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def() raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.patch(pattern, handler^, meta)

    def patch[
        E: Movable & Deinitable,
        //,
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.patch[E1, R, F](pattern, handler^, meta)

    def patch[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.patch[E1, E2, R, F](pattern, handler^, meta)

    def patch[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.patch[E1, E2, E3, R, F](pattern, handler^, meta)

    def patch[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.patch[E1, E2, E3, E4, R, F](pattern, handler^, meta)

    def patch_ctx[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.patch_ctx[R, F](pattern, handler^, meta)

    def patch_req[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(var Request) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.patch_req[R, F](pattern, handler^, meta)

    def options[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def() raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.options(pattern, handler^, meta)

    def options[
        E: Movable & Deinitable,
        //,
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.options[E1, R, F](pattern, handler^, meta)

    def options[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.options[E1, E2, R, F](pattern, handler^, meta)

    def options[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.options[E1, E2, E3, R, F](pattern, handler^, meta)

    def options[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.options[E1, E2, E3, E4, R, F](pattern, handler^, meta)

    def options_ctx[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.options_ctx[R, F](pattern, handler^, meta)

    def head[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def() raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.head(pattern, handler^, meta)

    def head[
        E: Movable & Deinitable,
        //,
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.head[E1, R, F](pattern, handler^, meta)

    def head[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.head[E1, E2, R, F](pattern, handler^, meta)

    def head[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.head[E1, E2, E3, R, F](pattern, handler^, meta)

    def head[
        E: Movable & Deinitable,
        //,
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.head[E1, E2, E3, E4, R, F](pattern, handler^, meta)

    def head_ctx[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.head_ctx[R, F](pattern, handler^, meta)

    def any[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.any[R, F](pattern, handler^, meta)

    def any[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def() raises E -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.any(pattern, handler^, meta)

    def nest(mut self, prefix: StringSpan, var sub: Router) raises WebError:
        self.router.nest(prefix, sub^)

    def merge(mut self, var other: Router) raises WebError:
        self.router.merge(other^)

    def fallback[
        E: Movable & Deinitable,
        //,
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises E -> R,
    ](mut self, var handler: F):
        self.router.fallback[R, F](handler^)

    def into_make_service(deinit self) -> AppMakeService:
        var shared = ArcPointer(self.router^.into_inner())
        return AppMakeService(shared^, self._shard_factories^)

    def into_service(deinit self, shard_id: Int = 0) raises -> RouterService:
        var mk = self^.into_make_service()
        return mk.make_service(shard_id)
