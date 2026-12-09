"""Radix-tree HTTP router, `MethodFilter`, `RouteMeta`, `WebContext`, `RouterService`, and `App`."""

from std.builtin.rebind import downcast, rebind_var
from std.builtin.tuple import __TupleLike
from std.builtin.variadics import TypeList
from std.collections import Array, List, Span
from std.memory import (
    Allocation,
    ArcPointer,
    Layout,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
    forget_deinit,
)
from std.reflection import reflect

from perno.bytes import Bytes, BytesMut
from perno.core.stop import StopToken
from perno.core.traits import Send, Sync
from perno.io.traits import Io
from perno.service import Service
from perno_http.body import Body
from perno_http.connection_info import ArcConnectionInfo
from perno_http.error import HttpError
from perno_http.headers import HeaderId, HeaderMap
from perno_http.method import Method
from perno_http.request import Request
from perno_http.response import Response
from perno_http.service import MakeService
from perno_http.status import StatusCode
from perno_http.uri import Uri
from perno_web.error import IntoResponse, Rejection, WebError, WebErrorCode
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
    Text,
    WebIo,
    _type_fnv1a_64,
)
from perno_web.json import Json
from perno_web.response import (
    BodyLimitAware,
    PooledIntoResponse,
    WebLimitsConfig,
    to_http_response,
    to_http_response_pooled,
)
from perno_web.scratch import LocalRc, ResponseScratchPool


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


@fieldwise_init
struct RouteRecord(Copyable, Deinitable, Movable, Send):
    """Registered route catalog entry for runtime inspection and v0.2 OpenAPI.
    """

    var id: Int
    var method_mask: UInt16
    var pattern: String
    var meta: RouteMeta
    var param_names: List[String]

    def __init__(out self, *, copy: Self):
        self.id = copy.id
        self.method_mask = copy.method_mask
        self.pattern = copy.pattern
        self.meta = copy.meta.copy()
        self.param_names = copy.param_names.copy()


# ===-----------------------------------------------------------------------===#
# WebContext[I: Io = WebIo]
# ===-----------------------------------------------------------------------===#


struct WebContext[I: Io = WebIo](Deinitable, Movable):
    """Ergonomic request context combining `I: Io`, `RequestParts`, `Body`, and pooled response helpers.
    """

    var _io: MutPointer[Self.I, MutUntrackedOrigin]
    var parts: RequestParts
    var _body: Body
    var _body_consumed: Bool
    var stop_token: StopToken

    @doc_hidden
    @inline(.always)
    def __init__(
        out self,
        io: MutPointer[Self.I, MutUntrackedOrigin],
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
    ) -> Optional[MutPointer[ResponseScratchPool, MutUntrackedOrigin]]:
        return self.parts._scratch

    @inline(.always)
    def stream_tracker(
        self,
    ) -> Optional[MutPointer[ShardStreamTracker, MutUntrackedOrigin]]:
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


struct _RadixNode(Copyable, Defaultable, Deinitable, Movable, Send):
    var kind: UInt8  # 0=root/static, 1=param, 2=wildcard
    var segment: String
    var param_name: StaticString
    var param_pinned: Bytes
    var static_children: List[Int]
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
        self.static_children = List[Int]()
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
        self.static_children = List[Int]()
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
                var found = -1
                for c in range(len(self._nodes[cur].static_children)):
                    var cid = self._nodes[cur].static_children[c]
                    if self._nodes[cid].segment == seg.text:
                        found = cid
                        break
                if found < 0:
                    var new_id = len(self._nodes)
                    self._nodes.append(_RadixNode(0, seg.text, "", Bytes()))
                    self._nodes[cur].static_children.append(new_id)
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

        # 1. Exact static child (highest priority)
        ref sc = self._nodes[node_idx].static_children
        for i in range(len(sc)):
            var cid = sc[i]
            if self._nodes[cid].segment.as_bytes() == seg_sp:
                var res = self._match_node(cid, path_sp, next_pos, out_params)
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
    MutOpaquePointer[MutUntrackedOrigin],
    mut WebIo,
    var RequestParts,
    var Body,
    StopToken,
) thin -> Response

comptime _HandlerDropFn = def(MutOpaquePointer[MutUntrackedOrigin]) thin -> None


struct _HandlerEntry(Copyable, Deinitable, Movable, Send):
    var ctx: MutOpaquePointer[MutUntrackedOrigin]
    var invoke_fn: _HandlerInvokeFn
    var drop_fn: _HandlerDropFn
    var refcount_box: ArcPointer[Int]

    def __init__(
        out self,
        ctx: MutOpaquePointer[MutUntrackedOrigin],
        invoke_fn: _HandlerInvokeFn,
        drop_fn: _HandlerDropFn,
    ):
        self.ctx = ctx
        self.invoke_fn = invoke_fn
        self.drop_fn = drop_fn
        self.refcount_box = ArcPointer(1)

    def __init__(out self, *, copy: Self):
        self.ctx = copy.ctx
        self.invoke_fn = copy.invoke_fn
        self.drop_fn = copy.drop_fn
        self.refcount_box = copy.refcount_box


struct _BoxedHandler[F: Movable & Deinitable](Deinitable, Movable):
    var func: Self.F
    var drop_fn: _HandlerDropFn

    def __init__(out self, var f: Self.F, drop_fn: _HandlerDropFn):
        self.func = f^
        self.drop_fn = drop_fn


# Track handler boxes in _RouterInner so they are freed exactly once on router drop.
struct _OwnedHandlerBox(Deinitable, Movable, Send):
    var ctx: MutOpaquePointer[MutUntrackedOrigin]
    var drop_fn: _HandlerDropFn

    def __init__(
        out self,
        ctx: MutOpaquePointer[MutUntrackedOrigin],
        drop_fn: _HandlerDropFn,
    ):
        self.ctx = ctx
        self.drop_fn = drop_fn

    def __deinit__(deinit self):
        self.drop_fn(self.ctx)


def _drop_boxed_fn[F: Movable](raw: MutOpaquePointer[MutUntrackedOrigin]):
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
](var f: F) -> Tuple[MutOpaquePointer[MutUntrackedOrigin], _HandlerDropFn]:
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
    return code.slug()


def _find_delim(sp: Span[UInt8, _], start: Int, end: Int) -> Int:
    for i in range(start, end):
        if sp[i] == UInt8(ord(",")) or sp[i] == UInt8(ord(")")):
            return i
    return -1


def _error_to_response(var err: Error) -> Response:
    var s = String(err)
    _ = err^
    var sp = s.as_bytes()
    var n = len(sp)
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
                        var code = code_opt.value()
                        return Rejection(
                            status=st_opt.value(),
                            code=code,
                            message=_default_message_for_code(code),
                        ).into_response()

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
                        var code = code_opt.value()
                        return Rejection(
                            status=st_opt.value(),
                            code=code,
                            message=_default_message_for_code(code),
                        ).into_response()

    return Rejection.internal("handler failed").into_response()


def _invoke_req[
    R: Movable & Deinitable,
    F: def(var Request) raises -> R,
](
    ctx: MutOpaquePointer[MutUntrackedOrigin],
    mut io: WebIo,
    var parts: RequestParts,
    var body: Body,
    tok: StopToken,
) -> Response:
    _ = io
    _ = tok
    var f_ptr = ctx.unsafe_bitcast[F]()
    var scratch = parts._scratch
    var req = parts^.into_request(body^)
    var tmp_parts = RequestParts()
    tmp_parts._scratch = scratch
    try:
        var res = f_ptr[](req^)
        return _dispatch_return(res^, tmp_parts)
    except err:
        return _error_to_response(err^)


def _invoke_ctx[
    R: Movable & Deinitable,
    F: def(mut WebContext[WebIo]) raises -> R,
](
    ctx: MutOpaquePointer[MutUntrackedOrigin],
    mut io: WebIo,
    var parts: RequestParts,
    var body: Body,
    tok: StopToken,
) -> Response:
    var f_ptr = ctx.unsafe_bitcast[F]()
    var wctx = WebContext[WebIo](
        Pointer(to=io).unsafe_origin_cast[MutUntrackedOrigin](),
        parts^,
        body^,
        tok,
    )
    try:
        var res = f_ptr[](wctx)
        return _dispatch_return(res^, wctx.parts)
    except err:
        return _error_to_response(err^)


def _invoke_0[
    R: Movable & Deinitable,
    F: def() raises -> R,
](
    ctx: MutOpaquePointer[MutUntrackedOrigin],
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
        return _error_to_response(err^)


def _invoke_1[
    E1: FromRequest,
    R: Movable & Deinitable,
    F: def(var E1) raises -> R,
](
    ctx: MutOpaquePointer[MutUntrackedOrigin],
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
        return _error_to_response(err^)


def _invoke_2[
    E1: FromRequestParts,
    E2: FromRequest,
    R: Movable & Deinitable,
    F: def(var E1, var E2) raises -> R,
](
    ctx: MutOpaquePointer[MutUntrackedOrigin],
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
        return _error_to_response(err^)


def _invoke_3[
    E1: FromRequestParts,
    E2: FromRequestParts,
    E3: FromRequest,
    R: Movable & Deinitable,
    F: def(var E1, var E2, var E3) raises -> R,
](
    ctx: MutOpaquePointer[MutUntrackedOrigin],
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
        return _error_to_response(err^)


def _invoke_4[
    E1: FromRequestParts,
    E2: FromRequestParts,
    E3: FromRequestParts,
    E4: FromRequest,
    R: Movable & Deinitable,
    F: def(var E1, var E2, var E3, var E4) raises -> R,
](
    ctx: MutOpaquePointer[MutUntrackedOrigin],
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
        return _error_to_response(err^)


# ===-----------------------------------------------------------------------===#
# Router & RouterInner
# ===-----------------------------------------------------------------------===#


struct _RouterInner(Defaultable, Deinitable, Movable, Send):
    var tree: RadixTree
    var records: List[RouteRecord]
    var handlers: List[_HandlerEntry]
    var owned_boxes: List[_OwnedHandlerBox]
    var fallback_handler: Optional[_HandlerEntry]
    var limits: WebLimitsConfig
    var limits_explicit: Bool
    var app_state_ptr: MutOpaquePointer[MutUntrackedOrigin]
    var app_state_hash: UInt64
    var app_state_name: StaticString
    var app_state_drop: Optional[
        def(MutOpaquePointer[MutUntrackedOrigin]) thin -> None
    ]

    def __init__(out self):
        self.tree = RadixTree()
        self.records = List[RouteRecord]()
        self.handlers = List[_HandlerEntry]()
        self.owned_boxes = List[_OwnedHandlerBox]()
        self.fallback_handler = None
        self.limits = WebLimitsConfig()
        self.limits_explicit = False
        self.app_state_ptr = MutOpaquePointer[
            MutUntrackedOrigin
        ].unsafe_dangling()
        self.app_state_hash = 0
        self.app_state_name = ""
        self.app_state_drop = None

    def __deinit__(deinit self):
        if case .some(df) = self.app_state_drop:
            df(self.app_state_ptr)


struct _ShardRuntime(Defaultable, Deinitable, Movable):
    var scratch: ResponseScratchPool
    var stream_tracker: Optional[
        MutPointer[ShardStreamTracker, MutUntrackedOrigin]
    ]
    var shard_state_ptr: MutOpaquePointer[MutUntrackedOrigin]
    var shard_state_hash: UInt64
    var shard_state_name: StaticString
    var shard_state_drop: Optional[
        def(MutOpaquePointer[MutUntrackedOrigin]) thin -> None
    ]

    def __init__(out self):
        self = Self(0)

    def __init__(out self, shard_id: Int):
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
        self.shard_state_ptr = MutOpaquePointer[
            MutUntrackedOrigin
        ].unsafe_dangling()
        self.shard_state_hash = 0
        self.shard_state_name = ""
        self.shard_state_drop = None

    def __init__(out self, *, deinit move: Self):
        self.scratch = move.scratch^
        self.stream_tracker = move.stream_tracker
        self.shard_state_ptr = move.shard_state_ptr
        self.shard_state_hash = move.shard_state_hash
        self.shard_state_name = move.shard_state_name
        self.shard_state_drop = move.shard_state_drop

    def __deinit__(deinit self):
        if case .some(tp) = self.stream_tracker:
            tp.unsafe_deinit_pointee()
            dealloc(
                Allocation[ShardStreamTracker](
                    unsafe_owned_ptr=tp,
                    layout=Layout[ShardStreamTracker].single(),
                )
            )
        if case .some(df) = self.shard_state_drop:
            df(self.shard_state_ptr)


struct RouterService(BodyLimitAware, Copyable, Deinitable, Movable, Service):
    """Compact (`<= 256` B), `Copyable` per-shard HTTP `Service` executing `RadixTree` routing.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _shared: ArcPointer[_RouterInner]
    var _shard: LocalRc[_ShardRuntime]
    var _shard_id: Int
    var _body_limit: Int

    @doc_hidden
    def __init__(
        out self,
        var shared: ArcPointer[_RouterInner],
        var shard: LocalRc[_ShardRuntime],
        shard_id: Int,
        body_limit: Int,
    ):
        self._shared = shared^
        self._shard = shard^
        self._shard_id = shard_id
        self._body_limit = body_limit

    def __init__(out self, *, copy: Self):
        self._shared = copy._shared
        self._shard = copy._shard.copy()
        self._shard_id = copy._shard_id
        self._body_limit = copy._body_limit

    @inline(.always)
    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        return self._call_impl(
            io, req^, tok, self._body_limit, self._shared[].limits_explicit
        )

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
        var path_bytes = req.uri.path()
        var params = PathParams()
        var m = self._shared[].tree.match_path(
            path_bytes.as_span(), req.method, params
        )
        _ = path_bytes^

        if m.kind == RouteMatch.KIND_METHOD_NOT_ALLOWED:
            req.take_body().abort()
            return Rejection.method_not_allowed(
                m^.take_allow_header()
            ).into_response()

        if m.kind == RouteMatch.KIND_NOT_FOUND:
            if case .some(ref fb) = self._shared[].fallback_handler:
                var parts, body = RequestParts.from_request(
                    req^,
                    params^,
                    eff_limit,
                    body_limit_explicit,
                    self._shard_id,
                    tok,
                )
                var rt_ptr = self._shard.as_mut_ptr()
                parts._app_state = self._shared[].app_state_ptr
                parts._app_state_hash = self._shared[].app_state_hash
                parts._app_state_name = self._shared[].app_state_name
                parts._shard_state = rt_ptr[].shard_state_ptr
                parts._shard_state_hash = rt_ptr[].shard_state_hash
                parts._shard_state_name = rt_ptr[].shard_state_name
                parts._scratch = Optional(
                    Pointer(to=rt_ptr[].scratch).unsafe_origin_cast[
                        MutUntrackedOrigin
                    ]()
                )
                parts._stream_tracker = rt_ptr[].stream_tracker
                var wio = WebIo.from_io(io)
                return fb.invoke_fn(fb.ctx, wio, parts^, body^, tok)
            req.take_body().abort()
            return Rejection.not_found().into_response()

        ref entry = self._shared[].handlers[m.handler_idx]
        var parts, body = RequestParts.from_request(
            req^,
            params^,
            eff_limit,
            body_limit_explicit,
            self._shard_id,
            tok,
        )
        var rt_ptr = self._shard.as_mut_ptr()
        parts._app_state = self._shared[].app_state_ptr
        parts._app_state_hash = self._shared[].app_state_hash
        parts._app_state_name = self._shared[].app_state_name
        parts._shard_state = rt_ptr[].shard_state_ptr
        parts._shard_state_hash = rt_ptr[].shard_state_hash
        parts._shard_state_name = rt_ptr[].shard_state_name
        parts._scratch = Optional(
            Pointer(to=rt_ptr[].scratch).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
        )
        parts._stream_tracker = rt_ptr[].stream_tracker
        var wio = WebIo.from_io(io)
        var resp = entry.invoke_fn(entry.ctx, wio, parts^, body^, tok)
        if m.effective_head:
            resp.body = Body.empty()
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
        ctx: MutOpaquePointer[MutUntrackedOrigin],
        invoke_fn: _HandlerInvokeFn,
        drop_fn: _HandlerDropFn,
        meta: RouteMeta,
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
            )
        )

    def _register_dynamic(
        mut self,
        method_mask: UInt16,
        pattern: StringSpan,
        ctx: MutOpaquePointer[MutUntrackedOrigin],
        invoke_fn: _HandlerInvokeFn,
        drop_fn: _HandlerDropFn,
        meta: RouteMeta,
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
            )
        )

    def route_records(ref self) -> ref[self] List[RouteRecord]:
        """Returns the registered route table for inspection or v0.2 OpenAPI."""
        return self._inner.records

    # --- Raw `Request` escape hatch ---
    def route_request[
        R: Movable & Deinitable,
        F: def(var Request) raises -> R,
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
        self._register(method_mask.bits, pattern, ctx, _invoke_req[R, F], df, m)

    # --- `WebContext[WebIo]` handler ---
    def route_ctx[
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises -> R,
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
        self._register(method_mask.bits, pattern, ctx, _invoke_ctx[R, F], df, m)

    # --- 0..4 Typed Extractor Handlers ---
    def route[
        R: Movable & Deinitable,
        F: def() raises -> R,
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
        self._register(method_mask.bits, pattern, ctx, _invoke_0[R, F], df, m)

    def route[
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises -> R,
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
            method_mask.bits, pattern, ctx, _invoke_1[E1, R, F], df, m
        )

    def route[
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises -> R,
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
            method_mask.bits, pattern, ctx, _invoke_2[E1, E2, R, F], df, m
        )

    def route[
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises -> R,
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
            method_mask.bits, pattern, ctx, _invoke_3[E1, E2, E3, R, F], df, m
        )

    def route[
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises -> R,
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
        )

    # --- HTTP Method Shorthands (GET/POST/PUT/DELETE/PATCH/OPTIONS/HEAD/ANY) ---
    def get[
        R: Movable & Deinitable,
        F: def() raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route(MethodFilter.GET, pattern, handler^, meta)

    def get[
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, R, F](MethodFilter.GET, pattern, handler^, meta)

    def get[
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, R, F](MethodFilter.GET, pattern, handler^, meta)

    def get[
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, E3, R, F](MethodFilter.GET, pattern, handler^, meta)

    def get[
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises -> R,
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
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route_ctx[R, F](MethodFilter.GET, pattern, handler^, meta)

    def get_req[
        R: Movable & Deinitable,
        F: def(var Request) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route_request[R, F](MethodFilter.GET, pattern, handler^, meta)

    def post[
        R: Movable & Deinitable,
        F: def() raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route(MethodFilter.POST, pattern, handler^, meta)

    def post[
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, R, F](MethodFilter.POST, pattern, handler^, meta)

    def post[
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, R, F](MethodFilter.POST, pattern, handler^, meta)

    def post[
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, E3, R, F](MethodFilter.POST, pattern, handler^, meta)

    def post[
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises -> R,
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
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route_ctx[R, F](MethodFilter.POST, pattern, handler^, meta)

    def put[
        R: Movable & Deinitable,
        F: def() raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route(MethodFilter.PUT, pattern, handler^, meta)

    def put[
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, R, F](MethodFilter.PUT, pattern, handler^, meta)

    def put[
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, R, F](MethodFilter.PUT, pattern, handler^, meta)

    def put[
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, E3, R, F](MethodFilter.PUT, pattern, handler^, meta)

    def put_ctx[
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route_ctx[R, F](MethodFilter.PUT, pattern, handler^, meta)

    def delete[
        R: Movable & Deinitable,
        F: def() raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route(MethodFilter.DELETE, pattern, handler^, meta)

    def delete[
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, R, F](MethodFilter.DELETE, pattern, handler^, meta)

    def delete[
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, R, F](MethodFilter.DELETE, pattern, handler^, meta)

    def delete_ctx[
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route_ctx[R, F](MethodFilter.DELETE, pattern, handler^, meta)

    def patch[
        R: Movable & Deinitable,
        F: def() raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route(MethodFilter.PATCH, pattern, handler^, meta)

    def patch[
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, R, F](MethodFilter.PATCH, pattern, handler^, meta)

    def patch[
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route[E1, E2, R, F](MethodFilter.PATCH, pattern, handler^, meta)

    def options[
        R: Movable & Deinitable,
        F: def() raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route(MethodFilter.OPTIONS, pattern, handler^, meta)

    def head[
        R: Movable & Deinitable,
        F: def() raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route(MethodFilter.HEAD, pattern, handler^, meta)

    def any[
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.route_ctx[R, F](MethodFilter.ANY, pattern, handler^, meta)

    def fallback[
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises -> R,
    ](mut self, var handler: F):
        var ctx, df = _box_fn(handler^)
        self._inner.owned_boxes.append(_OwnedHandlerBox(ctx, df))
        self._inner.fallback_handler = Optional(
            _HandlerEntry(ctx, _invoke_ctx[R, F], df)
        )

    def nest(mut self, prefix: StringSpan, var sub: Router) raises WebError:
        """Mounts all routes of `sub` under `prefix` (e.g. `"/api/v1"`)."""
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
        # Transfer handler ownership first
        var base_h = len(self._inner.handlers)
        for i in range(len(sub._inner.handlers)):
            self._inner.handlers.append(sub._inner.handlers[i].copy())
        while len(sub._inner.owned_boxes) > 0:
            self._inner.owned_boxes.append(sub._inner.owned_boxes.pop())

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
            self._inner.tree.insert(rec.method_mask, segs, base_h + rec.id)
            var new_id = len(self._inner.records)
            self._inner.records.append(
                RouteRecord(
                    new_id,
                    rec.method_mask,
                    full_pat^,
                    rec.meta.copy(),
                    pnames^,
                )
            )

    def merge(mut self, var other: Router) raises WebError:
        """Merges all routes from `other` into `self`."""
        self.nest("/", other^)

    def into_inner(deinit self) -> _RouterInner:
        return self._inner^

    def into_service(deinit self, shard_id: Int = 0) -> RouterService:
        var lim = self._inner.limits.max_body_bytes
        var shared = ArcPointer(self._inner^)
        var shard = LocalRc(_ShardRuntime(shard_id))
        return RouterService(shared^, shard^, shard_id, lim)


# ===-----------------------------------------------------------------------===#
# App & AppMakeService (Shared Send AppState + Per-Shard !Send ShardState)
# ===-----------------------------------------------------------------------===#


comptime _ShardStateInitFn = def(
    MutOpaquePointer[MutUntrackedOrigin], Int
) thin raises -> Tuple[
    MutOpaquePointer[MutUntrackedOrigin],
    UInt64,
    StaticString,
    def(MutOpaquePointer[MutUntrackedOrigin]) thin -> None,
]


def _drop_boxed_any[
    T: Movable & Deinitable
](raw: MutOpaquePointer[MutUntrackedOrigin]):
    var p = raw.unsafe_bitcast[T]()
    _ = p.unsafe_take_pointee()
    dealloc(Allocation[T](unsafe_owned_ptr=p, layout=Layout[T].single()))


comptime _OpaqueDropFn = def(MutOpaquePointer[MutUntrackedOrigin]) thin -> None


struct AppMakeService(Copyable, Deinitable, MakeService, Movable, Send, Sync):
    """`MakeService & Sync` factory initializing per-shard `ResponseScratchPool` and `!Send` `ShardState`.
    """

    comptime Svc = RouterService

    var _shared: ArcPointer[_RouterInner]
    var _shard_factory_ctx: MutOpaquePointer[MutUntrackedOrigin]
    var _shard_factory_fn: Optional[_ShardStateInitFn]
    var _shard_factory_box_holder: Optional[ArcPointer[_OwnedHandlerBox]]

    @doc_hidden
    def __init__(
        out self,
        var shared: ArcPointer[_RouterInner],
        shard_factory_ctx: MutOpaquePointer[MutUntrackedOrigin],
        shard_factory_fn: Optional[_ShardStateInitFn],
        var shard_factory_box_holder: Optional[ArcPointer[_OwnedHandlerBox]],
    ):
        self._shared = shared^
        self._shard_factory_ctx = shard_factory_ctx
        self._shard_factory_fn = shard_factory_fn
        self._shard_factory_box_holder = shard_factory_box_holder^

    def __init__(out self, *, copy: Self):
        self._shared = copy._shared
        self._shard_factory_ctx = copy._shard_factory_ctx
        self._shard_factory_fn = copy._shard_factory_fn
        self._shard_factory_box_holder = copy._shard_factory_box_holder

    def make_service(mut self, shard_idx: Int) raises -> RouterService:
        var rt = _ShardRuntime(shard_idx)
        if case .some(fn_ptr) = self._shard_factory_fn:
            var res = fn_ptr(self._shard_factory_ctx, shard_idx)
            rt.shard_state_ptr = res[0]
            rt.shard_state_hash = res[1]
            rt.shard_state_name = res[2]
            rt.shard_state_drop = Optional(res[3])
        var shard_rc = LocalRc(rt^)
        return RouterService(
            self._shared,
            shard_rc^,
            shard_idx,
            self._shared[].limits.max_body_bytes,
        )


def _init_shard_state_thunk[
    S: Movable & Deinitable,
    F: def(Int) raises -> S,
](
    factory_ctx: MutOpaquePointer[MutUntrackedOrigin], shard_idx: Int
) raises -> Tuple[
    MutOpaquePointer[MutUntrackedOrigin],
    UInt64,
    StaticString,
    def(MutOpaquePointer[MutUntrackedOrigin]) thin -> None,
]:
    var f_ptr = factory_ctx.unsafe_bitcast[F]()
    var st = f_ptr[](shard_idx)
    var a = alloc(Layout[S].single())
    var sp = a^.unsafe_leak()
    sp.unsafe_write(st^)
    comptime name: StaticString = reflect[S].name()
    comptime h: UInt64 = _type_fnv1a_64(name)
    return (
        sp.unsafe_bitcast[NoneType](),
        h,
        name,
        _drop_boxed_any[S],
    )


struct App(Defaultable, Deinitable, Movable):
    """Top-level `perno-web` application builder owning `Router`, `AppState`, and `ShardState` factory.
    """

    var router: Router
    var _shard_factory_ctx: MutOpaquePointer[MutUntrackedOrigin]
    var _shard_factory_fn: Optional[_ShardStateInitFn]
    var _shard_factory_box: Optional[ArcPointer[_OwnedHandlerBox]]

    def __init__(out self):
        self.router = Router()
        self._shard_factory_ctx = MutOpaquePointer[
            MutUntrackedOrigin
        ].unsafe_dangling()
        self._shard_factory_fn = None
        self._shard_factory_box = None

    def __init__(out self, var router: Router):
        self.router = router^
        self._shard_factory_ctx = MutOpaquePointer[
            MutUntrackedOrigin
        ].unsafe_dangling()
        self._shard_factory_fn = None
        self._shard_factory_box = None

    def with_limits(mut self, limits: WebLimitsConfig):
        self.router._inner.limits = limits
        self.router._inner.limits_explicit = True

    def with_state[S: Copyable & Deinitable & Send](mut self, var state: S):
        if case .some(old_drop) = self.router._inner.app_state_drop:
            old_drop(self.router._inner.app_state_ptr)
        var a = alloc(Layout[S].single())
        var p = a^.unsafe_leak()
        p.unsafe_write(state^)
        comptime name: StaticString = reflect[S].name()
        comptime h: UInt64 = _type_fnv1a_64(name)
        self.router._inner.app_state_ptr = p.unsafe_bitcast[NoneType]()
        self.router._inner.app_state_hash = h
        self.router._inner.app_state_name = name
        self.router._inner.app_state_drop = Optional[_OpaqueDropFn](
            _drop_boxed_any[S]
        )

    def with_shard_state[
        S: Movable & Deinitable,
        F: def(Int) raises -> S,
    ](mut self, var factory: F):
        var ctx, df = _box_fn(factory^)
        self._shard_factory_ctx = ctx
        self._shard_factory_fn = Optional[_ShardStateInitFn](
            _init_shard_state_thunk[S, F]
        )
        self._shard_factory_box = Optional(
            ArcPointer(_OwnedHandlerBox(ctx, df))
        )

    def route_records(ref self) -> ref[self] List[RouteRecord]:
        return self.router.route_records()

    # Delegated route helpers on `App`
    def get[
        R: Movable & Deinitable,
        F: def() raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.get(pattern, handler^, meta)

    def get[
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.get[E1, R, F](pattern, handler^, meta)

    def get[
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.get[E1, E2, R, F](pattern, handler^, meta)

    def get[
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.get[E1, E2, E3, R, F](pattern, handler^, meta)

    def get[
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.get[E1, E2, E3, E4, R, F](pattern, handler^, meta)

    def get_ctx[
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.get_ctx[R, F](pattern, handler^, meta)

    def post[
        R: Movable & Deinitable,
        F: def() raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.post(pattern, handler^, meta)

    def post[
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.post[E1, R, F](pattern, handler^, meta)

    def post[
        E1: FromRequestParts,
        E2: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.post[E1, E2, R, F](pattern, handler^, meta)

    def post[
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.post[E1, E2, E3, R, F](pattern, handler^, meta)

    def post[
        E1: FromRequestParts,
        E2: FromRequestParts,
        E3: FromRequestParts,
        E4: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1, var E2, var E3, var E4) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.post[E1, E2, E3, E4, R, F](pattern, handler^, meta)

    def post_ctx[
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.post_ctx[R, F](pattern, handler^, meta)

    def put[
        R: Movable & Deinitable,
        F: def() raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.put(pattern, handler^, meta)

    def put[
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.put[E1, R, F](pattern, handler^, meta)

    def delete[
        R: Movable & Deinitable,
        F: def() raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.delete(pattern, handler^, meta)

    def delete[
        E1: FromRequest,
        R: Movable & Deinitable,
        F: def(var E1) raises -> R,
    ](
        mut self,
        pattern: StaticString,
        var handler: F,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        self.router.delete[E1, R, F](pattern, handler^, meta)

    def nest(mut self, prefix: StringSpan, var sub: Router) raises WebError:
        self.router.nest(prefix, sub^)

    def merge(mut self, var other: Router) raises WebError:
        self.router.merge(other^)

    def fallback[
        R: Movable & Deinitable,
        F: def(mut WebContext[WebIo]) raises -> R,
    ](mut self, var handler: F):
        self.router.fallback[R, F](handler^)

    def into_make_service(deinit self) -> AppMakeService:
        var shared = ArcPointer(self.router^.into_inner())
        return AppMakeService(
            shared^,
            self._shard_factory_ctx,
            self._shard_factory_fn,
            self._shard_factory_box^,
        )

    def into_service(deinit self, shard_id: Int = 0) raises -> RouterService:
        var mk = self^.into_make_service()
        return mk.make_service(shard_id)
