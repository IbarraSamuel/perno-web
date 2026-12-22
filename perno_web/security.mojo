"""Production web security middleware (`TrustedProxyLayer`, `ClientIp`, `RateLimitLayer`, `CsrfLayer`, `CsrfToken`).

Security & performance guarantees:
  - `TrustedProxyLayer`: default-deny `perno.io.CidrRange` allowlist, right-to-left
    RFC 7239 `Forwarded` / `X-Forwarded-For` peeling (`max_hops=8`), `::ffff:` unmapping.
  - `RateLimitLayer`: wraps `perno.resilience.{GcraRateLimiter, TokenBucket}.check(io.io_now_ns())`,
    pre-allocated per-shard open-addressed LRU table (`max_entries=4_096`, seeded SipHash-1-3, `alloc_spy == 0`),
    `429` + `Retry-After` + `X-RateLimit-*`, optional TSan-clean cross-shard mode.
  - `CsrfLayer` + `CsrfToken`: zero-body-buffering on streaming/multipart requests,
    Fetch Metadata (`Sec-Fetch-Site`) + BREACH-safe XOR-masked HMAC double-submit cookie,
    defaults to `__Host-csrf` + `Secure=True` (configurable for non-TLS dev/tests).
"""

from std.atomic import Atomic, Ordering
from std.builtin.rebind import downcast, rebind_var
from std.collections import Array, List, Span
from std.memory import (
    Allocation,
    Layout,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
)
from perno import LocalRc, SockAddr, StopToken
from perno.bytes import Bytes, BytesMut
from perno.resilience import GcraRateLimiter, RateLimitDecision, TokenBucket
from perno.service import Layer, Service
from perno.spi import (
    CidrRange,
    Io,
    Send,
    Sync,
    constant_time_eq,
    cpu_relax as _cpu_relax,
    random_u64,
    secure_zero,
)
from perno_http import (
    Body,
    HeaderId,
    HeaderMap,
    HttpError,
    Method,
    Request,
    Response,
    StatusCode,
)
from perno_http.spi import ascii_eq_ignore_case, trim_ows
from perno_web._crypto import (
    SecretKey32,
    base64url_decode,
    base64url_encode,
    hkdf_derive_key32,
    hmac_sha256,
    hmac_sha256_verify,
)
from perno_web.cookies import Cookie, Cookies, SameSite
from perno_web.error import Rejection, WebError, WebErrorCode
from perno_web.extract import FromRequestParts, RequestParts
from perno_web.form_multipart import Form, FormParams, is_form_content_type
from perno_web.metrics import MetricsRegistry
from perno_web.response import BodyLimitAware
from perno_web.scratch import ResponseScratchPool


comptime TRUSTED_PROXY_DEFAULT_MAX_HOPS: Int = 8
comptime RATE_LIMIT_DEFAULT_MAX_ENTRIES: Int = 4_096
comptime CSRF_DEFAULT_FORM_MAX_BYTES: Int = 64 * 1024
comptime _CSRF_HKDF_INFO: StaticString = "perno-web-csrf-v1"


@inline(.always)
def _call_inner_sec[
    S: Service
](
    mut inner: S, mut io: Some[Io], var req: Request, tok: StopToken
) raises HttpError -> Response:
    comptime assert S.Request == Request, "security middleware requires Request"
    comptime assert (
        S.Response == Response
    ), "security middleware requires Response"
    comptime assert (
        S.Error == HttpError
    ), "security middleware requires HttpError"
    try:
        var raw = inner.call(io, rebind_var[S.Request](req^), tok)
        return rebind_var[Response](raw^)
    except err:
        raise rebind_var[HttpError](err^)


# ===-----------------------------------------------------------------------===#
# TrustedProxyLayer + ClientIp + OriginalProto (Default-Deny CIDR Allowlist)
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct ClientIp(
    Copyable,
    Defaultable,
    Deinitable,
    Equatable,
    FromRequestParts,
    Movable,
    Send,
    Writable,
):
    """Validated client IP address (extracted via `TrustedProxyLayer` or peer socket address).
    """

    var addr: SockAddr

    @inline(.always)
    def __init__(out self):
        self.addr = SockAddr.ipv4(0, 0)

    def __eq__(self, other: Self) -> Bool:
        return self.addr == other.addr

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        if case .some(ptr) = parts.extensions.get[ClientIp]():
            return ptr[].copy()
        if case .some(ref ci) = parts.connection_info:
            return Self(ci.peer_addr().unmap_ipv4())
        return Self(SockAddr.ipv4(0, 0))

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.addr)


@fieldwise_init
struct OriginalProto(
    Copyable,
    Defaultable,
    Deinitable,
    Equatable,
    FromRequestParts,
    Movable,
    Send,
    Writable,
):
    """Validated original client scheme (`http` or `https`) from `TrustedProxyLayer`.
    """

    var is_https: Bool

    @inline(.always)
    def __init__(out self):
        self.is_https = False

    @inline(.always)
    def as_str(self) -> StaticString:
        return "https" if self.is_https else "http"

    def __eq__(self, other: Self) -> Bool:
        return self.is_https == other.is_https

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        if case .some(ptr) = parts.extensions.get[OriginalProto]():
            return ptr[].copy()
        if case .some(ref ci) = parts.connection_info:
            return Self(ci.is_tls())
        return Self(False)

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.as_str())


struct TrustedProxyConfig(Copyable, Deinitable, Movable, Send, Sync):
    """Default-deny trusted proxy CIDR allowlist configuration (`max_hops = 8`).

    Header precedence (`trust_forwarded` vs `trust_x_forwarded`):
      - When both `trust_forwarded` and `trust_x_forwarded` are `True` (default),
        RFC 7239 `Forwarded` takes precedence over `X-Forwarded-For` /
        `X-Forwarded-Proto` whenever `Forwarded` yields at least one valid `for=`
        IP hop. If `Forwarded` is absent or contains no valid `for=` IP hops
        (e.g. `for=unknown` / `for=_hidden` / `proto=`-only), resolution falls
        back cleanly to `X-Forwarded-For` + `X-Forwarded-Proto` without mixing
        `proto` across header families.
      - Behind an `X-Forwarded-For`-only reverse proxy that does not strip
        client-supplied `Forwarded` headers, set `trust_forwarded=False` so an
        untrusted client cannot inject `Forwarded: for=...` to shadow the
        proxy's `X-Forwarded-For` chain.
      - Behind an RFC 7239 `Forwarded`-only proxy, set `trust_x_forwarded=False`.
    """

    var trusted_proxies: List[CidrRange]
    var max_hops: Int
    var unmap_v4_mapped: Bool
    var insert_extensions: Bool
    var trust_forwarded: Bool
    var trust_x_forwarded: Bool

    def __init__(
        out self,
        *,
        max_hops: Int = TRUSTED_PROXY_DEFAULT_MAX_HOPS,
        unmap_v4_mapped: Bool = True,
        insert_extensions: Bool = True,
        trust_forwarded: Bool = True,
        trust_x_forwarded: Bool = True,
    ):
        self.trusted_proxies = List[CidrRange]()
        self.max_hops = (
            max_hops if max_hops > 0 else TRUSTED_PROXY_DEFAULT_MAX_HOPS
        )
        self.unmap_v4_mapped = unmap_v4_mapped
        self.insert_extensions = insert_extensions
        self.trust_forwarded = trust_forwarded
        self.trust_x_forwarded = trust_x_forwarded

    def __init__(out self, *, copy: Self):
        self.trusted_proxies = copy.trusted_proxies.copy()
        self.max_hops = copy.max_hops
        self.unmap_v4_mapped = copy.unmap_v4_mapped
        self.insert_extensions = copy.insert_extensions
        self.trust_forwarded = copy.trust_forwarded
        self.trust_x_forwarded = copy.trust_x_forwarded

    def trust_range(mut self, r: CidrRange):
        self.trusted_proxies.append(r)

    def trust_cidr(mut self, cidr: StringSpan) raises WebError:
        try:
            self.trusted_proxies.append(CidrRange.parse(cidr))
        except err:
            raise WebError.from_io_error(err, "invalid trusted proxy CIDR")

    def is_trusted(self, addr: SockAddr) -> Bool:
        for i in range(len(self.trusted_proxies)):
            if self.trusted_proxies[i].contains(
                addr, unmap_v4_mapped=self.unmap_v4_mapped
            ):
                return True
        return False


def _parse_proxy_ip_token(
    raw: Span[UInt8, _], unmap_v4: Bool
) -> Optional[SockAddr]:
    """Parses an IP token from `Forwarded: for=...` or `X-Forwarded-For` (`alloc_spy == 0`).
    """
    var sp = trim_ows(raw)
    if len(sp) == 0:
        return None
    # Strip optional quotes: "[::1]:1234" or "1.2.3.4"
    if (
        len(sp) >= 2
        and sp[0] == UInt8(ord('"'))
        and sp[len(sp) - 1] == UInt8(ord('"'))
    ):
        sp = sp.unsafe_subspan(offset=1, length=len(sp) - 2)
    if len(sp) == 0:
        return None
    # Reject obfuscated RFC 7239 identifiers (_hidden) and "unknown".
    if sp[0] == UInt8(ord("_")) or ascii_eq_ignore_case(sp, "unknown"):
        return None

    # Bracketed IPv6: [2001:db8::1] or [2001:db8::1]:443
    var host = sp
    if sp[0] == UInt8(ord("[")):
        var close = -1
        for i in range(1, len(sp)):
            if sp[i] == UInt8(ord("]")):
                close = i
                break
        if close <= 1:
            return None
        host = sp.unsafe_subspan(offset=1, length=close - 1)
    else:
        # IPv4 with optional :port (only if exactly one ':')
        var colon_count = 0
        var last_colon = -1
        for i in range(len(sp)):
            if sp[i] == UInt8(ord(":")):
                colon_count += 1
                last_colon = i
        if colon_count == 1 and last_colon > 0:
            host = sp.unsafe_subspan(offset=0, length=last_colon)

    try:
        var ip = SockAddr.parse_ip(StringSpan(unsafe_from_utf8=host), UInt16(0))
        return Optional(ip.unmap_ipv4() if unmap_v4 else ip^)
    except:
        return None


def _push_proxy_hop_rightmost(
    mut out_ips: Array[SockAddr, 16], mut out_count: Int, var ip: SockAddr
):
    """Appends `ip`, keeping the rightmost 16 hops so leading spoofed hops cannot evict proxy-appended ones.
    """
    if out_count < 16:
        out_ips[out_count] = ip^
        out_count += 1
        return
    for i in range(15):
        out_ips[i] = out_ips[i + 1].copy()
    out_ips[15] = ip^


def _extract_forwarded_hops(
    headers: HeaderMap,
    unmap_v4: Bool,
    mut out_ips: Array[SockAddr, 16],
    mut out_count: Int,
    mut out_proto_https: Optional[Bool],
) -> Bool:
    """Parses all RFC 7239 `Forwarded` header lines in wire order with zero heap allocations.

    Returns `True` only when at least one valid `for=` IP hop was extracted
    (ignoring `unknown` and obfuscated `_...` identifiers). When returning
    `False`, `out_count == 0`; callers falling back to `X-Forwarded-*` should
    reset `out_proto_https` to avoid mixing header families.
    """
    out_count = 0
    var found_any = False
    for hi in range(len(headers)):
        ref entry = headers[hi]
        if not entry.matches_name("forwarded".as_bytes()):
            continue
        found_any = True
        var sp = entry.value_span()
        var n = len(sp)
        var pos = 0
        while pos < n:
            # Split forwarded-element on unquoted ','
            var in_q = False
            var elem_end = pos
            while elem_end < n:
                var c = sp[elem_end]
                if c == UInt8(ord('"')):
                    in_q = not in_q
                elif c == UInt8(ord("\\")) and in_q and elem_end + 1 < n:
                    elem_end += 2
                    continue
                elif c == UInt8(ord(",")) and not in_q:
                    break
                elem_end += 1

            var elem = trim_ows(
                sp.unsafe_subspan(offset=pos, length=elem_end - pos)
            )
            # Split element parameters on unquoted ';'
            var ppos = 0
            var elen = len(elem)
            while ppos < elen:
                var pin_q = False
                var pend = ppos
                var eq = -1
                while pend < elen:
                    var c = elem[pend]
                    if c == UInt8(ord('"')):
                        pin_q = not pin_q
                    elif c == UInt8(ord("\\")) and pin_q and pend + 1 < elen:
                        pend += 2
                        continue
                    elif c == UInt8(ord(";")) and not pin_q:
                        break
                    elif c == UInt8(ord("=")) and eq < 0 and not pin_q:
                        eq = pend
                    pend += 1
                if eq > ppos:
                    var k = trim_ows(
                        elem.unsafe_subspan(offset=ppos, length=eq - ppos)
                    )
                    var v = trim_ows(
                        elem.unsafe_subspan(
                            offset=eq + 1, length=pend - (eq + 1)
                        )
                    )
                    if ascii_eq_ignore_case(k, "for"):
                        if case .some(ip) = _parse_proxy_ip_token(v, unmap_v4):
                            _push_proxy_hop_rightmost(
                                out_ips, out_count, ip.copy()
                            )
                    elif ascii_eq_ignore_case(k, "proto"):
                        var pv = v
                        if (
                            len(pv) >= 2
                            and pv[0] == UInt8(ord('"'))
                            and pv[len(pv) - 1] == UInt8(ord('"'))
                        ):
                            pv = pv.unsafe_subspan(offset=1, length=len(pv) - 2)
                        if ascii_eq_ignore_case(pv, "https"):
                            out_proto_https = Optional(True)
                        elif ascii_eq_ignore_case(pv, "http"):
                            out_proto_https = Optional(False)
                ppos = pend + 1
            pos = elem_end + 1
    return found_any and out_count > 0


def _extract_xff_hops(
    headers: HeaderMap,
    unmap_v4: Bool,
    mut out_ips: Array[SockAddr, 16],
    mut out_count: Int,
) -> Bool:
    """Parses all `X-Forwarded-For` header lines in wire order with zero heap allocations.
    """
    out_count = 0
    for hi in range(len(headers)):
        ref entry = headers[hi]
        if not entry.matches_id(HeaderId.X_FORWARDED_FOR):
            continue
        var sp = entry.value_span()
        var n = len(sp)
        var pos = 0
        while pos <= n:
            var comma = pos
            while comma < n and sp[comma] != UInt8(ord(",")):
                comma += 1
            var tok = sp.unsafe_subspan(offset=pos, length=comma - pos)
            if case .some(ip) = _parse_proxy_ip_token(tok, unmap_v4):
                _push_proxy_hop_rightmost(out_ips, out_count, ip.copy())
            pos = comma + 1
    return out_count > 0


def _extract_xfp_rightmost(headers: HeaderMap) -> Optional[Bool]:
    """Parses all `X-Forwarded-Proto` header lines in wire order, returning the rightmost valid scheme.
    """
    var proto_opt: Optional[Bool] = None
    for hi in range(len(headers)):
        ref entry = headers[hi]
        if not entry.matches_id(HeaderId.X_FORWARDED_PROTO):
            continue
        var sp = entry.value_span()
        var n = len(sp)
        var pos = 0
        while pos <= n:
            var comma = pos
            while comma < n and sp[comma] != UInt8(ord(",")):
                comma += 1
            var t = trim_ows(sp.unsafe_subspan(offset=pos, length=comma - pos))
            if ascii_eq_ignore_case(t, "https"):
                proto_opt = Optional(True)
            elif ascii_eq_ignore_case(t, "http"):
                proto_opt = Optional(False)
            pos = comma + 1
    return proto_opt


def resolve_client_ip(
    peer_addr: SockAddr,
    peer_is_tls: Bool,
    headers: HeaderMap,
    config: TrustedProxyConfig,
) -> Tuple[SockAddr, Bool]:
    """Resolves `(client_ip, is_https)` using right-to-left CIDR peeling (default-deny).

    Header-family precedence:
      1. If `config.trusted_proxies` is empty or `peer_addr` is not in a trusted
         CIDR, all forwarding headers are ignored and `(peer_addr, peer_is_tls)`
         is returned.
      2. If `config.trust_forwarded` is `True`, all RFC 7239 `Forwarded` lines
         are scanned first. If at least one valid `for=` IP hop is found,
         `Forwarded` (`for=` and `proto=`) is used exclusively and
         `X-Forwarded-For` / `X-Forwarded-Proto` are ignored.
      3. Otherwise, if `config.trust_x_forwarded` is `True`, `proto` is reset so
         a `for`-less `Forwarded` header cannot mix with `X-Forwarded-*`, and
         `X-Forwarded-For` + `X-Forwarded-Proto` are parsed instead.
      4. Hops are peeled right-to-left up to `config.max_hops`, stopping at the
         first untrusted IP.
    """
    var clean_peer = (
        peer_addr.unmap_ipv4() if config.unmap_v4_mapped else peer_addr.copy()
    )
    if len(config.trusted_proxies) == 0 or not config.is_trusted(clean_peer):
        return (clean_peer^, peer_is_tls)

    var hops = Array[SockAddr, 16](fill=SockAddr.ipv4(0, 0))
    var hop_count = 0
    var proto_opt: Optional[Bool] = None
    var used_forwarded = False
    if config.trust_forwarded:
        used_forwarded = _extract_forwarded_hops(
            headers, config.unmap_v4_mapped, hops, hop_count, proto_opt
        )
    if not used_forwarded:
        if config.trust_x_forwarded:
            # Never mix a for-less `Forwarded` proto with `X-Forwarded-*`.
            _ = _extract_xff_hops(
                headers, config.unmap_v4_mapped, hops, hop_count
            )
            proto_opt = _extract_xfp_rightmost(headers)
        elif not config.trust_forwarded:
            proto_opt = None

    var eff_https = proto_opt.or_else(peer_is_tls)
    if hop_count == 0:
        return (clean_peer^, eff_https)

    # Peel right-to-left up to max_hops, stopping at the first untrusted hop.
    var resolved = clean_peer^
    var walked = 0
    var idx = hop_count - 1
    while idx >= 0 and walked < config.max_hops:
        var candidate = hops[idx].copy()
        resolved = candidate.copy()
        walked += 1
        if not config.is_trusted(candidate):
            break
        idx -= 1
    return (resolved^, eff_https)


struct TrustedProxyService[S: Service](
    BodyLimitAware,
    Copyable where conforms_to(S, Copyable),
    Deinitable where conforms_to(S, Deinitable),
    Movable,
    Send where conforms_to(S, Send),
    Service,
):
    """Middleware `Service` resolving `ClientIp` & `OriginalProto` via `TrustedProxyConfig`.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _inner: Self.S
    var _config: TrustedProxyConfig

    def __init__(out self, var inner: Self.S, config: TrustedProxyConfig):
        self._inner = inner^
        self._config = config.copy()

    def __init__(out self, *, copy: Self) where conforms_to(Self.S, Copyable):
        self._inner = rebind_var[Self.S](
            Pointer(to=copy._inner)
            .unsafe_bitcast[downcast[Self.S, Copyable]]()[]
            .copy()
        )
        self._config = copy._config.copy()

    def _apply(self, mut req: Request):
        var peer = SockAddr.ipv4(0, 0)
        var is_tls = False
        if case .some(ref ci) = req.connection_info:
            peer = ci.peer_addr()
            is_tls = ci.is_tls()
        var ip, https = resolve_client_ip(
            peer, is_tls, req.headers, self._config
        )
        if self._config.insert_extensions:
            var base_ip = peer.unmap_ipv4()
            if ip != base_ip or req.extensions.contains[ClientIp]():
                _ = req.extensions.insert(ClientIp(ip^))
            if https != is_tls or req.extensions.contains[OriginalProto]():
                _ = req.extensions.insert(OriginalProto(https))

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        self._apply(req)
        return _call_inner_sec(self._inner, io, req^, tok)

    def call_with_body_limit[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        body_limit: Int,
    ) raises HttpError -> Response:
        self._apply(req)
        comptime if conforms_to(Self.S, BodyLimitAware):
            return (
                Pointer(to=self._inner)
                .unsafe_bitcast[downcast[Self.S, BodyLimitAware]]()[]
                .call_with_body_limit(io, req^, tok, body_limit)
            )
        else:
            return _call_inner_sec(self._inner, io, req^, tok)

    def on_shard_shutdown[I: Io](mut self, mut io: I):
        self._inner.on_shard_shutdown(io)


struct TrustedProxyLayer(Copyable, Deinitable, Layer, Movable, Send, Sync):
    """Default-deny `Layer` validating proxy headers against an explicit `CidrRange` allowlist.
    """

    comptime Wrapped[S: Service] = TrustedProxyService[S]

    var config: TrustedProxyConfig

    def __init__(out self):
        self.config = TrustedProxyConfig()

    def __init__(out self, config: TrustedProxyConfig):
        self.config = config.copy()

    def __init__(out self, *, copy: Self):
        self.config = copy.config.copy()

    def layer[S: Service](deinit self, var inner: S) -> TrustedProxyService[S]:
        return TrustedProxyService[S](inner^, self.config)


# ===-----------------------------------------------------------------------===#
# RateLimitLayer (GCRA / TokenBucket Over `io.io_now_ns()`, `alloc_spy == 0`)
# ===-----------------------------------------------------------------------===#


enum RateLimitAlgorithm(Defaultable, Send, Sync, Writable):
    """Rate-limiting algorithm selection (`GCRA` or `TOKEN_BUCKET`)."""

    case gcra
    case token_bucket

    comptime GCRA = Self.gcra
    comptime TOKEN_BUCKET = Self.token_bucket

    @inline(.always)
    def __init__(out self):
        self = Self.gcra


enum RateLimitKeyKind(Defaultable, Send, Sync, Writable):
    """Key extraction mode for `RateLimitLayer`."""

    case client_ip
    case global_
    case header
    case path_and_ip

    comptime CLIENT_IP = Self.client_ip
    comptime GLOBAL = Self.global_
    comptime HEADER = Self.header
    comptime PATH_AND_IP = Self.path_and_ip

    @inline(.always)
    def __init__(out self):
        self = Self.client_ip


struct RateLimitConfig(Copyable, Deinitable, Movable, Send, Sync):
    """Configuration for `RateLimitLayer` (per-shard `alloc_spy == 0` table or shared striped mode).
    """

    var rate_per_sec: Float64
    var burst: Int
    var algorithm: RateLimitAlgorithm
    var key_kind: RateLimitKeyKind
    var header_name: String
    var max_entries: Int
    var shared_across_shards: Bool
    var metrics: Optional[MetricsRegistry]

    def __init__(
        out self,
        *,
        rate_per_sec: Float64 = 100.0,
        burst: Int = 20,
        algorithm: RateLimitAlgorithm = RateLimitAlgorithm.GCRA,
        key_kind: RateLimitKeyKind = RateLimitKeyKind.CLIENT_IP,
        var header_name: String = String(),
        max_entries: Int = RATE_LIMIT_DEFAULT_MAX_ENTRIES,
        shared_across_shards: Bool = False,
        var metrics: Optional[MetricsRegistry] = None,
    ):
        self.rate_per_sec = rate_per_sec
        self.burst = burst if burst > 0 else 1
        self.algorithm = algorithm
        self.key_kind = key_kind
        self.header_name = header_name^
        self.max_entries = max_entries if max_entries > 0 else 64
        self.shared_across_shards = shared_across_shards
        self.metrics = metrics^

    def __init__(out self, *, copy: Self):
        self.rate_per_sec = copy.rate_per_sec
        self.burst = copy.burst
        self.algorithm = copy.algorithm
        self.key_kind = copy.key_kind
        self.header_name = copy.header_name
        self.max_entries = copy.max_entries
        self.shared_across_shards = copy.shared_across_shards
        self.metrics = copy.metrics.copy()


comptime _RL_MAX_KEY_BYTES: Int = 64
comptime _RL_PROBE_WINDOW: Int = 16


struct _RateLimitSlot(Copyable, Defaultable, Movable):
    var occupied: Bool
    var hash: UInt64
    var key_len: UInt8
    var key: Array[UInt8, _RL_MAX_KEY_BYTES]
    var last_seq: UInt64
    var gcra: GcraRateLimiter
    var tb: TokenBucket

    @inline(.always)
    def __init__(out self):
        self.occupied = False
        self.hash = 0
        self.key_len = 0
        self.key = Array[UInt8, _RL_MAX_KEY_BYTES](fill=UInt8(0))
        self.last_seq = 0
        self.gcra = GcraRateLimiter(1.0, 1)
        self.tb = TokenBucket(1.0, 1.0)

    @inline(.always)
    def matches(self, h: UInt64, key_sp: Span[UInt8, _]) -> Bool:
        if (
            not self.occupied
            or self.hash != h
            or Int(self.key_len) != len(key_sp)
        ):
            return False
        for i in range(len(key_sp)):
            if self.key[i] != key_sp[i]:
                return False
        return True


def _next_pow2_cap(n: Int) -> Int:
    var cap = 16
    while cap < n and cap < (1 << 20):
        cap <<= 1
    return cap


@inline(.always)
def _rl_rotl64(v: UInt64, b: UInt64) -> UInt64:
    return (v << b) | (v >> (UInt64(64) - b))


@inline(.always)
def _rl_sipround(
    mut v0: UInt64, mut v1: UInt64, mut v2: UInt64, mut v3: UInt64
):
    v0 += v1
    v1 = _rl_rotl64(v1, 13)
    v1 ^= v0
    v0 = _rl_rotl64(v0, 32)
    v2 += v3
    v3 = _rl_rotl64(v3, 16)
    v3 ^= v2
    v0 += v3
    v3 = _rl_rotl64(v3, 21)
    v3 ^= v0
    v2 += v1
    v1 = _rl_rotl64(v1, 17)
    v1 ^= v2
    v2 = _rl_rotl64(v2, 32)


@inline(.always)
def _rl_siphash13(k0: UInt64, k1: UInt64, key: Span[UInt8, _]) -> UInt64:
    """Keyed SipHash-1-3 over `key` (zero-alloc, DoS-resistant against collision flooding).
    """
    var v0 = UInt64(0x736F6D6570736575) ^ k0
    var v1 = UInt64(0x646F72616E646F6D) ^ k1
    var v2 = UInt64(0x6C7967656E657261) ^ k0
    var v3 = UInt64(0x7465646279746573) ^ k1
    var n = len(key)
    var i = 0
    while i + 8 <= n:
        var m = (
            UInt64(key[i])
            | (UInt64(key[i + 1]) << 8)
            | (UInt64(key[i + 2]) << 16)
            | (UInt64(key[i + 3]) << 24)
            | (UInt64(key[i + 4]) << 32)
            | (UInt64(key[i + 5]) << 40)
            | (UInt64(key[i + 6]) << 48)
            | (UInt64(key[i + 7]) << 56)
        )
        v3 ^= m
        _rl_sipround(v0, v1, v2, v3)
        v0 ^= m
        i += 8
    var b = UInt64(n & 0xFF) << 56
    var rem = n - i
    for j in range(rem):
        b |= UInt64(key[i + j]) << UInt64(j * 8)
    v3 ^= b
    _rl_sipround(v0, v1, v2, v3)
    v0 ^= b
    v2 ^= UInt64(0xFF)
    _rl_sipround(v0, v1, v2, v3)
    _rl_sipround(v0, v1, v2, v3)
    _rl_sipround(v0, v1, v2, v3)
    return v0 ^ v1 ^ v2 ^ v3


def _rl_random_hash_key() -> Tuple[UInt64, UInt64]:
    var k0 = UInt64(0x5045524E4F524C30)
    var k1 = UInt64(0x5045524E4F524C31)
    try:
        k0 = random_u64()
        k1 = random_u64()
    except:
        pass
    return (k0, k1)


struct _RateLimitTable(Deinitable, not Movable):
    """Pre-allocated fixed-capacity open-addressed LRU rate-limit table (`alloc_spy == 0`).
    """

    var slots: MutPointer[_RateLimitSlot, MutUnsafeUntrackedOrigin]
    var cap: Int
    var mask: UInt64
    var seq: UInt64
    var hash_k0: UInt64
    var hash_k1: UInt64
    var rate_per_sec: Float64
    var burst: Int
    var algorithm: RateLimitAlgorithm
    var lock: Atomic[UInt8]

    def __init__(
        out self,
        max_entries: Int,
        rate_per_sec: Float64,
        burst: Int,
        algorithm: RateLimitAlgorithm,
        hash_k0: UInt64 = 0,
        hash_k1: UInt64 = 0,
    ):
        var cap = _next_pow2_cap(max_entries)
        var a = alloc(Layout[_RateLimitSlot](length=cap))
        var p = a^.unsafe_leak()
        for i in range(cap):
            p.unsafe_offset(i).unsafe_write(_RateLimitSlot())
        var k0 = hash_k0
        var k1 = hash_k1
        if k0 == 0 and k1 == 0:
            k0, k1 = _rl_random_hash_key()
        self.slots = p
        self.cap = cap
        self.mask = UInt64(cap - 1)
        self.seq = 0
        self.hash_k0 = k0
        self.hash_k1 = k1
        self.rate_per_sec = rate_per_sec
        self.burst = burst
        self.algorithm = algorithm
        self.lock = Atomic[UInt8](0)

    def __deinit__(deinit self):
        for i in range(self.cap):
            self.slots.unsafe_offset(i).unsafe_deinit_pointee()
        dealloc(
            Allocation[_RateLimitSlot](
                unsafe_owned_ptr=self.slots,
                layout=Layout[_RateLimitSlot](length=self.cap),
            )
        )

    @inline(.always)
    def acquire(mut self):
        while True:
            var expected: UInt8 = 0
            if self.lock.compare_exchange[
                success_ordering=Ordering.acquire,
                failure_ordering=Ordering.relaxed,
            ](expected, UInt8(1)):
                return
            _cpu_relax()

    @inline(.always)
    def release(mut self):
        self.lock.store[ordering=Ordering.release](UInt8(0))

    def check_key(
        mut self, key_sp: Span[UInt8, _], now_ns: UInt64
    ) -> RateLimitDecision:
        var klen = len(key_sp)
        if klen > _RL_MAX_KEY_BYTES:
            klen = _RL_MAX_KEY_BYTES
        var trunc = key_sp.unsafe_subspan(offset=0, length=klen)
        var h = _rl_siphash13(self.hash_k0, self.hash_k1, trunc)
        self.seq += 1
        var cur_seq = self.seq

        var start = Int(h & self.mask)
        var empty_idx = -1
        var lru_idx = start
        var lru_seq = UInt64.max
        var probes = (
            _RL_PROBE_WINDOW if _RL_PROBE_WINDOW < self.cap else self.cap
        )

        for p in range(probes):
            var idx = (start + p) & Int(self.mask)
            ref slot = self.slots.unsafe_offset(idx)[]
            if slot.matches(h, trunc):
                slot.last_seq = cur_seq
                if self.algorithm == RateLimitAlgorithm.TOKEN_BUCKET:
                    return slot.tb.check(now_ns)
                return slot.gcra.check(now_ns)
            if not slot.occupied:
                if empty_idx < 0:
                    empty_idx = idx
            elif slot.last_seq < lru_seq:
                lru_seq = slot.last_seq
                lru_idx = idx

        var target_idx = empty_idx if empty_idx >= 0 else lru_idx
        ref dst = self.slots.unsafe_offset(target_idx)[]
        dst.occupied = True
        dst.hash = h
        dst.key_len = UInt8(klen)
        for i in range(klen):
            dst.key[i] = trunc[i]
        dst.last_seq = cur_seq
        dst.gcra = GcraRateLimiter(self.rate_per_sec, self.burst)
        dst.tb = TokenBucket(self.rate_per_sec, Float64(self.burst))
        if self.algorithm == RateLimitAlgorithm.TOKEN_BUCKET:
            return dst.tb.check(now_ns)
        return dst.gcra.check(now_ns)


comptime _RL_SHARED_STRIPES: Int = 16


struct _SharedRateLimitStoreInner(Deinitable, not Movable):
    var refcount: Atomic[Int]
    var num_tables: Int
    var stripe_k0: UInt64
    var stripe_k1: UInt64
    var tables: MutPointer[_RateLimitTable, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        max_entries: Int,
        rate_per_sec: Float64,
        burst: Int,
        algorithm: RateLimitAlgorithm,
    ):
        self.refcount = Atomic[Int](1)
        self.num_tables = _RL_SHARED_STRIPES
        var sk0, sk1 = _rl_random_hash_key()
        self.stripe_k0 = sk0
        self.stripe_k1 = sk1
        var per_table = (
            max_entries + _RL_SHARED_STRIPES - 1
        ) // _RL_SHARED_STRIPES
        if per_table < 16:
            per_table = 16
        var a = alloc(Layout[_RateLimitTable](length=self.num_tables))
        var p = a^.unsafe_leak()
        for i in range(self.num_tables):
            var tk0 = sk0 ^ (UInt64(i + 1) * UInt64(0x9E3779B97F4A7C15))
            var tk1 = sk1 ^ (UInt64(i + 1) * UInt64(0xBF58476D1CE4E5B9))

            def _mk() {
                per_table, rate_per_sec, burst, algorithm, tk0, tk1
            } -> _RateLimitTable:
                return _RateLimitTable(
                    per_table, rate_per_sec, burst, algorithm, tk0, tk1
                )

            p.unsafe_offset(i).unsafe_write(init_with=_mk)
        self.tables = p

    def __deinit__(deinit self):
        for i in range(self.num_tables):
            self.tables.unsafe_offset(i).unsafe_deinit_pointee()
        dealloc(
            Allocation[_RateLimitTable](
                unsafe_owned_ptr=self.tables,
                layout=Layout[_RateLimitTable](length=self.num_tables),
            )
        )


struct _SharedRateLimitStore(Copyable, Deinitable, Movable, Send, Sync):
    """Thread-safe (`Send + Sync`) striped rate-limit store with per-stripe spinlocks and seeded hashing.
    """

    var _ptr: MutPointer[_SharedRateLimitStoreInner, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        max_entries: Int,
        rate_per_sec: Float64,
        burst: Int,
        algorithm: RateLimitAlgorithm,
    ):
        var a = alloc(Layout[_SharedRateLimitStoreInner].single())
        var p = a^.unsafe_leak()

        def _mk() {
            max_entries, rate_per_sec, burst, algorithm
        } -> _SharedRateLimitStoreInner:
            return _SharedRateLimitStoreInner(
                max_entries, rate_per_sec, burst, algorithm
            )

        p.unsafe_write(init_with=_mk)
        self._ptr = p

    @inline(.always)
    def __init__(out self, *, copy: Self):
        _ = copy._ptr[].refcount.fetch_add[ordering=Ordering.relaxed](1)
        self._ptr = copy._ptr

    @inline(.always)
    def __init__(out self, *, deinit move: Self):
        self._ptr = move._ptr

    def __deinit__(deinit self):
        var prev = self._ptr[].refcount.fetch_sub[ordering=Ordering.release](1)
        if prev == 1:
            _ = self._ptr[].refcount.load[ordering=Ordering.acquire]()
            self._ptr.unsafe_deinit_pointee()
            dealloc(
                Allocation[_SharedRateLimitStoreInner](
                    unsafe_owned_ptr=self._ptr,
                    layout=Layout[_SharedRateLimitStoreInner].single(),
                )
            )

    def check(
        self, key_sp: Span[UInt8, _], now_ns: UInt64
    ) -> RateLimitDecision:
        var sh = _rl_siphash13(
            self._ptr[].stripe_k0, self._ptr[].stripe_k1, key_sp
        )
        var stripe = Int(sh & UInt64(_RL_SHARED_STRIPES - 1))
        ref tbl = self._ptr[].tables.unsafe_offset(stripe)[]
        tbl.acquire()
        var dec = tbl.check_key(key_sp, now_ns)
        tbl.release()
        return dec


struct _LocalRateLimitStoreInner(Deinitable, not Movable):
    var refcount: Int
    var table: _RateLimitTable

    def __init__(
        out self,
        max_entries: Int,
        rate_per_sec: Float64,
        burst: Int,
        algorithm: RateLimitAlgorithm,
    ):
        self.refcount = 1
        self.table = _RateLimitTable(
            max_entries, rate_per_sec, burst, algorithm
        )


struct _LocalRateLimitStore(Copyable, Deinitable, Movable):
    """Shard-local (`!Send`) lock-free rate-limit table handle with non-atomic refcounting.
    """

    var _ptr: MutPointer[_LocalRateLimitStoreInner, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        max_entries: Int,
        rate_per_sec: Float64,
        burst: Int,
        algorithm: RateLimitAlgorithm,
    ):
        var a = alloc(Layout[_LocalRateLimitStoreInner].single())
        var p = a^.unsafe_leak()

        def _mk() {
            max_entries, rate_per_sec, burst, algorithm
        } -> _LocalRateLimitStoreInner:
            return _LocalRateLimitStoreInner(
                max_entries, rate_per_sec, burst, algorithm
            )

        p.unsafe_write(init_with=_mk)
        self._ptr = p

    @inline(.always)
    def __init__(out self, *, copy: Self):
        copy._ptr[].refcount += 1
        self._ptr = copy._ptr

    @inline(.always)
    def __init__(out self, *, deinit move: Self):
        self._ptr = move._ptr

    def __deinit__(deinit self):
        self._ptr[].refcount -= 1
        if self._ptr[].refcount == 0:
            self._ptr.unsafe_deinit_pointee()
            dealloc(
                Allocation[_LocalRateLimitStoreInner](
                    unsafe_owned_ptr=self._ptr,
                    layout=Layout[_LocalRateLimitStoreInner].single(),
                )
            )

    @inline(.always)
    def check(
        self, key_sp: Span[UInt8, _], now_ns: UInt64
    ) -> RateLimitDecision:
        return self._ptr[].table.check_key(key_sp, now_ns)


def _write_ip_key_inline(
    addr: SockAddr, mut buf: Array[UInt8, _RL_MAX_KEY_BYTES]
) -> Int:
    """Encodes IPv4/IPv6 octets directly into a fixed stack buffer (`alloc_spy == 0`).
    """
    var clean = addr.unmap_ipv4()
    if case .some(v4) = clean.ipv4_octets():
        buf[0] = UInt8(4)
        for i in range(4):
            buf[1 + i] = v4[i]
        return 5
    if case .some(v6) = clean.ipv6_octets():
        buf[0] = UInt8(6)
        for i in range(16):
            buf[1 + i] = v6[i]
        return 17
    buf[0] = UInt8(0)
    return 1


def _extract_rl_key(
    req: Request,
    config: RateLimitConfig,
    mut buf: Array[UInt8, _RL_MAX_KEY_BYTES],
) -> Int:
    if config.key_kind == RateLimitKeyKind.GLOBAL:
        buf[0] = UInt8(ord("*"))
        return 1

    if config.key_kind == RateLimitKeyKind.HEADER:
        if case .some(hv) = req.headers.get_span(config.header_name):
            var n = (
                len(hv) if len(hv) <= _RL_MAX_KEY_BYTES else _RL_MAX_KEY_BYTES
            )
            for i in range(n):
                buf[i] = hv[i]
            return n
        buf[0] = UInt8(0)
        return 1

    var ip = SockAddr.ipv4(0, 0)
    if case .some(cip) = req.extensions.get[ClientIp]():
        ip = cip[].addr.copy()
    elif case .some(ref ci) = req.connection_info:
        ip = ci.peer_addr()

    var ip_len = _write_ip_key_inline(ip, buf)
    if config.key_kind == RateLimitKeyKind.PATH_AND_IP:
        var psp = req.uri.path_span()
        var avail = _RL_MAX_KEY_BYTES - ip_len
        var take = len(psp) if len(psp) < avail else avail
        for i in range(take):
            buf[ip_len + i] = psp[i]
        return ip_len + take
    return ip_len


def _format_u64_pooled(val: UInt64, mut pool: ResponseScratchPool) -> Bytes:
    if val == 0:
        return Bytes.from_static("0")
    if val == 1:
        return Bytes.from_static("1")
    var tmp = Array[UInt8, 24](fill=UInt8(0))
    var n = 0
    var v = val
    while v > 0:
        tmp[n] = UInt8(ord("0") + Int(v % UInt64(10)))
        v //= UInt64(10)
        n += 1
    var rev = Array[UInt8, 24](fill=UInt8(0))
    for i in range(n):
        rev[i] = tmp[n - 1 - i]
    var sp = Span(rev).unsafe_subspan(offset=0, length=n)
    return pool.copy_bytes_into_slab(sp)


def _attach_rate_limit_headers(
    mut headers: HeaderMap,
    dec: RateLimitDecision,
    mut pool: ResponseScratchPool,
):
    var reset_secs = (dec.reset_after_ns + UInt64(999_999_999)) // UInt64(
        1_000_000_000
    )
    headers.append_validated(
        HeaderId.CUSTOM,
        Bytes.from_static("x-ratelimit-limit"),
        _format_u64_pooled(UInt64(dec.limit), pool),
    )
    headers.append_validated(
        HeaderId.CUSTOM,
        Bytes.from_static("x-ratelimit-remaining"),
        _format_u64_pooled(UInt64(dec.remaining), pool),
    )
    headers.append_validated(
        HeaderId.CUSTOM,
        Bytes.from_static("x-ratelimit-reset"),
        _format_u64_pooled(reset_secs, pool),
    )


struct RateLimitService[S: Service](
    BodyLimitAware,
    Copyable where conforms_to(S, Copyable),
    Deinitable where conforms_to(S, Deinitable),
    Movable,
    Service,
):
    """Shard-local (`!Send`) `perno.resilience` GCRA / TokenBucket rate-limiting middleware (`alloc_spy == 0`).

    Constructed per shard via `RateLimitLayer.layer` / `layer_for_shard` (which is `Send & Sync`).
    Uses a shard-local `LocalRc[ResponseScratchPool]` and either a lock-free shard-local table
    (`shared_across_shards=False`) or a lock-striped `Send & Sync` shared store (`shared_across_shards=True`).
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _inner: Self.S
    var _config: RateLimitConfig
    var _shared_store: Optional[_SharedRateLimitStore]
    var _local_store: Optional[_LocalRateLimitStore]
    var _scratch: LocalRc[ResponseScratchPool]

    def __init__(
        out self,
        var inner: Self.S,
        config: RateLimitConfig,
        var shared_store: Optional[_SharedRateLimitStore],
        var local_store: Optional[_LocalRateLimitStore],
        shard_id: Int = 0,
    ):
        self._inner = inner^
        self._config = config.copy()
        self._shared_store = shared_store^
        self._local_store = local_store^
        self._scratch = LocalRc(
            ResponseScratchPool(slab_size=4096, ring_size=8, shard_id=shard_id)
        )

    def __init__(out self, *, copy: Self) where conforms_to(Self.S, Copyable):
        self._inner = rebind_var[Self.S](
            Pointer(to=copy._inner)
            .unsafe_bitcast[downcast[Self.S, Copyable]]()[]
            .copy()
        )
        self._config = copy._config.copy()
        self._shared_store = copy._shared_store.copy()
        self._local_store = copy._local_store.copy()
        self._scratch = copy._scratch.copy()

    def _run[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        body_limit: Int,
    ) raises HttpError -> Response:
        var key_buf = Array[UInt8, _RL_MAX_KEY_BYTES](fill=UInt8(0))
        var klen = _extract_rl_key(req, self._config, key_buf)
        var ksp = Span(key_buf).unsafe_subspan(offset=0, length=klen)
        var now_ns = io.io_now_ns()
        var dec: RateLimitDecision
        if case .some(ref shared) = self._shared_store:
            dec = shared.check(ksp, now_ns)
        else:
            dec = self._local_store.unsafe_value().check(ksp, now_ns)
        var scratch_ptr = self._scratch.as_mut_ptr()

        if not dec.allowed:
            req.take_body().abort()
            if case .some(ref m) = self._config.metrics:
                m.record_rate_limited(io.io_shard_id())
            var retry_secs = (
                dec.retry_after_ns + UInt64(999_999_999)
            ) // UInt64(1_000_000_000)
            if retry_secs == 0:
                retry_secs = 1
            var hdrs = HeaderMap()
            hdrs.append_validated(
                HeaderId.CONTENT_TYPE,
                Bytes(),
                Bytes.from_static("application/json; charset=utf-8"),
            )
            hdrs.append_validated(
                HeaderId.RETRY_AFTER,
                Bytes(),
                _format_u64_pooled(retry_secs, scratch_ptr[]),
            )
            _attach_rate_limit_headers(hdrs, dec, scratch_ptr[])
            return Response(
                status=StatusCode.TOO_MANY_REQUESTS,
                headers=hdrs^,
                body=Body.from_static(
                    '{"error":{"code":"too_many_requests","message":"too many'
                    ' requests"}}'
                ),
            )

        var resp: Response
        if body_limit >= 0:
            comptime if conforms_to(Self.S, BodyLimitAware):
                resp = (
                    Pointer(to=self._inner)
                    .unsafe_bitcast[downcast[Self.S, BodyLimitAware]]()[]
                    .call_with_body_limit(io, req^, tok, body_limit)
                )
            else:
                resp = _call_inner_sec(self._inner, io, req^, tok)
        else:
            resp = _call_inner_sec(self._inner, io, req^, tok)

        _attach_rate_limit_headers(resp.headers, dec, scratch_ptr[])
        return resp^

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        return self._run(io, req^, tok, -1)

    def call_with_body_limit[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        body_limit: Int,
    ) raises HttpError -> Response:
        return self._run(io, req^, tok, body_limit)

    def on_shard_shutdown[I: Io](mut self, mut io: I):
        self._inner.on_shard_shutdown(io)


struct RateLimitLayer(Copyable, Deinitable, Layer, Movable, Send, Sync):
    """Rate-limiting `Layer` wrapping `perno.resilience.{GcraRateLimiter, TokenBucket}`.
    """

    comptime Wrapped[S: Service] = RateLimitService[S]

    var config: RateLimitConfig
    var _shared_store: Optional[_SharedRateLimitStore]

    def __init__(out self, config: RateLimitConfig = RateLimitConfig()):
        self.config = config.copy()
        if config.shared_across_shards:
            self._shared_store = Optional(
                _SharedRateLimitStore(
                    config.max_entries,
                    config.rate_per_sec,
                    config.burst,
                    config.algorithm,
                )
            )
        else:
            self._shared_store = None

    def __init__(
        out self,
        *,
        rate_per_sec: Float64 = 100.0,
        burst: Int = 20,
        algorithm: RateLimitAlgorithm = RateLimitAlgorithm.GCRA,
        key_kind: RateLimitKeyKind = RateLimitKeyKind.CLIENT_IP,
        var header_name: String = String(),
        max_entries: Int = RATE_LIMIT_DEFAULT_MAX_ENTRIES,
        shared_across_shards: Bool = False,
        var metrics: Optional[MetricsRegistry] = None,
    ):
        var cfg = RateLimitConfig(
            rate_per_sec=rate_per_sec,
            burst=burst,
            algorithm=algorithm,
            key_kind=key_kind,
            header_name=header_name^,
            max_entries=max_entries,
            shared_across_shards=shared_across_shards,
            metrics=metrics^,
        )
        self = Self(cfg)

    def __init__(out self, *, copy: Self):
        self.config = copy.config.copy()
        self._shared_store = copy._shared_store.copy()

    def _build_service[
        S: Service
    ](self, var inner: S, shard_idx: Int) -> RateLimitService[S]:
        if case .some(ref shared) = self._shared_store:
            return RateLimitService[S](
                inner^,
                self.config,
                Optional(shared.copy()),
                None,
                shard_idx,
            )
        var local = _LocalRateLimitStore(
            self.config.max_entries,
            self.config.rate_per_sec,
            self.config.burst,
            self.config.algorithm,
        )
        return RateLimitService[S](
            inner^,
            self.config,
            None,
            Optional(local^),
            shard_idx,
        )

    def layer[S: Service](deinit self, var inner: S) -> RateLimitService[S]:
        return self._build_service(inner^, 0)

    def layer_for_shard[
        S: Service
    ](deinit self, var inner: S, shard_idx: Int) -> RateLimitService[S]:
        return self._build_service(inner^, shard_idx)


# ===-----------------------------------------------------------------------===#
# CsrfLayer & CsrfToken (Fetch Metadata + BREACH XOR-Masked HMAC Double-Submit)
# ===-----------------------------------------------------------------------===#


struct CsrfToken(
    Copyable, Deinitable, Equatable, FromRequestParts, Movable, Send, Writable
):
    """Per-response BREACH-safe XOR-masked CSRF token (`FromRequestParts`)."""

    var token: String
    var _raw_secret: Array[UInt8, 32]

    @doc_hidden
    def __init__(out self, var token: String, raw_secret: Array[UInt8, 32]):
        self.token = token^
        self._raw_secret = raw_secret.copy()

    def __init__(out self, *, copy: Self):
        self.token = copy.token
        self._raw_secret = copy._raw_secret.copy()

    def __deinit__(deinit self):
        secure_zero(Span(self._raw_secret))

    def __eq__(self, other: Self) -> Bool:
        return constant_time_eq(self.token.as_bytes(), other.token.as_bytes())

    def verify_submitted(self, submitted: StringSpan) -> Bool:
        """Explicit helper verifying a masked CSRF token (e.g. from a form or multipart field).
        """
        return _verify_masked_csrf_token(
            Span(self._raw_secret), submitted.as_bytes()
        )

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        if case .some(ptr) = parts.extensions.get[CsrfToken]():
            return ptr[].copy()
        raise Rejection.internal("CsrfLayer is not installed on this route")

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.token)


def verify_csrf_form_token(csrf: CsrfToken, submitted: StringSpan) -> Bool:
    """Verifies a BREACH-masked CSRF token submitted via a form or multipart field.
    """
    return csrf.verify_submitted(submitted)


def _mask_csrf_secret[
    I: Io
](mut io: I, raw32: Span[UInt8, _]) raises WebError -> String:
    var mask = Array[UInt8, 32](fill=UInt8(0))
    try:
        io.io_fill_random(Span(mask))
    except err:
        raise WebError.from_io_error(err, "failed to generate CSRF mask")
    var out = Array[UInt8, 64](fill=UInt8(0))
    for i in range(32):
        out[i] = mask[i]
        out[32 + i] = raw32[i] ^ mask[i]
    var tok = base64url_encode(Span(out))
    secure_zero(Span(mask))
    secure_zero(Span(out))
    return tok^


def _verify_masked_csrf_token(
    expected_raw32: Span[UInt8, _], submitted_b64: Span[UInt8, _]
) -> Bool:
    if len(submitted_b64) == 0 or len(submitted_b64) > 256:
        return False
    var decoded: List[UInt8]
    try:
        decoded = base64url_decode(submitted_b64)
    except:
        return False
    if len(decoded) != 64:
        return False
    var unmasked = Array[UInt8, 32](fill=UInt8(0))
    for i in range(32):
        unmasked[i] = decoded[i] ^ decoded[32 + i]
    var ok = constant_time_eq(Span(unmasked), expected_raw32)
    secure_zero(Span(unmasked))
    return ok


def _sign_csrf_cookie(
    csrf_key: Span[UInt8, _], cookie_name: Span[UInt8, _], raw32: Span[UInt8, _]
) -> String:
    var mac_in = BytesMut(capacity=len(cookie_name) + 1 + 32)
    mac_in.extend(cookie_name)
    mac_in.push(UInt8(0))
    mac_in.extend(raw32)
    var tag = hmac_sha256(csrf_key, mac_in.as_span())
    return String(base64url_encode(raw32), ".", base64url_encode(Span(tag)))


def _verify_csrf_cookie(
    csrf_key: Span[UInt8, _],
    cookie_name: Span[UInt8, _],
    cookie_val: Span[UInt8, _],
) -> Optional[Array[UInt8, 32]]:
    var n = len(cookie_val)
    if n == 0 or n > 256:
        return None
    var dot = -1
    for i in range(n):
        if cookie_val[i] == UInt8(ord(".")):
            dot = i
            break
    if dot <= 0 or dot >= n - 1:
        return None
    var raw_b64 = cookie_val.unsafe_subspan(offset=0, length=dot)
    var tag_b64 = cookie_val.unsafe_subspan(
        offset=dot + 1, length=n - (dot + 1)
    )
    var raw: List[UInt8]
    var tag: List[UInt8]
    try:
        raw = base64url_decode(raw_b64)
        tag = base64url_decode(tag_b64)
    except:
        return None
    if len(raw) != 32 or len(tag) != 32:
        return None
    var mac_in = BytesMut(capacity=len(cookie_name) + 1 + 32)
    mac_in.extend(cookie_name)
    mac_in.push(UInt8(0))
    mac_in.extend(Span(raw))
    if not hmac_sha256_verify(csrf_key, mac_in.as_span(), Span(tag)):
        return None
    var arr = Array[UInt8, 32](fill=UInt8(0))
    for i in range(32):
        arr[i] = raw[i]
    return Optional(arr^)


struct CsrfConfig(Copyable, Deinitable, Movable, Send, Sync):
    """Configuration for `CsrfLayer` (defaults to `__Host-csrf` + `Secure=True`, zero-body-buffering).
    """

    var _csrf_key: SecretKey32
    var cookie_name: String
    var header_name: String
    var form_field_name: String
    var path: String
    var secure: Bool
    var same_site: SameSite
    var require_fetch_metadata: Bool
    var allow_form_body: Bool
    var form_max_bytes: Int
    var emit_response_header: Bool

    def __init__(
        out self,
        master_secret: Span[UInt8, _],
        *,
        var cookie_name: String = String(),
        var header_name: String = String("x-csrf-token"),
        var form_field_name: String = String("_csrf"),
        var path: String = String("/"),
        secure: Bool = True,
        same_site: SameSite = SameSite.Lax,
        require_fetch_metadata: Bool = True,
        allow_form_body: Bool = False,
        form_max_bytes: Int = CSRF_DEFAULT_FORM_MAX_BYTES,
        emit_response_header: Bool = True,
    ) raises WebError:
        var empty_salt = Span[UInt8, ImmStaticOrigin]()
        self._csrf_key = SecretKey32(
            hkdf_derive_key32(
                master_secret, empty_salt, _CSRF_HKDF_INFO.as_bytes()
            )
        )
        if cookie_name.byte_length() == 0:
            self.cookie_name = String("__Host-csrf") if secure else String(
                "csrf"
            )
        else:
            self.cookie_name = cookie_name^
        self.header_name = header_name^
        self.form_field_name = form_field_name^
        self.path = path^
        self.secure = secure
        self.same_site = same_site
        self.require_fetch_metadata = require_fetch_metadata
        self.allow_form_body = allow_form_body
        self.form_max_bytes = (
            form_max_bytes if form_max_bytes
            > 0 else CSRF_DEFAULT_FORM_MAX_BYTES
        )
        self.emit_response_header = emit_response_header
        self.validate()

    def validate(self) raises WebError:
        """Validates RFC 6265 cookie prefix and attribute invariants eagerly."""
        _ = Cookie.create(
            self.cookie_name,
            "v",
            http_only=True,
            secure=self.secure,
            same_site=Optional(self.same_site),
            path=Optional(self.path),
        )

    def __init__(out self, *, copy: Self):
        self._csrf_key = copy._csrf_key.copy()
        self.cookie_name = copy.cookie_name
        self.header_name = copy.header_name
        self.form_field_name = copy.form_field_name
        self.path = copy.path
        self.secure = copy.secure
        self.same_site = copy.same_site
        self.require_fetch_metadata = copy.require_fetch_metadata
        self.allow_form_body = copy.allow_form_body
        self.form_max_bytes = copy.form_max_bytes
        self.emit_response_header = copy.emit_response_header


@inline(.always)
def _is_csrf_safe_method(m: Method) -> Bool:
    return (
        m == Method.GET
        or m == Method.HEAD
        or m == Method.OPTIONS
        or m == Method.TRACE
    )


struct CsrfService[S: Service](
    BodyLimitAware,
    Copyable where conforms_to(S, Copyable),
    Deinitable where conforms_to(S, Deinitable),
    Movable,
    Send where conforms_to(S, Send),
    Service,
):
    """Middleware `Service` enforcing Fetch Metadata & BREACH-safe XOR-masked CSRF protection.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var _inner: Self.S
    var _config: CsrfConfig

    def __init__(out self, var inner: Self.S, config: CsrfConfig):
        self._inner = inner^
        self._config = config.copy()

    def __init__(out self, *, copy: Self) where conforms_to(Self.S, Copyable):
        self._inner = rebind_var[Self.S](
            Pointer(to=copy._inner)
            .unsafe_bitcast[downcast[Self.S, Copyable]]()[]
            .copy()
        )
        self._config = copy._config.copy()

    def _run[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        body_limit: Int,
    ) raises HttpError -> Response:
        var cookies = Cookies()
        try:
            cookies = Cookies.from_headers(req.headers)
        except:
            pass
        var raw_secret_opt: Optional[Array[UInt8, 32]] = None
        if case .some(cval) = cookies.get(self._config.cookie_name):
            raw_secret_opt = _verify_csrf_cookie(
                self._config._csrf_key.as_span(),
                self._config.cookie_name.as_bytes(),
                cval.as_bytes(),
            )

        var need_set_cookie = not Bool(raw_secret_opt)

        if not _is_csrf_safe_method(req.method):
            # 1. Fetch Metadata check when Sec-Fetch-Site is present.
            if self._config.require_fetch_metadata:
                if case .some(sfs) = req.headers.get_span(
                    HeaderId.SEC_FETCH_SITE
                ):
                    var t = trim_ows(sfs)
                    if not (
                        ascii_eq_ignore_case(t, "same-origin")
                        or ascii_eq_ignore_case(t, "none")
                    ):
                        req.take_body().abort()
                        return Rejection.forbidden(
                            "CSRF Fetch Metadata check failed",
                            WebErrorCode.CSRF_FAILED,
                        ).into_response()

            # 2. Signed CSRF cookie MUST already exist and verify.
            guard case .some(secret32) = raw_secret_opt else:
                req.take_body().abort()
                return Rejection.forbidden(
                    "missing or invalid CSRF cookie",
                    WebErrorCode.CSRF_FAILED,
                ).into_response()

            # 3. Verify X-CSRF-Token header (zero body buffering!).
            var candidate_opt: Optional[String] = None
            if ascii_eq_ignore_case(
                self._config.header_name.as_bytes(), "x-csrf-token"
            ):
                if case .some(hv) = req.headers.get_span(HeaderId.X_CSRF_TOKEN):
                    var t = trim_ows(hv)
                    if len(t) > 0:
                        candidate_opt = Optional(String(unsafe_from_utf8=t))
            else:
                if case .some(hv) = req.headers.get_span(
                    self._config.header_name
                ):
                    var t = trim_ows(hv)
                    if len(t) > 0:
                        candidate_opt = Optional(String(unsafe_from_utf8=t))

            # Optional opt-in form-token fallback ONLY for small buffered urlencoded bodies
            # (NEVER buffers streaming or multipart bodies!).
            if (
                not candidate_opt
                and self._config.allow_form_body
                and not req.body.is_stream()
            ):
                if case .some(ct_sp) = req.headers.get_span(
                    HeaderId.CONTENT_TYPE
                ):
                    if is_form_content_type(ct_sp):
                        if case .some(raw_b) = req.body.as_bytes():
                            if len(raw_b) <= self._config.form_max_bytes:
                                try:
                                    var parsed = Form[FormParams].from_bytes(
                                        raw_b.as_span()
                                    )
                                    candidate_opt = parsed.value.get(
                                        self._config.form_field_name
                                    )
                                except:
                                    pass

            guard case .some(ref submitted) = candidate_opt else:
                req.take_body().abort()
                return Rejection.forbidden(
                    "missing CSRF token", WebErrorCode.CSRF_FAILED
                ).into_response()

            if not _verify_masked_csrf_token(
                Span(secret32), submitted.as_bytes()
            ):
                req.take_body().abort()
                return Rejection.forbidden(
                    "invalid CSRF token", WebErrorCode.CSRF_FAILED
                ).into_response()

        var active_secret: Array[UInt8, 32]
        if case .some(s) = raw_secret_opt:
            active_secret = s.copy()
        else:
            active_secret = Array[UInt8, 32](fill=UInt8(0))
            try:
                io.io_fill_random(Span(active_secret))
            except err:
                raise HttpError.from_io_error(
                    err, "failed to generate CSRF secret"
                )

        var masked_token: String
        try:
            masked_token = _mask_csrf_secret(io, Span(active_secret))
        except err:
            raise err.to_http_error()

        var token_copy = masked_token
        _ = req.extensions.insert(CsrfToken(masked_token^, active_secret))

        var resp: Response
        if body_limit >= 0:
            comptime if conforms_to(Self.S, BodyLimitAware):
                resp = (
                    Pointer(to=self._inner)
                    .unsafe_bitcast[downcast[Self.S, BodyLimitAware]]()[]
                    .call_with_body_limit(io, req^, tok, body_limit)
                )
            else:
                resp = _call_inner_sec(self._inner, io, req^, tok)
        else:
            resp = _call_inner_sec(self._inner, io, req^, tok)

        if need_set_cookie:
            var signed_cookie = _sign_csrf_cookie(
                self._config._csrf_key.as_span(),
                self._config.cookie_name.as_bytes(),
                Span(active_secret),
            )
            var hdr_val: String
            try:
                var c = Cookie.create(
                    self._config.cookie_name,
                    signed_cookie,
                    http_only=True,
                    secure=self._config.secure,
                    same_site=Optional(self._config.same_site),
                    path=Optional(self._config.path),
                )
                hdr_val = c.format_set_cookie()
            except err:
                secure_zero(Span(active_secret))
                raise err.to_http_error()
            resp.headers.append(
                HeaderId.SET_COOKIE, Bytes.copy_from(hdr_val.as_bytes())
            )

        if self._config.emit_response_header:
            resp.headers.append_validated(
                HeaderId.X_CSRF_TOKEN,
                Bytes(),
                Bytes.copy_from(token_copy.as_bytes()),
            )
        secure_zero(Span(active_secret))
        return resp^

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        return self._run(io, req^, tok, -1)

    def call_with_body_limit[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        body_limit: Int,
    ) raises HttpError -> Response:
        return self._run(io, req^, tok, body_limit)

    def on_shard_shutdown[I: Io](mut self, mut io: I):
        self._inner.on_shard_shutdown(io)


struct CsrfLayer(Copyable, Deinitable, Layer, Movable, Send, Sync):
    """BREACH-safe CSRF protection `Layer` (Fetch Metadata + XOR-masked HMAC double-submit cookie).
    """

    comptime Wrapped[S: Service] = CsrfService[S]

    var config: CsrfConfig

    def __init__(out self, config: CsrfConfig):
        self.config = config.copy()

    def __init__(out self, *, copy: Self):
        self.config = copy.config.copy()

    def layer[S: Service](deinit self, var inner: S) -> CsrfService[S]:
        return CsrfService[S](inner^, self.config)
