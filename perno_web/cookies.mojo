"""Safe RFC 6265 HTTP cookies (`SameSite`, `Cookie`, `CookieJar`, and `Cookies` extractor)."""

from std.collections import List, Span

from perno.bytes import Bytes
from perno.core.traits import Send
from perno_http.headers import HeaderId, HeaderMap
from perno_http.response import Response
from perno_web.error import Rejection, WebError, WebErrorCode
from perno_web.extract import FromRequestParts, RequestParts


# ===-----------------------------------------------------------------------===#
# SameSite
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct SameSite(
    Defaultable, Equatable, Hashable, Send, TrivialRegisterPassable, Writable
):
    """RFC 6265bis `SameSite` cookie attribute (`Lax`, `Strict`, `None_`)."""

    var code: UInt8

    comptime Lax = Self(0)
    comptime Strict = Self(1)
    comptime None_ = Self(2)

    @inline(.always)
    def __init__(out self):
        self.code = 0

    @inline(.always)
    def as_static_string(self) -> StaticString:
        if self.code == 1:
            return "Strict"
        if self.code == 2:
            return "None"
        return "Lax"

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.as_static_string())


# ===-----------------------------------------------------------------------===#
# RFC 6265 Validation Helpers
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _is_tchar(b: UInt8) -> Bool:
    if b >= UInt8(ord("a")) and b <= UInt8(ord("z")):
        return True
    if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
        return True
    if b >= UInt8(ord("0")) and b <= UInt8(ord("9")):
        return True
    return (
        b == UInt8(ord("!"))
        or b == UInt8(ord("#"))
        or b == UInt8(ord("$"))
        or b == UInt8(ord("%"))
        or b == UInt8(ord("&"))
        or b == UInt8(ord("'"))
        or b == UInt8(ord("*"))
        or b == UInt8(ord("+"))
        or b == UInt8(ord("-"))
        or b == UInt8(ord("."))
        or b == UInt8(ord("^"))
        or b == UInt8(ord("_"))
        or b == UInt8(ord("`"))
        or b == UInt8(ord("|"))
        or b == UInt8(ord("~"))
    )


@inline(.always)
def _is_cookie_octet(b: UInt8) -> Bool:
    """RFC 6265 Section 4.1.1 `cookie-octet`: US-ASCII visible excluding SP, DQUOTE, ',', ';', '\\'.
    """
    if b == 0x21:
        return True
    if b >= 0x23 and b <= 0x2B:
        return True
    if b >= 0x2D and b <= 0x3A:
        return True
    if b >= 0x3C and b <= 0x5B:
        return True
    if b >= 0x5D and b <= 0x7E:
        return True
    return False


def validate_cookie_name(name: Span[UInt8, _]) raises WebError:
    """Validates a cookie name per RFC 6265 Section 4.1.1 (`1*tchar`)."""
    if len(name) == 0:
        raise WebError.simple(
            WebErrorCode.INVALID_COOKIE, "cookie name cannot be empty"
        )
    for i in range(len(name)):
        if not _is_tchar(name[i]):
            raise WebError.simple(
                WebErrorCode.INVALID_COOKIE,
                "invalid character in cookie name",
            )


def validate_cookie_value(val: Span[UInt8, _]) raises WebError:
    """Validates a cookie value per RFC 6265 Section 4.1.1 (`*cookie-octet` or `DQUOTE *cookie-octet DQUOTE`).
    """
    var n = len(val)
    if n == 0:
        return
    var start = 0
    var end = n
    if n >= 2 and val[0] == UInt8(ord('"')) and val[n - 1] == UInt8(ord('"')):
        start = 1
        end = n - 1
    for i in range(start, end):
        if not _is_cookie_octet(val[i]):
            raise WebError.simple(
                WebErrorCode.INVALID_COOKIE,
                "invalid character in cookie value",
            )


def validate_cookie_domain(domain: Span[UInt8, _]) raises WebError:
    var n = len(domain)
    if n == 0:
        raise WebError.simple(
            WebErrorCode.INVALID_COOKIE, "cookie domain cannot be empty"
        )
    for i in range(n):
        var b = domain[i]
        if (
            b <= 0x20
            or b >= 0x7F
            or b == UInt8(ord(";"))
            or b == UInt8(ord(","))
        ):
            raise WebError.simple(
                WebErrorCode.INVALID_COOKIE,
                "invalid character in cookie domain",
            )


def validate_cookie_path(path: Span[UInt8, _]) raises WebError:
    var n = len(path)
    if n == 0:
        raise WebError.simple(
            WebErrorCode.INVALID_COOKIE, "cookie path cannot be empty"
        )
    for i in range(n):
        var b = path[i]
        if b < 0x20 or b >= 0x7F or b == UInt8(ord(";")):
            raise WebError.simple(
                WebErrorCode.INVALID_COOKIE,
                "invalid character in cookie path",
            )


@inline(.always)
def _starts_with_bytes(haystack: Span[UInt8, _], prefix: StaticString) -> Bool:
    var pb = prefix.as_bytes()
    if len(haystack) < len(pb):
        return False
    for i in range(len(pb)):
        if haystack[i] != pb[i]:
            return False
    return True


# ===-----------------------------------------------------------------------===#
# Cookie
# ===-----------------------------------------------------------------------===#


struct Cookie(Copyable, Deinitable, Equatable, Movable, Send, Writable):
    """RFC 6265 HTTP cookie with safe defaults (`http_only=True`, `secure=True`, `SameSite.Lax`, `path="/"`).
    """

    var name: String
    var value: String
    var http_only: Bool
    var secure: Bool
    var same_site: Optional[SameSite]
    var path: Optional[String]
    var domain: Optional[String]
    var max_age: Optional[Int64]

    def __init__(
        out self,
        var name: String,
        var value: String,
        http_only: Bool = True,
        secure: Bool = True,
        same_site: Optional[SameSite] = Optional(SameSite.Lax),
        var path: Optional[String] = Optional(String("/")),
        var domain: Optional[String] = None,
        max_age: Optional[Int64] = None,
    ):
        self.name = name^
        self.value = value^
        self.http_only = http_only
        self.secure = secure
        self.same_site = same_site
        self.path = path^
        self.domain = domain^
        self.max_age = max_age

    def __init__(out self, *, copy: Self):
        self.name = copy.name
        self.value = copy.value
        self.http_only = copy.http_only
        self.secure = copy.secure
        self.same_site = copy.same_site
        self.path = copy.path.copy()
        self.domain = copy.domain.copy()
        self.max_age = copy.max_age

    @staticmethod
    def create(
        name: StringSpan,
        value: StringSpan,
        http_only: Bool = True,
        secure: Bool = True,
        same_site: Optional[SameSite] = Optional(SameSite.Lax),
        var path: Optional[String] = Optional(String("/")),
        var domain: Optional[String] = None,
        max_age: Optional[Int64] = None,
    ) raises WebError -> Self:
        """Constructs and validates a `Cookie` enforcing RFC 6265, prefix, and `SameSite.None` rules.
        """
        var c = Self(
            name=String(name),
            value=String(value),
            http_only=http_only,
            secure=secure,
            same_site=same_site,
            path=path^,
            domain=domain^,
            max_age=max_age,
        )
        c.validate()
        return c^

    @staticmethod
    def removal(
        name: StringSpan,
        var path: Optional[String] = Optional(String("/")),
        var domain: Optional[String] = None,
        secure: Bool = True,
        http_only: Bool = True,
        same_site: Optional[SameSite] = Optional(SameSite.Lax),
    ) raises WebError -> Self:
        """Constructs a validated removal `Cookie` (`value=""`, `max_age=0`)."""
        return Self.create(
            name=name,
            value="",
            http_only=http_only,
            secure=secure,
            same_site=same_site,
            path=path^,
            domain=domain^,
            max_age=Optional(Int64(0)),
        )

    def with_http_only(deinit self, http_only: Bool) -> Self:
        var out = self^
        out.http_only = http_only
        return out^

    def with_secure(deinit self, secure: Bool) -> Self:
        var out = self^
        out.secure = secure
        return out^

    def with_same_site(deinit self, same_site: Optional[SameSite]) -> Self:
        var out = self^
        out.same_site = same_site
        return out^

    def with_path(deinit self, var path: Optional[String]) -> Self:
        var out = self^
        out.path = path^
        return out^

    def with_domain(deinit self, var domain: Optional[String]) -> Self:
        var out = self^
        out.domain = domain^
        return out^

    def with_max_age(deinit self, max_age: Optional[Int64]) -> Self:
        var out = self^
        out.max_age = max_age
        return out^

    def validate(self) raises WebError:
        """Validates RFC 6265 syntax, `__Host-`/`__Secure-` prefixes, and `SameSite.None` + `Secure`.
        """
        var nb = self.name.as_bytes()
        validate_cookie_name(nb)
        validate_cookie_value(self.value.as_bytes())
        if case .some(ref d) = self.domain:
            validate_cookie_domain(d.as_bytes())
        if case .some(ref p) = self.path:
            validate_cookie_path(p.as_bytes())

        if _starts_with_bytes(nb, "__Host-"):
            if not self.secure:
                raise WebError.simple(
                    WebErrorCode.INVALID_COOKIE,
                    "__Host- cookie requires secure=True",
                )
            if Bool(self.domain):
                raise WebError.simple(
                    WebErrorCode.INVALID_COOKIE,
                    "__Host- cookie must not set Domain",
                )
            var is_root_path = False
            if case .some(ref p) = self.path:
                is_root_path = p == "/"
            if not is_root_path:
                raise WebError.simple(
                    WebErrorCode.INVALID_COOKIE,
                    "__Host- cookie requires path='/'",
                )
        elif _starts_with_bytes(nb, "__Secure-"):
            if not self.secure:
                raise WebError.simple(
                    WebErrorCode.INVALID_COOKIE,
                    "__Secure- cookie requires secure=True",
                )

        if case .some(ss) = self.same_site:
            if ss == SameSite.None_ and not self.secure:
                raise WebError.simple(
                    WebErrorCode.INVALID_COOKIE,
                    "SameSite=None requires secure=True",
                )

    def format_set_cookie(self) raises WebError -> String:
        """Validates and serializes this cookie as a `Set-Cookie` header value.
        """
        self.validate()
        var out = String(self.name, "=", self.value)
        if case .some(ref p) = self.path:
            out += "; Path="
            out += p
        if case .some(ref d) = self.domain:
            out += "; Domain="
            out += d
        if case .some(ma) = self.max_age:
            out += "; Max-Age="
            out += String(ma)
        if self.secure:
            out += "; Secure"
        if self.http_only:
            out += "; HttpOnly"
        if case .some(ss) = self.same_site:
            out += "; SameSite="
            out += String(ss.as_static_string())
        return out^

    def __eq__(self, other: Self) -> Bool:
        return (
            self.name == other.name
            and self.value == other.value
            and self.http_only == other.http_only
            and self.secure == other.secure
            and self.same_site == other.same_site
            and self.path == other.path
            and self.domain == other.domain
            and self.max_age == other.max_age
        )

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.name, "=", self.value)


# ===-----------------------------------------------------------------------===#
# CookieJar
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct _CookiePair(Copyable, Deinitable, Equatable, Movable, Send):
    var name: String
    var value: String

    def __eq__(self, other: Self) -> Bool:
        return self.name == other.name and self.value == other.value


struct CookieJar(Copyable, Defaultable, Deinitable, Movable, Send):
    """Incoming cookie lookup + outgoing `Set-Cookie` mutation bag (never comma-folded).
    """

    var _incoming: List[_CookiePair]
    var _outgoing: List[Cookie]

    def __init__(out self):
        self._incoming = List[_CookiePair]()
        self._outgoing = List[Cookie]()

    def __init__(out self, *, copy: Self):
        self._incoming = copy._incoming.copy()
        self._outgoing = copy._outgoing.copy()

    def _add_incoming(mut self, var name: String, var value: String):
        for i in range(len(self._incoming)):
            if self._incoming[i].name == name:
                self._incoming[i].value = value^
                return
        self._incoming.append(_CookiePair(name^, value^))

    def get(self, name: StringSpan) -> Optional[String]:
        """Returns the effective cookie value (pending outgoing override or incoming).
        """
        var n_str = String(name)
        var i = len(self._outgoing) - 1
        while i >= 0:
            if self._outgoing[i].name == n_str:
                if (
                    self._outgoing[i].max_age == Optional(Int64(0))
                    and self._outgoing[i].value.byte_length() == 0
                ):
                    return None
                return Optional(self._outgoing[i].value)
            i -= 1
        for j in range(len(self._incoming)):
            if self._incoming[j].name == n_str:
                return Optional(self._incoming[j].value)
        return None

    def get_incoming(self, name: StringSpan) -> Optional[String]:
        var n_str = String(name)
        for i in range(len(self._incoming)):
            if self._incoming[i].name == n_str:
                return Optional(self._incoming[i].value)
        return None

    def contains(self, name: StringSpan) -> Bool:
        return Bool(self.get(name))

    def incoming_len(self) -> Int:
        return len(self._incoming)

    def outgoing_len(self) -> Int:
        return len(self._outgoing)

    def add(mut self, var cookie: Cookie) raises WebError:
        """Validates and queues `cookie` as an outgoing `Set-Cookie` header."""
        cookie.validate()
        for i in range(len(self._outgoing)):
            if (
                self._outgoing[i].name == cookie.name
                and self._outgoing[i].path == cookie.path
                and self._outgoing[i].domain == cookie.domain
            ):
                self._outgoing[i] = cookie^
                return
        self._outgoing.append(cookie^)

    def remove(
        mut self,
        name: StringSpan,
        var path: Optional[String] = Optional(String("/")),
        var domain: Optional[String] = None,
        secure: Bool = True,
    ) raises WebError:
        """Queues a `Set-Cookie` removal (`value=""`, `Max-Age=0`)."""
        var c = Cookie.removal(
            name=name,
            path=path^,
            domain=domain^,
            secure=secure,
        )
        self.add(c^)

    def apply(self, mut headers: HeaderMap) raises WebError:
        """Appends each outgoing cookie as a separate `Set-Cookie` header (never comma-folding).
        """
        for i in range(len(self._outgoing)):
            var encoded = self._outgoing[i].format_set_cookie()
            try:
                headers.append(
                    HeaderId.SET_COOKIE,
                    Bytes.copy_from(encoded.as_bytes()),
                )
            except err:
                raise WebError.from_http_error(err)

    def apply_to(self, mut resp: Response) raises WebError:
        """Appends all outgoing `Set-Cookie` headers onto `resp.headers`."""
        self.apply(resp.headers)


# ===-----------------------------------------------------------------------===#
# Cookies Extractor (FromRequestParts)
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _trim_ows[
    mut: Bool, //, origin: Origin[mut=mut]
](sp: Span[UInt8, origin]) -> Span[UInt8, origin]:
    var start = 0
    var end = len(sp)
    while start < end and (sp[start] == 0x20 or sp[start] == 0x09):
        start += 1
    while end > start and (sp[end - 1] == 0x20 or sp[end - 1] == 0x09):
        end -= 1
    return sp.unsafe_subspan(offset=start, length=end - start)


def _parse_cookie_header_into(
    raw: Span[UInt8, _], mut jar: CookieJar, strict: Bool
) raises WebError:
    var n = len(raw)
    var pos = 0
    while pos < n:
        var semi = pos
        while semi < n and raw[semi] != UInt8(ord(";")):
            semi += 1
        var pair = _trim_ows(raw.unsafe_subspan(offset=pos, length=semi - pos))
        pos = semi + 1
        if len(pair) == 0:
            if strict:
                raise WebError.simple(
                    WebErrorCode.INVALID_COOKIE, "empty cookie pair"
                )
            continue
        var eq = -1
        for i in range(len(pair)):
            if pair[i] == UInt8(ord("=")):
                eq = i
                break
        if eq <= 0:
            if strict:
                raise WebError.simple(
                    WebErrorCode.INVALID_COOKIE, "malformed cookie pair"
                )
            continue
        var k_sp = _trim_ows(pair.unsafe_subspan(offset=0, length=eq))
        var v_sp = _trim_ows(
            pair.unsafe_subspan(offset=eq + 1, length=len(pair) - (eq + 1))
        )
        try:
            validate_cookie_name(k_sp)
            validate_cookie_value(v_sp)
        except err:
            if strict:
                raise err^
            continue
        var v_unq = v_sp
        if (
            len(v_unq) >= 2
            and v_unq[0] == UInt8(ord('"'))
            and v_unq[len(v_unq) - 1] == UInt8(ord('"'))
        ):
            v_unq = v_unq.unsafe_subspan(offset=1, length=len(v_unq) - 2)
        jar._add_incoming(
            String(unsafe_from_utf8=k_sp),
            String(unsafe_from_utf8=v_unq),
        )


struct Cookies(
    Copyable, Defaultable, Deinitable, FromRequestParts, Movable, Send, Sized
):
    """`FromRequestParts` extractor parsing all `Cookie` request headers into a `CookieJar`.
    """

    var jar: CookieJar

    @inline(.always)
    def __init__(out self):
        self.jar = CookieJar()

    @inline(.always)
    def __init__(out self, var jar: CookieJar):
        self.jar = jar^

    def __init__(out self, *, copy: Self):
        self.jar = copy.jar.copy()

    @staticmethod
    def from_headers(
        headers: HeaderMap, strict: Bool = False
    ) raises Rejection -> Self:
        var raw_list = List[Bytes]()
        headers.get_all_into(HeaderId.COOKIE, raw_list)
        var jar = CookieJar()
        for i in range(len(raw_list)):
            try:
                _parse_cookie_header_into(raw_list[i].as_span(), jar, strict)
            except err:
                raise err^.into_rejection()
        return Self(jar^)

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        return Self.from_headers(parts.headers, strict=False)

    @inline(.always)
    def get(self, name: StringSpan) -> Optional[String]:
        return self.jar.get(name)

    @inline(.always)
    def contains(self, name: StringSpan) -> Bool:
        return self.jar.contains(name)

    @inline(.always)
    def __len__(self) -> Int:
        return self.jar.incoming_len()

    @inline(.always)
    def into_jar(deinit self) -> CookieJar:
        return self.jar^
