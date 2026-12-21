"""Authentication extractors & pure-Mojo JWT (`BearerAuth`, `ApiKeyAuth`, `JwtAuth`, `JwtVerifier`, `JwtSigner`).

Implements RFC 6750 Bearer extraction, constant-time API key authentication,
and RFC 7515 / RFC 7519 JWT verification & signing (`HS256` and `EdDSA` over
pure-Mojo Ed25519/SHA-512) with mandatory `alg` allowlists rejecting `alg=none`,
DST-deterministic `io.io_wall_now_ns()` claim validation, `kid` key rings, and
`VerifiedJwt.claims_bytes()` for zero-duplication `perno_web_mojn` integration.
"""

from std.collections import Array, List, Span
from std.memory import Pointer

from perno.bytes import Bytes, BytesMut, validate_utf8
from perno.spi import Send, Sync, constant_time_eq, secure_zero
from perno_http import HeaderId, StatusCode
from perno_http.spi import ascii_eq_ignore_case, trim_ows
from perno_web._crypto import (
    SecretKey32,
    base64url_decode,
    base64url_encode,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    hmac_sha256,
    hmac_sha256_verify,
)
from perno_web._openapi_schema import OpenApiInput, RouteSchema, SchemaRegistry
from perno_web.error import Rejection, WebError, WebErrorCode
from perno_web.extract import FromRequestParts, RequestParts
from perno_web.json import (
    JsonReader,
    JsonWriter,
    read_json_value,
    write_json_value,
)


comptime JWT_DEFAULT_MAX_BYTES: Int = 16 * 1024
comptime JWT_DEFAULT_LEEWAY_SECS: UInt64 = 60
comptime JWT_MAX_LEEWAY_SECS: UInt64 = 300


# ===-----------------------------------------------------------------------===#
# BearerAuth (Strict RFC 6750)
# ===-----------------------------------------------------------------------===#


struct BearerAuth(
    Copyable,
    Deinitable,
    Equatable,
    FromRequestParts,
    Movable,
    OpenApiInput,
    Send,
    Writable,
):
    """Strict RFC 6750 `Authorization: Bearer <token>` `FromRequestParts` extractor.
    """

    var token: String

    @inline(.always)
    def __init__(out self, var token: String):
        self.token = token^

    def __init__(out self, *, copy: Self):
        self.token = copy.token

    def __eq__(self, other: Self) -> Bool:
        return self.token == other.token

    @inline(.always)
    def as_bytes(self) -> Span[UInt8, origin_of(self)]:
        return Span[UInt8, origin_of(self)](
            unsafe_ptr=self.token.unsafe_ptr().unsafe_origin_cast[
                origin_of(self)
            ](),
            length=self.token.byte_length(),
        )

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        var auth_opt = parts.headers.get_span(HeaderId.AUTHORIZATION)
        guard case .some(raw) = auth_opt else:
            raise Rejection.unauthorized_bearer(
                "missing Authorization header", WebErrorCode.UNAUTHORIZED
            )
        var sp = trim_ows(raw)
        if len(sp) < 8:
            raise Rejection.unauthorized_bearer(
                "invalid Bearer authorization header",
                WebErrorCode.INVALID_TOKEN,
            )
        var prefix = sp.unsafe_subspan(offset=0, length=6)
        if not ascii_eq_ignore_case(prefix, "bearer") or sp[6] != UInt8(
            ord(" ")
        ):
            raise Rejection.unauthorized_bearer(
                "expected Bearer authentication scheme",
                WebErrorCode.INVALID_TOKEN,
            )
        var tok_sp = sp.unsafe_subspan(offset=7, length=len(sp) - 7)
        if len(tok_sp) == 0:
            raise Rejection.unauthorized_bearer(
                "empty Bearer token", WebErrorCode.INVALID_TOKEN
            )
        # RFC 6750 §2.1 `b64token` characters: ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" / "="
        for i in range(len(tok_sp)):
            var b = tok_sp[i]
            var ok = (
                (b >= UInt8(ord("A")) and b <= UInt8(ord("Z")))
                or (b >= UInt8(ord("a")) and b <= UInt8(ord("z")))
                or (b >= UInt8(ord("0")) and b <= UInt8(ord("9")))
                or b == UInt8(ord("-"))
                or b == UInt8(ord("."))
                or b == UInt8(ord("_"))
                or b == UInt8(ord("~"))
                or b == UInt8(ord("+"))
                or b == UInt8(ord("/"))
                or b == UInt8(ord("="))
            )
            if not ok:
                raise Rejection.unauthorized_bearer(
                    "invalid character in Bearer token",
                    WebErrorCode.INVALID_TOKEN,
                )
        return Self(String(unsafe_from_utf8=tok_sp))

    @staticmethod
    def openapi_input(mut reg: SchemaRegistry, mut route: RouteSchema):
        _ = reg
        route.security_bearer = True

    def write_to(self, mut writer: Some[Writer]):
        writer.write("BearerAuth(<redacted>)")


# ===-----------------------------------------------------------------------===#
# ApiKeyConfig & ApiKeyAuth[header_name] (Constant-Time Comparison)
# ===-----------------------------------------------------------------------===#


struct ApiKeyConfig(Copyable, Defaultable, Deinitable, Movable, Send, Sync):
    """App-state key set for constant-time `ApiKeyAuth` verification."""

    var _keys: List[List[UInt8]]

    def __init__(out self):
        self._keys = List[List[UInt8]]()

    def __init__(out self, *, copy: Self):
        self._keys = List[List[UInt8]](capacity=len(copy._keys))
        for i in range(len(copy._keys)):
            self._keys.append(copy._keys[i].copy())

    def __deinit__(deinit self):
        for i in range(len(self._keys)):
            secure_zero(Span(self._keys[i]))

    def add_key(mut self, key: StringSpan):
        var b = key.as_bytes()
        var buf = List[UInt8](capacity=len(b))
        for i in range(len(b)):
            buf.append(b[i])
        self._keys.append(buf^)

    @staticmethod
    def single(key: StringSpan) -> Self:
        var cfg = Self()
        cfg.add_key(key)
        return cfg^

    def verify(self, candidate: Span[UInt8, _]) -> Bool:
        """Verifies `candidate` against all configured keys without short-circuiting.
        """
        var matched = False
        for i in range(len(self._keys)):
            if constant_time_eq(Span(self._keys[i]), candidate):
                matched = True
        return matched


struct ApiKeyAuth[header_name: StaticString = "x-api-key"](
    Copyable,
    Deinitable,
    Equatable,
    FromRequestParts,
    Movable,
    OpenApiInput,
    Send,
    Writable,
):
    """`FromRequestParts` API key extractor with automatic constant-time `ApiKeyConfig` validation.
    """

    var key: String

    @inline(.always)
    def __init__(out self, var key: String):
        self.key = key^

    def __init__(out self, *, copy: Self):
        self.key = copy.key

    def __eq__(self, other: Self) -> Bool:
        return constant_time_eq(self.key.as_bytes(), other.key.as_bytes())

    def verify_against(self, expected: Span[UInt8, _]) -> Bool:
        """Compares the extracted key against `expected` in constant time."""
        return constant_time_eq(self.key.as_bytes(), expected)

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        var hdr_opt = parts.headers.get(Self.header_name)
        guard case .some(raw) = hdr_opt else:
            raise Rejection.unauthorized(
                "missing API key header", WebErrorCode.UNAUTHORIZED
            )
        var sp = trim_ows(raw.as_span())
        if len(sp) == 0 or not validate_utf8(sp):
            raise Rejection.unauthorized(
                "invalid API key header", WebErrorCode.INVALID_TOKEN
            )
        # If ApiKeyConfig is registered in app state, verify automatically in constant time.
        var cfg_ptr = parts._find_app_state[ApiKeyConfig]()
        if case .some(ptr) = cfg_ptr:
            if not ptr[].verify(sp):
                raise Rejection.unauthorized(
                    "invalid API key", WebErrorCode.INVALID_TOKEN
                )
        return Self(String(unsafe_from_utf8=sp))

    @staticmethod
    def openapi_input(mut reg: SchemaRegistry, mut route: RouteSchema):
        _ = reg
        route.security_api_key_header = Optional(String(Self.header_name))

    def write_to(self, mut writer: Some[Writer]):
        writer.write("ApiKeyAuth(<redacted>)")


# ===-----------------------------------------------------------------------===#
# JWT Core Types (`JwtAlgorithm`, `JwtHeader`, `VerifiedJwt`, `JwtVerifier`)
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct JwtAlgorithm(
    Copyable,
    Defaultable,
    Equatable,
    Hashable,
    Movable,
    Send,
    Sync,
    TrivialRegisterPassable,
    Writable,
):
    """Supported JWT signature algorithms (explicitly excludes `alg=none`)."""

    var code: UInt8

    comptime HS256 = Self(1)
    comptime EDDSA = Self(2)

    @inline(.always)
    def __init__(out self):
        self.code = 1

    @inline(.always)
    def as_static_string(self) -> StaticString:
        if self.code == 1:
            return "HS256"
        if self.code == 2:
            return "EdDSA"
        return "UNKNOWN"

    @staticmethod
    def parse(s: Span[UInt8, _]) -> Optional[Self]:
        if s == "HS256".as_bytes():
            return Optional(Self.HS256)
        if s == "EdDSA".as_bytes():
            return Optional(Self.EDDSA)
        return None

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.as_static_string())


struct JwtHeader(Copyable, Defaultable, Deinitable, Equatable, Movable, Send):
    """Decoded JOSE header from a verified JWT."""

    var alg: JwtAlgorithm
    var typ: Optional[String]
    var kid: Optional[String]

    def __init__(
        out self,
        alg: JwtAlgorithm = JwtAlgorithm.HS256,
        var typ: Optional[String] = None,
        var kid: Optional[String] = None,
    ):
        self.alg = alg
        self.typ = typ^
        self.kid = kid^

    def __init__(out self, *, copy: Self):
        self.alg = copy.alg
        self.typ = copy.typ.copy()
        self.kid = copy.kid.copy()

    def __eq__(self, other: Self) -> Bool:
        return (
            self.alg == other.alg
            and self.typ == other.typ
            and self.kid == other.kid
        )


@fieldwise_init
struct StandardJwtClaims(Defaultable, Deinitable, Movable, Send):
    """RFC 7519 registered JWT claims subset."""

    var sub: Optional[String]
    var iss: Optional[String]
    var aud: Optional[String]
    var exp: Optional[Int64]
    var nbf: Optional[Int64]
    var iat: Optional[Int64]
    var jti: Optional[String]

    def __init__(out self):
        self.sub = None
        self.iss = None
        self.aud = None
        self.exp = None
        self.nbf = None
        self.iat = None
        self.jti = None


struct JwtValidationConfig(Copyable, Deinitable, Movable, Send, Sync):
    """Security validation policy for `JwtVerifier` / `JwtKeyRing`."""

    var allow_hs256: Bool
    var allow_eddsa: Bool
    var require_exp: Bool
    var validate_nbf: Bool
    var validate_iat: Bool
    var leeway_secs: UInt64
    var expected_iss: Optional[String]
    var expected_aud: Optional[String]
    var max_token_bytes: Int

    def __init__(
        out self,
        *,
        allow_hs256: Bool = False,
        allow_eddsa: Bool = False,
        require_exp: Bool = True,
        validate_nbf: Bool = True,
        validate_iat: Bool = False,
        leeway_secs: UInt64 = JWT_DEFAULT_LEEWAY_SECS,
        var expected_iss: Optional[String] = None,
        var expected_aud: Optional[String] = None,
        max_token_bytes: Int = JWT_DEFAULT_MAX_BYTES,
    ):
        self.allow_hs256 = allow_hs256
        self.allow_eddsa = allow_eddsa
        self.require_exp = require_exp
        self.validate_nbf = validate_nbf
        self.validate_iat = validate_iat
        self.leeway_secs = (
            leeway_secs if leeway_secs
            <= JWT_MAX_LEEWAY_SECS else JWT_MAX_LEEWAY_SECS
        )
        self.expected_iss = expected_iss^
        self.expected_aud = expected_aud^
        self.max_token_bytes = (
            max_token_bytes if max_token_bytes > 0 else JWT_DEFAULT_MAX_BYTES
        )

    def __init__(out self, *, copy: Self):
        self.allow_hs256 = copy.allow_hs256
        self.allow_eddsa = copy.allow_eddsa
        self.require_exp = copy.require_exp
        self.validate_nbf = copy.validate_nbf
        self.validate_iat = copy.validate_iat
        self.leeway_secs = copy.leeway_secs
        self.expected_iss = copy.expected_iss.copy()
        self.expected_aud = copy.expected_aud.copy()
        self.max_token_bytes = copy.max_token_bytes


struct VerifiedJwt(
    Copyable, Deinitable, FromRequestParts, Movable, OpenApiInput, Send
):
    """Cryptographically verified JWT exposing raw validated UTF-8 claims bytes.

    Used directly by handlers, `JwtAuth[Claims]`, and `perno_web_mojn`
    (`MojnJwtClaims[T]`) with zero duplicate cryptographic verification.
    """

    var header: JwtHeader
    var _claims: Bytes

    def __init__(out self, var header: JwtHeader, var claims: Bytes):
        self.header = header^
        self._claims = claims^

    def __init__(out self, *, copy: Self):
        self.header = copy.header.copy()
        self._claims = copy._claims.copy()

    @inline(.always)
    def claims_bytes(self) -> Span[UInt8, origin_of(self)]:
        """Returns a zero-copy view of the verified UTF-8 JSON claims payload.
        """
        return self._claims.as_span()

    @inline(.always)
    def claims_owned(self) -> Bytes:
        """Returns a ref-counted copy of the verified UTF-8 JSON claims `Bytes`.
        """
        return self._claims.copy()

    def decode_claims[
        Claims: Deinitable & Movable
    ](self, max_depth: Int = 64) raises Rejection -> Claims:
        """Decodes the verified claims JSON payload into `Claims` via `perno_web.json`.
        """
        var reader = JsonReader(self._claims.as_span(), max_depth=max_depth)
        var val = read_json_value[Claims](reader, 0)
        reader.expect_eof()
        return val^

    @staticmethod
    def openapi_input(mut reg: SchemaRegistry, mut route: RouteSchema):
        _ = reg
        route.security_bearer = True

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        var bearer = BearerAuth.from_request_parts(parts)
        var verifier_ptr = parts._find_app_state[JwtKeyRing]()
        guard case .some(vptr) = verifier_ptr else:
            raise Rejection.internal(
                "JwtKeyRing verifier not registered in app state"
            )
        guard case .some(wall_ns) = parts.try_wall_now_ns() else:
            raise Rejection.internal(
                "wall clock unavailable for JWT verification"
            )
        var wall_secs = Int64(wall_ns // UInt64(1_000_000_000))
        if wall_secs <= 0:
            raise Rejection.internal(
                "wall clock unavailable for JWT verification"
            )
        return vptr[].verify_token(bearer.as_bytes(), wall_secs)


trait JwtVerifier(Copyable & Deinitable & Send & Sync):
    """Pluggable JWT signature and registered-claims verifier."""

    def verify_token(
        self, token: Span[UInt8, _], wall_now_secs: Int64
    ) raises Rejection -> VerifiedJwt:
        ...


# ===-----------------------------------------------------------------------===#
# Minimal RFC 7515/7519 JSON Header & Claims Inspector (Handles String & Array aud)
# ===-----------------------------------------------------------------------===#


struct _RawJwtHeader(Defaultable, Deinitable, Movable):
    var alg: Optional[String]
    var typ: Optional[String]
    var kid: Optional[String]

    def __init__(out self):
        self.alg = None
        self.typ = None
        self.kid = None


def _parse_and_validate_registered_claims(
    payload: Span[UInt8, _],
    config: JwtValidationConfig,
    wall_now_secs: Int64,
) raises Rejection:
    """Validates `exp`, `nbf`, `iat`, `iss`, and `aud` (string or array of strings).
    """
    var r = JsonReader(payload, max_depth=32)
    r.consume_byte(UInt8(ord("{")))
    var has_exp = False
    var exp_val: Int64 = 0
    var has_nbf = False
    var nbf_val: Int64 = 0
    var has_iat = False
    var iat_val: Int64 = 0
    var iss_val: Optional[String] = None
    var aud_vals = List[String]()

    if r.peek_non_ws() == Optional(UInt8(ord("}"))):
        r.consume_byte(UInt8(ord("}")))
    else:
        while True:
            var key = r.read_string()
            r.consume_byte(UInt8(ord(":")))
            var pb_opt = r.peek_non_ws()
            guard case .some(pb) = pb_opt else:
                raise Rejection.unauthorized_bearer(
                    "unexpected EOF in JWT claims", WebErrorCode.INVALID_TOKEN
                )
            if key == "exp":
                exp_val = r.read_i64()
                has_exp = True
            elif key == "nbf":
                nbf_val = r.read_i64()
                has_nbf = True
            elif key == "iat":
                iat_val = r.read_i64()
                has_iat = True
            elif key == "iss":
                if pb == UInt8(ord("n")):
                    r.read_null()
                else:
                    iss_val = Optional(r.read_string())
            elif key == "aud":
                if pb == UInt8(ord('"')):
                    aud_vals.append(r.read_string())
                elif pb == UInt8(ord("[")):
                    r.consume_byte(UInt8(ord("[")))
                    if r.peek_non_ws() == Optional(UInt8(ord("]"))):
                        r.consume_byte(UInt8(ord("]")))
                    else:
                        while True:
                            aud_vals.append(r.read_string())
                            if r.peek_non_ws() == Optional(UInt8(ord("]"))):
                                r.consume_byte(UInt8(ord("]")))
                                break
                            r.consume_byte(UInt8(ord(",")))
                elif pb == UInt8(ord("n")):
                    r.read_null()
                else:
                    raise Rejection.unauthorized_bearer(
                        "invalid aud claim type", WebErrorCode.INVALID_TOKEN
                    )
            else:
                r.skip_value()
            if r.peek_non_ws() == Optional(UInt8(ord("}"))):
                r.consume_byte(UInt8(ord("}")))
                break
            r.consume_byte(UInt8(ord(",")))
    r.expect_eof()

    var leeway = Int64(config.leeway_secs)
    if config.require_exp and not has_exp:
        raise Rejection.unauthorized_bearer(
            "missing required exp claim", WebErrorCode.INVALID_TOKEN
        )
    var needs_clock = (
        has_exp
        or (has_nbf and config.validate_nbf)
        or (has_iat and config.validate_iat)
    )
    if needs_clock and wall_now_secs <= 0:
        raise Rejection.internal(
            "wall clock unavailable for JWT time-claim validation"
        )
    if has_exp:
        # Token expired if wall_now_secs >= exp + leeway (or > exp + leeway; RFC 7519 §4.1.4 says >= exp).
        if wall_now_secs >= exp_val + leeway:
            raise Rejection.unauthorized_bearer(
                "token has expired", WebErrorCode.INVALID_TOKEN
            )
    if has_nbf and config.validate_nbf:
        if wall_now_secs + leeway < nbf_val:
            raise Rejection.unauthorized_bearer(
                "token is not yet valid", WebErrorCode.INVALID_TOKEN
            )
    if has_iat and config.validate_iat:
        if iat_val > wall_now_secs + leeway:
            raise Rejection.unauthorized_bearer(
                "token issued in the future", WebErrorCode.INVALID_TOKEN
            )

    if case .some(ref exp_iss) = config.expected_iss:
        guard case .some(ref got_iss) = iss_val else:
            raise Rejection.unauthorized_bearer(
                "missing required iss claim", WebErrorCode.INVALID_TOKEN
            )
        if not constant_time_eq(got_iss.as_bytes(), exp_iss.as_bytes()):
            raise Rejection.unauthorized_bearer(
                "invalid token issuer", WebErrorCode.INVALID_TOKEN
            )

    if case .some(ref exp_aud) = config.expected_aud:
        var found = False
        for i in range(len(aud_vals)):
            if constant_time_eq(aud_vals[i].as_bytes(), exp_aud.as_bytes()):
                found = True
        if not found:
            raise Rejection.unauthorized_bearer(
                "invalid token audience", WebErrorCode.INVALID_TOKEN
            )


# ===-----------------------------------------------------------------------===#
# JwtKeyRing (Built-In HS256 & EdDSA Verifier) + JwtSigner
# ===-----------------------------------------------------------------------===#


struct _Hs256KeyEntry(Copyable, Deinitable, Movable, Send, Sync):
    var kid: String
    var secret: List[UInt8]

    def __init__(out self, var kid: String, secret: Span[UInt8, _]):
        self.kid = kid^
        self.secret = List[UInt8](capacity=len(secret))
        for i in range(len(secret)):
            self.secret.append(secret[i])

    def __init__(out self, *, copy: Self):
        self.kid = copy.kid
        self.secret = copy.secret.copy()

    def __deinit__(deinit self):
        secure_zero(Span(self.secret))


struct _EdDsaKeyEntry(Copyable, Deinitable, Movable, Send, Sync):
    var kid: String
    var pubkey: Array[UInt8, 32]

    def __init__(out self, var kid: String, pubkey: Array[UInt8, 32]):
        self.kid = kid^
        self.pubkey = pubkey.copy()

    def __init__(out self, *, copy: Self):
        self.kid = copy.kid
        self.pubkey = copy.pubkey.copy()


struct JwtKeyRing(JwtVerifier):
    """Built-in pure-Mojo JWT verifier supporting `HS256` and `EdDSA` (`Ed25519`) with `kid` key rotation.
    """

    var config: JwtValidationConfig
    var _hs256_keys: List[_Hs256KeyEntry]
    var _eddsa_keys: List[_EdDsaKeyEntry]

    def __init__(out self, config: JwtValidationConfig = JwtValidationConfig()):
        self.config = config.copy()
        self._hs256_keys = List[_Hs256KeyEntry]()
        self._eddsa_keys = List[_EdDsaKeyEntry]()

    def __init__(out self, *, copy: Self):
        self.config = copy.config.copy()
        self._hs256_keys = copy._hs256_keys.copy()
        self._eddsa_keys = copy._eddsa_keys.copy()

    @staticmethod
    def hs256(
        secret: Span[UInt8, _],
        kid: StringSpan = "",
        config: JwtValidationConfig = JwtValidationConfig(),
    ) -> Self:
        var cfg = config.copy()
        cfg.allow_hs256 = True
        var ring = Self(cfg)
        ring.add_hs256_key(secret, kid)
        return ring^

    @staticmethod
    def eddsa(
        pubkey32: Array[UInt8, 32],
        kid: StringSpan = "",
        config: JwtValidationConfig = JwtValidationConfig(),
    ) -> Self:
        var cfg = config.copy()
        cfg.allow_eddsa = True
        var ring = Self(cfg)
        ring.add_eddsa_key(pubkey32, kid)
        return ring^

    def add_hs256_key(mut self, secret: Span[UInt8, _], kid: StringSpan = ""):
        self.config.allow_hs256 = True
        self._hs256_keys.append(_Hs256KeyEntry(String(kid), secret))

    def add_eddsa_key(
        mut self, pubkey32: Array[UInt8, 32], kid: StringSpan = ""
    ):
        self.config.allow_eddsa = True
        self._eddsa_keys.append(_EdDsaKeyEntry(String(kid), pubkey32))

    def verify_token(
        self, token: Span[UInt8, _], wall_now_secs: Int64
    ) raises Rejection -> VerifiedJwt:
        var n = len(token)
        if n == 0 or n > self.config.max_token_bytes:
            raise Rejection.unauthorized_bearer(
                "token empty or exceeds max_token_bytes",
                WebErrorCode.INVALID_TOKEN,
            )

        # Locate exact two '.' separators (3 compact JWS segments).
        var dot1 = -1
        var dot2 = -1
        for i in range(n):
            if token[i] == UInt8(ord(".")):
                if dot1 < 0:
                    dot1 = i
                elif dot2 < 0:
                    dot2 = i
                else:
                    raise Rejection.unauthorized_bearer(
                        "malformed JWT segment count",
                        WebErrorCode.INVALID_TOKEN,
                    )
        if dot1 <= 0 or dot2 <= dot1 + 1 or dot2 >= n - 1:
            raise Rejection.unauthorized_bearer(
                "malformed JWT compact serialization",
                WebErrorCode.INVALID_TOKEN,
            )

        var hdr_b64 = token.unsafe_subspan(offset=0, length=dot1)
        var pay_b64 = token.unsafe_subspan(
            offset=dot1 + 1, length=dot2 - (dot1 + 1)
        )
        var sig_b64 = token.unsafe_subspan(
            offset=dot2 + 1, length=n - (dot2 + 1)
        )
        var signing_input = token.unsafe_subspan(offset=0, length=dot2)

        var hdr_raw: List[UInt8]
        try:
            hdr_raw = base64url_decode(hdr_b64)
        except:
            raise Rejection.unauthorized_bearer(
                "invalid JWT header base64url", WebErrorCode.INVALID_TOKEN
            )
        if not validate_utf8(Span(hdr_raw)):
            raise Rejection.unauthorized_bearer(
                "invalid UTF-8 in JWT header", WebErrorCode.INVALID_TOKEN
            )

        var raw_hdr: _RawJwtHeader
        try:
            var hr = JsonReader(Span(hdr_raw), max_depth=8)
            raw_hdr = read_json_value[_RawJwtHeader](hr, 0)
            hr.expect_eof()
        except:
            raise Rejection.unauthorized_bearer(
                "malformed JWT header JSON", WebErrorCode.INVALID_TOKEN
            )

        guard case .some(ref alg_str) = raw_hdr.alg else:
            raise Rejection.unauthorized_bearer(
                "missing JWT alg header", WebErrorCode.INVALID_TOKEN
            )
        if ascii_eq_ignore_case(alg_str.as_bytes(), "none"):
            raise Rejection.unauthorized_bearer(
                "alg=none is forbidden", WebErrorCode.INVALID_TOKEN
            )
        var alg_opt = JwtAlgorithm.parse(alg_str.as_bytes())
        guard case .some(alg) = alg_opt else:
            raise Rejection.unauthorized_bearer(
                "unsupported JWT algorithm", WebErrorCode.INVALID_TOKEN
            )

        if alg == JwtAlgorithm.HS256 and not self.config.allow_hs256:
            raise Rejection.unauthorized_bearer(
                "JWT algorithm HS256 not allowed", WebErrorCode.INVALID_TOKEN
            )
        if alg == JwtAlgorithm.EDDSA and not self.config.allow_eddsa:
            raise Rejection.unauthorized_bearer(
                "JWT algorithm EdDSA not allowed", WebErrorCode.INVALID_TOKEN
            )

        var sig_raw: List[UInt8]
        try:
            sig_raw = base64url_decode(sig_b64)
        except:
            raise Rejection.unauthorized_bearer(
                "invalid JWT signature base64url", WebErrorCode.INVALID_TOKEN
            )

        var sig_valid = False
        if alg == JwtAlgorithm.HS256:
            if len(sig_raw) != 32:
                raise Rejection.unauthorized_bearer(
                    "invalid HS256 signature length",
                    WebErrorCode.INVALID_TOKEN,
                )
            for i in range(len(self._hs256_keys)):
                ref entry = self._hs256_keys[i]
                if case .some(ref want_kid) = raw_hdr.kid:
                    if entry.kid != want_kid:
                        continue
                if hmac_sha256_verify(
                    Span(entry.secret), signing_input, Span(sig_raw)
                ):
                    sig_valid = True
                    break
        else:
            if len(sig_raw) != 64:
                raise Rejection.unauthorized_bearer(
                    "invalid EdDSA signature length",
                    WebErrorCode.INVALID_TOKEN,
                )
            for i in range(len(self._eddsa_keys)):
                ref entry = self._eddsa_keys[i]
                if case .some(ref want_kid) = raw_hdr.kid:
                    if entry.kid != want_kid:
                        continue
                if ed25519_verify(
                    Span(entry.pubkey), signing_input, Span(sig_raw)
                ):
                    sig_valid = True
                    break

        if not sig_valid:
            raise Rejection.unauthorized_bearer(
                "invalid JWT signature", WebErrorCode.INVALID_TOKEN
            )

        var pay_raw: List[UInt8]
        try:
            pay_raw = base64url_decode(pay_b64)
        except:
            raise Rejection.unauthorized_bearer(
                "invalid JWT payload base64url", WebErrorCode.INVALID_TOKEN
            )
        if not validate_utf8(Span(pay_raw)):
            raise Rejection.unauthorized_bearer(
                "invalid UTF-8 in JWT claims", WebErrorCode.INVALID_TOKEN
            )

        try:
            _parse_and_validate_registered_claims(
                Span(pay_raw), self.config, wall_now_secs
            )
        except rej:
            if (
                rej.status == StatusCode.UNAUTHORIZED
                or rej.status == StatusCode.INTERNAL_SERVER_ERROR
            ):
                raise rej^
            raise Rejection.unauthorized_bearer(
                "invalid JWT claims JSON", WebErrorCode.INVALID_TOKEN
            )

        var hdr = JwtHeader(
            alg=alg,
            typ=raw_hdr.typ.copy(),
            kid=raw_hdr.kid.copy(),
        )
        return VerifiedJwt(hdr^, Bytes.copy_from(Span(pay_raw)))


struct JwtSigner(Deinitable, Movable, Send):
    """Pure-Mojo JWT signer supporting `HS256` and `EdDSA` (`Ed25519`), wiping secret key material on drop.
    """

    var alg: JwtAlgorithm
    var kid: Optional[String]
    var _secret: List[UInt8]

    def __init__(
        out self,
        alg: JwtAlgorithm,
        secret: Span[UInt8, _],
        var kid: Optional[String] = None,
    ):
        self.alg = alg
        self.kid = kid^
        self._secret = List[UInt8](capacity=len(secret))
        for i in range(len(secret)):
            self._secret.append(secret[i])

    def __deinit__(deinit self):
        secure_zero(Span(self._secret))

    @staticmethod
    def hs256(secret: Span[UInt8, _], kid: StringSpan = "") -> Self:
        var k: Optional[String] = (
            Optional(String(kid)) if kid.byte_length() > 0 else None
        )
        return Self(JwtAlgorithm.HS256, secret, k^)

    @staticmethod
    def eddsa(
        seed32: Span[UInt8, _], kid: StringSpan = ""
    ) raises WebError -> Self:
        if len(seed32) != 32:
            raise WebError.simple(
                WebErrorCode.INVALID_TOKEN,
                "Ed25519 signing seed must be 32 bytes",
            )
        var k: Optional[String] = (
            Optional(String(kid)) if kid.byte_length() > 0 else None
        )
        return Self(JwtAlgorithm.EDDSA, seed32, k^)

    def ed25519_public_key_bytes(self) raises WebError -> Array[UInt8, 32]:
        if self.alg != JwtAlgorithm.EDDSA:
            raise WebError.simple(
                WebErrorCode.INVALID_TOKEN,
                "public key is only available for EdDSA signers",
            )
        try:
            return ed25519_public_key(Span(self._secret))
        except:
            raise WebError.simple(
                WebErrorCode.INVALID_TOKEN,
                "failed to derive Ed25519 public key",
            )

    def sign_claims_json(
        self, claims_json: Span[UInt8, _]
    ) raises WebError -> String:
        var hdr_bm = BytesMut(capacity=64)
        var w = JsonWriter(
            Pointer(to=hdr_bm).unsafe_origin_cast[MutUntrackedOrigin]()
        )
        w.begin_object()
        w.key("alg")
        w.write_static_str(self.alg.as_static_string())
        w.key("typ")
        w.write_static_str("JWT")
        if case .some(ref k) = self.kid:
            w.key("kid")
            w.write_str(k)
        w.end_object()

        var hdr_b64 = base64url_encode(hdr_bm.as_span())
        var pay_b64 = base64url_encode(claims_json)
        var signing_input = String(hdr_b64, ".", pay_b64)

        var sig_b64: String
        if self.alg == JwtAlgorithm.HS256:
            var mac = hmac_sha256(Span(self._secret), signing_input.as_bytes())
            sig_b64 = base64url_encode(Span(mac))
        else:
            var sig: Array[UInt8, 64]
            try:
                sig = ed25519_sign(Span(self._secret), signing_input.as_bytes())
            except:
                raise WebError.simple(
                    WebErrorCode.INVALID_TOKEN, "Ed25519 signing failed"
                )
            sig_b64 = base64url_encode(Span(sig))

        return String(signing_input, ".", sig_b64)

    def sign[Claims: Movable](self, claims: Claims) raises WebError -> String:
        var bm = BytesMut(capacity=256)
        var w = JsonWriter(
            Pointer(to=bm).unsafe_origin_cast[MutUntrackedOrigin]()
        )
        write_json_value(claims, w)
        return self.sign_claims_json(bm.as_span())


# ===-----------------------------------------------------------------------===#
# JwtAuth[Claims] (`FromRequestParts` Extractor)
# ===-----------------------------------------------------------------------===#


struct JwtAuth[Claims: Deinitable & Movable = StandardJwtClaims](
    Deinitable, FromRequestParts, Movable, OpenApiInput
):
    """`FromRequestParts` extractor verifying a Bearer JWT via `JwtKeyRing` state and decoding `Claims`.
    """

    var header: JwtHeader
    var claims: Self.Claims
    var raw_claims: Bytes

    def __init__(
        out self,
        var header: JwtHeader,
        var claims: Self.Claims,
        var raw_claims: Bytes,
    ):
        self.header = header^
        self.claims = claims^
        self.raw_claims = raw_claims^

    def __init__(out self, *, deinit move: Self):
        self.header = move.header^
        self.claims = move.claims^
        self.raw_claims = move.raw_claims^

    @staticmethod
    def openapi_input(mut reg: SchemaRegistry, mut route: RouteSchema):
        _ = reg
        route.security_bearer = True

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        var verified = VerifiedJwt.from_request_parts(parts)
        var claims = verified.decode_claims[Self.Claims]()
        return Self(
            verified.header.copy(),
            claims^,
            verified.claims_owned(),
        )
