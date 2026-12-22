"""Zero-crypto-duplication JWT claims decoding via `perno_web.auth.VerifiedJwt` + `mojn`.

Delegates 100% of JWT cryptographic verification (`HS256`/`EdDSA`, `alg`
allowlist, `exp`/`nbf`/`iat` clock checks, `iss`/`aud`, `kid` rotation) to core
`perno_web.auth.VerifiedJwt`, then decodes `verified.claims_bytes()` directly
with `mojn.from_json[T, validate_utf8=True]` — enabling `@__annotation(json_attr.*)`
and polymorphic RFC 7519 claims such as `aud: OneOf[String, List[String]]`.
"""

from mojn import ParseLimits, from_json
from perno.bytes import Bytes
from perno.spi import EagerIo, Send
from perno_http import StatusCode
from perno_web import (
    FromRequestParts,
    Rejection,
    RequestParts,
    WebErrorCode,
)
from perno_web.auth import JwtHeader, VerifiedJwt
from perno_web.spi import OpenApiInput, RouteSchema, SchemaRegistry

from .error import fill_hash_seed


def decode_jwt_claims[
    T: Deinitable & Movable
](
    verified: VerifiedJwt,
    *,
    limits: ParseLimits = ParseLimits.web(),
) raises Rejection -> T:
    """Decodes `verified.claims_bytes()` into `T` using `mojn.from_json[T, validate_utf8=True]`.

    Raises `401 UNAUTHORIZED` (`WebErrorCode.INVALID_TOKEN`) if the verified JWT
    payload does not conform to `T`.
    """
    var raw = verified.claims_bytes()
    if len(raw) == 0:
        raise Rejection(
            status=StatusCode.UNAUTHORIZED,
            code=WebErrorCode.INVALID_TOKEN,
            message="empty jwt claims payload",
            www_authenticate=Optional(String("Bearer")),
        )
    try:
        return from_json[T, validate_utf8=True](raw, limits=limits)
    except err:
        raise Rejection(
            status=StatusCode.UNAUTHORIZED,
            code=WebErrorCode.INVALID_TOKEN,
            message="invalid jwt claims",
            detail=err.message.copy(),
            www_authenticate=Optional(String("Bearer")),
        )


struct MojnJwtClaims[T: Deinitable & Movable](
    Copyable where conforms_to(T, Copyable),
    Deinitable,
    FromRequestParts,
    Movable,
    OpenApiInput,
    Send where conforms_to(T, Send),
):
    """`FromRequestParts` extractor verifying a Bearer JWT via `VerifiedJwt` and decoding `T` with `mojn`.

    Ideal for OIDC/JWT claim structs using `@__annotation(json_attr.*)` or
    polymorphic fields such as `aud: OneOf[String, List[String]]`.
    """

    var header: JwtHeader
    var claims: Self.T
    var raw_claims: Bytes

    def __init__(
        out self,
        var header: JwtHeader,
        var claims: Self.T,
        var raw_claims: Bytes,
    ):
        self.header = header^
        self.claims = claims^
        self.raw_claims = raw_claims^

    def __init__(out self, *, deinit move: Self):
        self.header = move.header^
        self.claims = move.claims^
        self.raw_claims = move.raw_claims^

    def __init__(out self, *, copy: Self) where conforms_to(Self.T, Copyable):
        self.header = copy.header.copy()
        self.claims = copy.claims.copy()
        self.raw_claims = copy.raw_claims.copy()

    @inline(.always)
    def into_claims(deinit self) -> Self.T:
        return self.claims^

    @staticmethod
    def openapi_input(mut reg: SchemaRegistry, mut route: RouteSchema):
        _ = reg
        route.security_bearer = True

    @staticmethod
    def from_request_parts(mut parts: RequestParts) raises Rejection -> Self:
        var verified = VerifiedJwt.from_request_parts(parts)
        var hash_seed: UInt64
        if case .some(var wio) = parts.io_opt():
            hash_seed = fill_hash_seed(wio)
        else:
            var eager = EagerIo()
            hash_seed = fill_hash_seed(eager)
        var limits = ParseLimits.web(
            max_depth=parts.limits.json_max_depth,
            max_bytes=max(len(verified.claims_bytes()) + 64, 1024),
            hash_seed=hash_seed,
        )
        var decoded = decode_jwt_claims[Self.T](verified, limits=limits)
        return Self(
            verified.header.copy(),
            decoded^,
            verified.claims_owned(),
        )
