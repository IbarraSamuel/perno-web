"""Deterministic `Io`-seeded hash seeding and `mojn.JsonError` -> `perno_web.Rejection` mapping."""

from std.collections import Array, Span

from mojn import JsonError, JsonErrorKind
from perno.spi import Io
from perno_http import StatusCode
from perno_web import Rejection, WebErrorCode

comptime _FALLBACK_HASH_SEED: UInt64 = 0x9E3779B97F4A7C15


@inline(.always)
def fill_hash_seed[I: Io](mut io: I) -> UInt64:
    """Draws a non-zero 64-bit `KeyIndex` hash seed via `io.io_fill_random(...)`.

    - Deterministic under `SimProactor` DST (`LD-5`).
    - OS-CSPRNG-backed on live proactors (`arc4random_buf` / `getrandom`).
    - Zero heap allocations (uses an inline 8-byte stack `Array`).
    """
    var raw = Array[UInt8, 8](fill=UInt8(0))
    try:
        io.io_fill_random(Span(raw))
        var seed: UInt64 = 0
        for i in range(8):
            seed |= UInt64(raw[i]) << UInt64(i * 8)
        return seed if seed != 0 else UInt64(1)
    except:
        return _FALLBACK_HASH_SEED


def map_json_error_to_rejection(err: JsonError) -> Rejection:
    """Maps `mojn.JsonError` to a structured `perno_web.Rejection`.

    Status mapping:
    - `.missing_field` -> `422 Unprocessable Content` (`WebErrorCode.INVALID_JSON`)
    - `.limit_exceeded` -> `413 Payload Too Large` (`WebErrorCode.PAYLOAD_TOO_LARGE`)
    - `.syntax`, `.invalid_utf8`, `.max_depth`, `.type_mismatch`,
      `.range_overflow`, `.unknown_field`, `.invalid_pointer`,
      `.pointer_not_found`, `.io` -> `400 Bad Request` (`WebErrorCode.INVALID_JSON`)

    Wire responses emit only the safe static `message` (never leaking raw
    offsets or internal paths to untrusted clients); full `mojn` diagnostics
    (`line:col` and field path) are preserved in `Rejection.detail`.
    """
    match err.kind:
        case .missing_field:
            return Rejection(
                status=StatusCode.UNPROCESSABLE_CONTENT,
                code=WebErrorCode.INVALID_JSON,
                message="missing required json field",
                detail=err.message.copy(),
            )
        case .limit_exceeded:
            return Rejection(
                status=StatusCode.PAYLOAD_TOO_LARGE,
                code=WebErrorCode.PAYLOAD_TOO_LARGE,
                message="json payload exceeds limit",
                detail=err.message.copy(),
            )
        case .max_depth:
            return Rejection(
                status=StatusCode.BAD_REQUEST,
                code=WebErrorCode.INVALID_JSON,
                message="json max depth exceeded",
                detail=err.message.copy(),
            )
        case .invalid_utf8:
            return Rejection(
                status=StatusCode.BAD_REQUEST,
                code=WebErrorCode.INVALID_JSON,
                message="invalid utf-8 in json body",
                detail=err.message.copy(),
            )
        case .type_mismatch:
            return Rejection(
                status=StatusCode.BAD_REQUEST,
                code=WebErrorCode.INVALID_JSON,
                message="json type mismatch",
                detail=err.message.copy(),
            )
        case .range_overflow:
            return Rejection(
                status=StatusCode.BAD_REQUEST,
                code=WebErrorCode.INVALID_JSON,
                message="json value out of range",
                detail=err.message.copy(),
            )
        case .unknown_field:
            return Rejection(
                status=StatusCode.BAD_REQUEST,
                code=WebErrorCode.INVALID_JSON,
                message="unknown json field",
                detail=err.message.copy(),
            )
        case .invalid_pointer:
            return Rejection(
                status=StatusCode.BAD_REQUEST,
                code=WebErrorCode.INVALID_JSON,
                message="invalid json pointer",
                detail=err.message.copy(),
            )
        case .pointer_not_found:
            return Rejection(
                status=StatusCode.BAD_REQUEST,
                code=WebErrorCode.INVALID_JSON,
                message="json pointer not found",
                detail=err.message.copy(),
            )
        case _:
            return Rejection(
                status=StatusCode.BAD_REQUEST,
                code=WebErrorCode.INVALID_JSON,
                message="invalid json syntax",
                detail=err.message.copy(),
            )
