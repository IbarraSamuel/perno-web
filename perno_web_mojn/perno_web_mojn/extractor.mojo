"""Typed `Mojn[T]` and `MojnPretty[T]` extractors and pooled HTTP responses."""

from std.builtin.rebind import downcast, rebind_var
from std.collections import Span

from mojn import ParseLimits, from_json
from perno.bytes import Bytes, BytesMut
from perno.spi import Io, Send
from perno_http import Body, HeaderId, HeaderMap, Response, StatusCode
from perno_web import (
    FromRequest,
    IntoResponse,
    Rejection,
    RequestParts,
    WebErrorCode,
)
from perno_web.spi import (
    OpenApiInput,
    OpenApiOutput,
    OpenApiSchema,
    PooledIntoResponse,
    ResponseScratchPool,
    RouteSchema,
    SchemaRegistry,
    check_content_length_and_collect,
    is_json_content_type,
)

from .error import fill_hash_seed, map_json_error_to_rejection
from .schema import register_mojn_schema
from .sink import write_mojn_pretty_to_bytes_mut, write_mojn_to_bytes_mut


struct Mojn[T: Deinitable & Movable](
    Copyable where conforms_to(T, Copyable),
    Defaultable where conforms_to(T, Defaultable),
    Deinitable,
    FromRequest,
    IntoResponse,
    Movable,
    OpenApiInput,
    OpenApiOutput,
    OpenApiSchema,
    PooledIntoResponse,
    Send where conforms_to(T, Send),
):
    """Typed JSON extractor and pooled response backed by `mojn` v0.3.

    - Strictly enforces `application/json` / `+json` `Content-Type` (`415`),
      `RequestParts.effective_json_limit()` (`413`), `parts.limits.json_max_depth`
      (`400`), RFC 8259 + strict UTF-8 validation (`400`), and missing-field
      validation (`422`).
    - Seeds `ParseLimits.web(..., hash_seed=...)` from `io.io_fill_random(...)`
      for deterministic `SimProactor` DST (`LD-5`) and HashDoS protection.
    - Serializes directly into `ResponseScratchPool`'s `BytesMut` slabs via
      `mojn.ByteBufferSink` (`alloc_spy == 0` in steady state).
    """

    var value: Self.T

    @inline(.always)
    def __init__(out self) where conforms_to(Self.T, Defaultable):
        var v = downcast[Self.T, Defaultable & Deinitable & Movable]()
        self.value = rebind_var[Self.T](v^)

    @inline(.always)
    def __init__(out self, var value: Self.T):
        self.value = value^

    @inline(.always)
    def into_value(deinit self) -> Self.T:
        return self.value^

    @staticmethod
    def from_bytes(
        data: Span[UInt8, _],
        *,
        limits: ParseLimits = ParseLimits.web(),
    ) raises Rejection -> Self:
        """Deserializes strict UTF-8 RFC 8259 JSON bytes into `Mojn[T]`."""
        if len(data) == 0:
            raise Rejection.bad_request(
                "empty json body", WebErrorCode.INVALID_JSON
            )
        try:
            var parsed = from_json[Self.T, validate_utf8=True](
                data, limits=limits
            )
            return Self(parsed^)
        except err:
            raise map_json_error_to_rejection(err)

    @staticmethod
    def from_request[
        I: Io
    ](
        mut io: I, mut parts: RequestParts, var body: Body
    ) raises Rejection -> Self:
        var valid_ct = False
        if case .some(ct_sp) = parts.headers.get_span(HeaderId.CONTENT_TYPE):
            valid_ct = is_json_content_type(ct_sp)
        if not valid_ct:
            body^.abort()
            raise Rejection.unsupported_media_type(
                "expected Content-Type: application/json"
            )
        var limit = parts.effective_json_limit()
        var raw = check_content_length_and_collect(io, parts, body^, limit)
        var seed = fill_hash_seed(io)
        var limits = ParseLimits.web(
            max_depth=parts.limits.json_max_depth,
            max_bytes=limit,
            hash_seed=seed,
        )
        return Self.from_bytes(raw.as_span(), limits=limits)

    @inline(.always)
    def write_into_buf(self, mut buf: BytesMut, initial_hint: Int = 0):
        """Serializes `self.value` directly into `buf` via `ByteBufferSink`."""
        write_mojn_to_bytes_mut(self.value, buf, initial_hint=initial_hint)

    def into_response_pooled(
        deinit self, mut pool: ResponseScratchPool
    ) -> Response:
        var slab = pool.acquire_slab(4096)
        write_mojn_to_bytes_mut(self.value, slab[])
        var n = len(slab[])
        var body_bytes = slab[].split_to(n).freeze()
        var hdrs = HeaderMap()
        hdrs.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/json; charset=utf-8"),
        )
        return Response(
            status=StatusCode.OK,
            headers=hdrs^,
            body=Body.full(body_bytes^),
        )

    def into_response(deinit self) -> Response:
        var buf = BytesMut(capacity=256)
        write_mojn_to_bytes_mut(self.value, buf)
        var body_bytes = buf^.freeze()
        var hdrs = HeaderMap()
        hdrs.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/json; charset=utf-8"),
        )
        return Response(
            status=StatusCode.OK,
            headers=hdrs^,
            body=Body.full(body_bytes^),
        )

    @staticmethod
    def openapi_schema(mut reg: SchemaRegistry) -> String:
        return register_mojn_schema[Self.T](reg)

    @staticmethod
    def openapi_input(mut reg: SchemaRegistry, mut route: RouteSchema):
        route.set_request_body(
            "application/json", register_mojn_schema[Self.T](reg), True
        )

    @staticmethod
    def openapi_output(mut reg: SchemaRegistry, mut route: RouteSchema):
        route.set_response(
            "application/json; charset=utf-8",
            register_mojn_schema[Self.T](reg),
            status=200,
        )


struct MojnPretty[T: Deinitable & Movable, indent: Int = 2](
    Copyable where conforms_to(T, Copyable),
    Defaultable where conforms_to(T, Defaultable),
    Deinitable,
    IntoResponse,
    Movable,
    OpenApiOutput,
    OpenApiSchema,
    PooledIntoResponse,
    Send where conforms_to(T, Send),
):
    """Pretty-printed JSON response wrapper using `mojn.write_json_pretty_to_sink`.
    """

    var value: Self.T

    @inline(.always)
    def __init__(out self) where conforms_to(Self.T, Defaultable):
        var v = downcast[Self.T, Defaultable & Deinitable & Movable]()
        self.value = rebind_var[Self.T](v^)

    @inline(.always)
    def __init__(out self, var value: Self.T):
        self.value = value^

    @inline(.always)
    def into_value(deinit self) -> Self.T:
        return self.value^

    @inline(.always)
    def write_into_buf(self, mut buf: BytesMut, initial_hint: Int = 0):
        write_mojn_pretty_to_bytes_mut(
            self.value, buf, indent=Self.indent, initial_hint=initial_hint
        )

    def into_response_pooled(
        deinit self, mut pool: ResponseScratchPool
    ) -> Response:
        var slab = pool.acquire_slab(4096)
        write_mojn_pretty_to_bytes_mut(self.value, slab[], indent=Self.indent)
        var n = len(slab[])
        var body_bytes = slab[].split_to(n).freeze()
        var hdrs = HeaderMap()
        hdrs.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/json; charset=utf-8"),
        )
        return Response(
            status=StatusCode.OK,
            headers=hdrs^,
            body=Body.full(body_bytes^),
        )

    def into_response(deinit self) -> Response:
        var buf = BytesMut(capacity=256)
        write_mojn_pretty_to_bytes_mut(self.value, buf, indent=Self.indent)
        var body_bytes = buf^.freeze()
        var hdrs = HeaderMap()
        hdrs.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/json; charset=utf-8"),
        )
        return Response(
            status=StatusCode.OK,
            headers=hdrs^,
            body=Body.full(body_bytes^),
        )

    @staticmethod
    def openapi_schema(mut reg: SchemaRegistry) -> String:
        return register_mojn_schema[Self.T](reg)

    @staticmethod
    def openapi_output(mut reg: SchemaRegistry, mut route: RouteSchema):
        route.set_response(
            "application/json; charset=utf-8",
            register_mojn_schema[Self.T](reg),
            status=200,
        )
