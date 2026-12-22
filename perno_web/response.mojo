"""HTTP response primitives, `PooledIntoResponse`, `Html`, `Redirect`, `WithStatus`, and `WebLimitsConfig`."""

from std.builtin.rebind import downcast, rebind_var
from std.collections import Span

from perno import StopToken
from perno.bytes import Bytes, BytesMut
from perno.spi import Io, Send, Sync
from perno_http import (
    Body,
    HeaderId,
    HeaderMap,
    HttpError,
    Request,
    Response,
    StatusCode,
)
from perno_http.spi import validate_header_value
from perno_web._openapi_schema import (
    OpenApiOutput,
    RouteSchema,
    SchemaRegistry,
    describe_response,
)
from perno_web.error import IntoResponse, Rejection, WebError, WebErrorCode
from perno_web.scratch import ResponseScratchPool


# ===-----------------------------------------------------------------------===#
# WebLimitsConfig (Default Security & Body Size Caps)
# ===-----------------------------------------------------------------------===#


struct WebLimitsConfig(
    Copyable, Defaultable, Movable, Send, TrivialRegisterPassable
):
    """Centralized security and size limits for `perno_web` extractors and parsers.
    """

    var max_body_bytes: Int
    var json_max_bytes: Int
    var json_max_depth: Int
    var form_max_bytes: Int
    var form_max_fields: Int
    var multipart_max_bytes: Int
    var multipart_max_parts: Int
    var multipart_max_part_headers: Int
    var multipart_max_part_header_bytes: Int
    var multipart_max_field_bytes: Int
    var ndjson_max_line_bytes: Int
    var ndjson_max_items: Int
    var ndjson_max_total_bytes: Int

    @inline(.always)
    def __init__(
        out self,
        max_body_bytes: Int = 4 * 1024 * 1024,
        json_max_bytes: Int = 2 * 1024 * 1024,
        json_max_depth: Int = 64,
        form_max_bytes: Int = 2 * 1024 * 1024,
        form_max_fields: Int = 1024,
        multipart_max_bytes: Int = 32 * 1024 * 1024,
        multipart_max_parts: Int = 128,
        multipart_max_part_headers: Int = 32,
        multipart_max_part_header_bytes: Int = 8192,
        multipart_max_field_bytes: Int = 1024 * 1024,
        ndjson_max_line_bytes: Int = 1024 * 1024,
        ndjson_max_items: Int = 100_000,
        ndjson_max_total_bytes: Int = 32 * 1024 * 1024,
    ):
        self.max_body_bytes = max_body_bytes
        self.json_max_bytes = json_max_bytes
        self.json_max_depth = json_max_depth
        self.form_max_bytes = form_max_bytes
        self.form_max_fields = form_max_fields
        self.multipart_max_bytes = multipart_max_bytes
        self.multipart_max_parts = multipart_max_parts
        self.multipart_max_part_headers = multipart_max_part_headers
        self.multipart_max_part_header_bytes = multipart_max_part_header_bytes
        self.multipart_max_field_bytes = multipart_max_field_bytes
        self.ndjson_max_line_bytes = ndjson_max_line_bytes
        self.ndjson_max_items = ndjson_max_items
        self.ndjson_max_total_bytes = ndjson_max_total_bytes


# ===-----------------------------------------------------------------------===#
# Internal Middleware Propagation & Pooled Response Traits
# ===-----------------------------------------------------------------------===#


trait PooledIntoResponse(IntoResponse):
    """Opt-in response serialization directly into a shard-local `ResponseScratchPool` (`alloc_spy == 0`).
    """

    def into_response_pooled(
        deinit self, mut pool: ResponseScratchPool
    ) -> Response:
        ...


trait BodyLimitAware(Movable):
    """Internal zero-alloc body-limit propagation across `perno_web` middleware stacks.
    """

    def call_with_body_limit[
        I: Io
    ](
        mut self,
        mut io: I,
        var req: Request,
        tok: StopToken,
        body_limit: Int,
    ) raises HttpError -> Response:
        ...


@fieldwise_init
struct _DeferHeadBodyStrip(
    Copyable, Defaultable, Movable, Send, Sync, TrivialRegisterPassable
):
    """Internal `Request.extensions` marker set by `CompressionLayer` on `HEAD` requests.

    Tells `RouterService` to defer `HEAD -> GET` body stripping so outer
    `CompressionLayer` can compute accurate `Content-Encoding`, `Content-Length`,
    `Vary`, and weakened `ETag` headers before stripping the body.
    """

    var _tag: UInt8

    @inline(.always)
    def __init__(out self):
        self._tag = 1


@fieldwise_init
struct _PendingHeadBodyStrip(
    Copyable, Defaultable, Movable, Send, Sync, TrivialRegisterPassable
):
    """Internal `Response.extensions` marker signaling deferred `HEAD -> GET` body stripping.
    """

    var _tag: UInt8

    @inline(.always)
    def __init__(out self):
        self._tag = 1


# ===-----------------------------------------------------------------------===#
# Html
# ===-----------------------------------------------------------------------===#


struct Html(
    Copyable,
    Defaultable,
    Deinitable,
    IntoResponse,
    Movable,
    OpenApiOutput,
    Send,
):
    """HTML response (`Content-Type: text/html; charset=utf-8`)."""

    var _body: Body

    @inline(.always)
    def __init__(out self):
        self._body = Body.empty()

    @inline(.always)
    def __init__(out self, content: StaticString):
        self._body = Body.from_static(content)

    @inline(.always)
    def __init__(out self, var content: String):
        if content.byte_length() == 0:
            self._body = Body.empty()
        else:
            self._body = Body.full(Bytes.copy_from(content.as_bytes()))

    @inline(.always)
    def __init__(out self, var content: Bytes):
        self._body = Body.full(content^)

    @inline(.always)
    def __init__(out self, *, copy: Self):
        var cloned = copy._body.try_clone()
        if cloned:
            self._body = cloned.unsafe_take()
        else:
            self._body = Body.empty()

    @staticmethod
    @inline(.always)
    def from_static(content: StaticString) -> Self:
        return Self(content)

    @staticmethod
    def openapi_output(mut reg: SchemaRegistry, mut route: RouteSchema):
        _ = reg
        route.set_response("text/html; charset=utf-8", '{"type":"string"}', 200)

    def into_response(deinit self) -> Response:
        var hdrs = HeaderMap()
        hdrs.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("text/html; charset=utf-8"),
        )
        return Response(
            status=StatusCode.OK,
            headers=hdrs^,
            body=self._body^,
        )


# ===-----------------------------------------------------------------------===#
# Redirect
# ===-----------------------------------------------------------------------===#


struct Redirect(Copyable, Deinitable, IntoResponse, Movable, Send):
    """HTTP redirect response (`301`, `302`, `303`, `307`, `308`) with validated `Location`.
    """

    var status: StatusCode
    var location: Bytes

    @doc_hidden
    @inline(.always)
    def __init__(out self, status: StatusCode, var location: Bytes):
        self.status = status
        self.location = location^

    @inline(.always)
    def __init__(out self, *, copy: Self):
        self.status = copy.status
        self.location = copy.location.copy()

    @staticmethod
    def _validated(
        status: StatusCode, uri: Span[UInt8, _]
    ) raises WebError -> Self:
        if len(uri) == 0:
            raise WebError.simple(
                WebErrorCode.BAD_REQUEST, "redirect location cannot be empty"
            )
        try:
            validate_header_value(uri)
        except err:
            raise WebError.from_http_error(err)
        return Self(status, Bytes.copy_from(uri))

    @staticmethod
    def to(uri: StringSpan) raises WebError -> Self:
        """303 See Other redirect."""
        return Self._validated(StatusCode.SEE_OTHER, uri.as_bytes())

    @staticmethod
    def to_static(uri: StaticString) raises WebError -> Self:
        """Zero-alloc 303 See Other redirect to a static URI."""
        var sp = uri.as_bytes()
        if len(sp) == 0:
            raise WebError.simple(
                WebErrorCode.BAD_REQUEST, "redirect location cannot be empty"
            )
        try:
            validate_header_value(sp)
        except err:
            raise WebError.from_http_error(err)
        return Self(StatusCode.SEE_OTHER, Bytes.from_static(uri))

    @staticmethod
    def temporary(uri: StringSpan) raises WebError -> Self:
        """307 Temporary Redirect."""
        return Self._validated(StatusCode.TEMPORARY_REDIRECT, uri.as_bytes())

    @staticmethod
    def permanent(uri: StringSpan) raises WebError -> Self:
        """308 Permanent Redirect."""
        return Self._validated(StatusCode.PERMANENT_REDIRECT, uri.as_bytes())

    @staticmethod
    def found(uri: StringSpan) raises WebError -> Self:
        """302 Found redirect."""
        return Self._validated(StatusCode.FOUND, uri.as_bytes())

    @staticmethod
    def moved_permanently(uri: StringSpan) raises WebError -> Self:
        """301 Moved Permanently redirect."""
        return Self._validated(StatusCode.MOVED_PERMANENTLY, uri.as_bytes())

    @staticmethod
    def see_other(uri: StringSpan) raises WebError -> Self:
        """303 See Other redirect."""
        return Self._validated(StatusCode.SEE_OTHER, uri.as_bytes())

    def into_response(deinit self) -> Response:
        var hdrs = HeaderMap()
        hdrs.append_validated(HeaderId.LOCATION, Bytes(), self.location^)
        return Response(
            status=self.status,
            headers=hdrs^,
            body=Body.empty(),
        )


# ===-----------------------------------------------------------------------===#
# WithStatus & Response Helpers
# ===-----------------------------------------------------------------------===#


struct WithStatus[R: IntoResponse](
    Deinitable where conforms_to(R, Deinitable),
    IntoResponse,
    Movable,
    OpenApiOutput,
    PooledIntoResponse where conforms_to(R, PooledIntoResponse),
):
    """Attaches a custom `StatusCode` to any `IntoResponse` (preserving pooled serialization).
    """

    var status: StatusCode
    var inner: Self.R

    @inline(.always)
    def __init__(out self, status: StatusCode, var inner: Self.R):
        self.status = status
        self.inner = inner^

    @staticmethod
    def openapi_output(mut reg: SchemaRegistry, mut route: RouteSchema):
        describe_response[Self.R](reg, route)

    @inline(.always)
    def into_response(deinit self) -> Response:
        var resp = self.inner^.into_response()
        resp.status = self.status
        return resp^

    @inline(.always)
    def into_response_pooled(
        deinit self, mut pool: ResponseScratchPool
    ) -> Response:
        comptime if conforms_to(Self.R, PooledIntoResponse):
            var resp = rebind_var[downcast[Self.R, PooledIntoResponse]](
                self.inner^
            ).into_response_pooled(pool)
            resp.status = self.status
            return resp^
        else:
            var resp = self.inner^.into_response()
            resp.status = self.status
            return resp^


@inline(.always)
def with_status[
    R: IntoResponse
](status: StatusCode, var inner: R) -> WithStatus[R]:
    """Wraps any `IntoResponse` value with an explicit HTTP `StatusCode`."""
    return WithStatus[R](status, inner^)


@inline(.always)
def text_response(
    text: StaticString, status: StatusCode = StatusCode.OK
) -> Response:
    """Zero-alloc `text/plain; charset=utf-8` response from a `StaticString`."""
    return Response.text(text, status)


@inline(.always)
def text_response(
    text: StringSpan, status: StatusCode = StatusCode.OK
) -> Response:
    var hdrs = HeaderMap()
    hdrs.append_validated(
        HeaderId.CONTENT_TYPE,
        Bytes(),
        Bytes.from_static("text/plain; charset=utf-8"),
    )
    return Response(
        status=status,
        headers=hdrs^,
        body=Body.full(text),
    )


@inline(.always)
def bytes_response(
    var data: Bytes,
    status: StatusCode = StatusCode.OK,
    content_type: StaticString = "application/octet-stream",
) -> Response:
    var hdrs = HeaderMap()
    hdrs.append_validated(
        HeaderId.CONTENT_TYPE,
        Bytes(),
        Bytes.from_static(content_type),
    )
    return Response(
        status=status,
        headers=hdrs^,
        body=Body.full(data^),
    )


@inline(.always)
def empty_response(status: StatusCode = StatusCode.NO_CONTENT) -> Response:
    return Response(status=status, body=Body.empty())


# ===-----------------------------------------------------------------------===#
# Unified `to_http_response` / `to_http_response_pooled` Overloads
# ===-----------------------------------------------------------------------===#


@inline(.always)
def to_http_response(var resp: Response) -> Response:
    return resp^


@inline(.always)
def to_http_response(text: StaticString) -> Response:
    return Response.text(text)


@inline(.always)
def to_http_response(var text: String) -> Response:
    return text_response(StringSpan(text))


@inline(.always)
def to_http_response(var data: Bytes) -> Response:
    return bytes_response(data^)


@inline(.always)
def to_http_response[R: IntoResponse](var val: R) -> Response:
    return val^.into_response()


@inline(.always)
def to_http_response(var tup: Tuple[StatusCode, StaticString]) -> Response:
    var status, text = tup^
    return Response.text(text, status)


@inline(.always)
def to_http_response(var tup: Tuple[StatusCode, String]) -> Response:
    var status, text = tup^
    return text_response(StringSpan(text), status)


@inline(.always)
def to_http_response(var tup: Tuple[StatusCode, Bytes]) -> Response:
    var status, data = tup^
    return bytes_response(data^, status)


@inline(.always)
def to_http_response[
    R: IntoResponse
](var tup: Tuple[StatusCode, R]) -> Response:
    var status, val = tup^
    var resp = val^.into_response()
    resp.status = status
    return resp^


@inline(.always)
def to_http_response_pooled(
    var resp: Response, mut pool: ResponseScratchPool
) -> Response:
    _ = pool
    return resp^


@inline(.always)
def to_http_response_pooled(
    text: StaticString, mut pool: ResponseScratchPool
) -> Response:
    _ = pool
    return Response.text(text)


@inline(.always)
def to_http_response_pooled(
    var text: String, mut pool: ResponseScratchPool
) -> Response:
    if text.byte_length() == 0:
        var hdrs = HeaderMap()
        hdrs.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("text/plain; charset=utf-8"),
        )
        return Response(status=StatusCode.OK, headers=hdrs^, body=Body.empty())
    var hdrs = HeaderMap()
    hdrs.append_validated(
        HeaderId.CONTENT_TYPE,
        Bytes(),
        Bytes.from_static("text/plain; charset=utf-8"),
    )
    var b = pool.copy_bytes_into_slab(text.as_bytes())
    return Response(
        status=StatusCode.OK,
        headers=hdrs^,
        body=Body.full(b^),
    )


@inline(.always)
def to_http_response_pooled(
    var data: Bytes, mut pool: ResponseScratchPool
) -> Response:
    _ = pool
    return bytes_response(data^)


@inline(.always)
def to_http_response_pooled[
    R: IntoResponse
](var val: R, mut pool: ResponseScratchPool) -> Response:
    comptime if conforms_to(R, PooledIntoResponse):
        return rebind_var[downcast[R, PooledIntoResponse]](
            val^
        ).into_response_pooled(pool)
    else:
        return val^.into_response()


@inline(.always)
def to_http_response_pooled(
    var tup: Tuple[StatusCode, StaticString], mut pool: ResponseScratchPool
) -> Response:
    _ = pool
    var status, text = tup^
    return Response.text(text, status)


@inline(.always)
def to_http_response_pooled(
    var tup: Tuple[StatusCode, String], mut pool: ResponseScratchPool
) -> Response:
    var status, text = tup^
    var resp = to_http_response_pooled(text^, pool)
    resp.status = status
    return resp^


@inline(.always)
def to_http_response_pooled(
    var tup: Tuple[StatusCode, Bytes], mut pool: ResponseScratchPool
) -> Response:
    _ = pool
    var status, data = tup^
    return bytes_response(data^, status)


@inline(.always)
def to_http_response_pooled[
    R: IntoResponse
](var tup: Tuple[StatusCode, R], mut pool: ResponseScratchPool) -> Response:
    var status, val = tup^
    var resp = to_http_response_pooled(val^, pool)
    resp.status = status
    return resp^
