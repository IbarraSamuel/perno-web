"""Core error, rejection, and `IntoResponse` contracts (`WebError`, `WebErrorCode`, `Rejection`, `IntoResponse`)."""

from std.collections import Span

from perno import IoError
from perno.bytes import Bytes, BytesMut
from perno.spi import Send, Sync
from perno_http import (
    Body,
    HeaderId,
    HeaderMap,
    HttpError,
    HttpErrorCode,
    Response,
    StatusCode,
)
from perno_web._fmt import append_json_escaped


# ===-----------------------------------------------------------------------===#
# IntoResponse Trait
# ===-----------------------------------------------------------------------===#


trait IntoResponse(Movable):
    """Trait for types convertible into an HTTP `Response`."""

    def into_response(deinit self) -> Response:
        ...


# ===-----------------------------------------------------------------------===#
# WebErrorCode
# ===-----------------------------------------------------------------------===#


enum WebErrorCode(Defaultable, Send, Sync, Writable):
    """Compact web framework, extractor, routing, and protocol error codes."""

    case ok
    case bad_request
    case unauthorized
    case forbidden
    case not_found
    case method_not_allowed
    case payload_too_large
    case unsupported_media_type
    case range_not_satisfiable
    case invalid_json
    case invalid_form
    case invalid_multipart
    case invalid_path_param
    case invalid_query
    case invalid_cookie
    case decompression_limit
    case corrupt_compressed_body
    case path_traversal
    case ws_handshake_failed
    case ws_protocol_error
    case ws_invalid_utf8
    case ws_message_too_big
    case timeout
    case internal
    case invalid_route
    case upgrade_required
    case io
    case http
    case too_many_requests
    case csrf_failed
    case invalid_token
    case session_error
    case disk_spool_limit

    comptime OK = Self.ok
    comptime BAD_REQUEST = Self.bad_request
    comptime UNAUTHORIZED = Self.unauthorized
    comptime FORBIDDEN = Self.forbidden
    comptime NOT_FOUND = Self.not_found
    comptime METHOD_NOT_ALLOWED = Self.method_not_allowed
    comptime PAYLOAD_TOO_LARGE = Self.payload_too_large
    comptime UNSUPPORTED_MEDIA_TYPE = Self.unsupported_media_type
    comptime RANGE_NOT_SATISFIABLE = Self.range_not_satisfiable
    comptime INVALID_JSON = Self.invalid_json
    comptime INVALID_FORM = Self.invalid_form
    comptime INVALID_MULTIPART = Self.invalid_multipart
    comptime INVALID_PATH_PARAM = Self.invalid_path_param
    comptime INVALID_QUERY = Self.invalid_query
    comptime INVALID_COOKIE = Self.invalid_cookie
    comptime DECOMPRESSION_LIMIT = Self.decompression_limit
    comptime CORRUPT_COMPRESSED_BODY = Self.corrupt_compressed_body
    comptime PATH_TRAVERSAL = Self.path_traversal
    comptime WS_HANDSHAKE_FAILED = Self.ws_handshake_failed
    comptime WS_PROTOCOL_ERROR = Self.ws_protocol_error
    comptime WS_INVALID_UTF8 = Self.ws_invalid_utf8
    comptime WS_MESSAGE_TOO_BIG = Self.ws_message_too_big
    comptime TIMEOUT = Self.timeout
    comptime INTERNAL = Self.internal
    comptime INVALID_ROUTE = Self.invalid_route
    comptime UPGRADE_REQUIRED = Self.upgrade_required
    comptime IO = Self.io
    comptime HTTP = Self.http
    comptime TOO_MANY_REQUESTS = Self.too_many_requests
    comptime CSRF_FAILED = Self.csrf_failed
    comptime INVALID_TOKEN = Self.invalid_token
    comptime SESSION_ERROR = Self.session_error
    comptime DISK_SPOOL_LIMIT = Self.disk_spool_limit

    @inline(.always)
    def __init__(out self):
        self = Self.ok

    @inline(.always)
    def name(self) -> StaticString:
        match self:
            case .ok:
                return "OK"
            case .bad_request:
                return "BAD_REQUEST"
            case .unauthorized:
                return "UNAUTHORIZED"
            case .forbidden:
                return "FORBIDDEN"
            case .not_found:
                return "NOT_FOUND"
            case .method_not_allowed:
                return "METHOD_NOT_ALLOWED"
            case .payload_too_large:
                return "PAYLOAD_TOO_LARGE"
            case .unsupported_media_type:
                return "UNSUPPORTED_MEDIA_TYPE"
            case .range_not_satisfiable:
                return "RANGE_NOT_SATISFIABLE"
            case .invalid_json:
                return "INVALID_JSON"
            case .invalid_form:
                return "INVALID_FORM"
            case .invalid_multipart:
                return "INVALID_MULTIPART"
            case .invalid_path_param:
                return "INVALID_PATH_PARAM"
            case .invalid_query:
                return "INVALID_QUERY"
            case .invalid_cookie:
                return "INVALID_COOKIE"
            case .decompression_limit:
                return "DECOMPRESSION_LIMIT"
            case .corrupt_compressed_body:
                return "CORRUPT_COMPRESSED_BODY"
            case .path_traversal:
                return "PATH_TRAVERSAL"
            case .ws_handshake_failed:
                return "WS_HANDSHAKE_FAILED"
            case .ws_protocol_error:
                return "WS_PROTOCOL_ERROR"
            case .ws_invalid_utf8:
                return "WS_INVALID_UTF8"
            case .ws_message_too_big:
                return "WS_MESSAGE_TOO_BIG"
            case .timeout:
                return "TIMEOUT"
            case .internal:
                return "INTERNAL"
            case .invalid_route:
                return "INVALID_ROUTE"
            case .upgrade_required:
                return "UPGRADE_REQUIRED"
            case .io:
                return "IO"
            case .http:
                return "HTTP"
            case .too_many_requests:
                return "TOO_MANY_REQUESTS"
            case .csrf_failed:
                return "CSRF_FAILED"
            case .invalid_token:
                return "INVALID_TOKEN"
            case .session_error:
                return "SESSION_ERROR"
            case .disk_spool_limit:
                return "DISK_SPOOL_LIMIT"

    @inline(.always)
    def slug(self) -> StaticString:
        """Lowercase machine-readable error code for JSON error responses."""
        match self:
            case .ok:
                return "ok"
            case .bad_request:
                return "bad_request"
            case .unauthorized:
                return "unauthorized"
            case .forbidden:
                return "forbidden"
            case .not_found:
                return "not_found"
            case .method_not_allowed:
                return "method_not_allowed"
            case .payload_too_large:
                return "payload_too_large"
            case .unsupported_media_type:
                return "unsupported_media_type"
            case .range_not_satisfiable:
                return "range_not_satisfiable"
            case .invalid_json:
                return "invalid_json"
            case .invalid_form:
                return "invalid_form"
            case .invalid_multipart:
                return "invalid_multipart"
            case .invalid_path_param:
                return "invalid_path_param"
            case .invalid_query:
                return "invalid_query"
            case .invalid_cookie:
                return "invalid_cookie"
            case .decompression_limit:
                return "decompression_limit"
            case .corrupt_compressed_body:
                return "corrupt_compressed_body"
            case .path_traversal:
                return "path_traversal"
            case .ws_handshake_failed:
                return "ws_handshake_failed"
            case .ws_protocol_error:
                return "ws_protocol_error"
            case .ws_invalid_utf8:
                return "ws_invalid_utf8"
            case .ws_message_too_big:
                return "ws_message_too_big"
            case .timeout:
                return "timeout"
            case .internal:
                return "internal"
            case .invalid_route:
                return "invalid_route"
            case .upgrade_required:
                return "upgrade_required"
            case .io:
                return "io"
            case .http:
                return "http"
            case .too_many_requests:
                return "too_many_requests"
            case .csrf_failed:
                return "csrf_failed"
            case .invalid_token:
                return "invalid_token"
            case .session_error:
                return "session_error"
            case .disk_spool_limit:
                return "disk_spool_limit"

    @inline(.always)
    def default_status(self) -> StatusCode:
        match self:
            case (
                .bad_request
                | .invalid_json
                | .invalid_form
                | .invalid_multipart
                | .invalid_path_param
                | .invalid_query
                | .invalid_cookie
                | .corrupt_compressed_body
                | .ws_handshake_failed
                | .ws_protocol_error
                | .ws_invalid_utf8
            ):
                return StatusCode.BAD_REQUEST
            case .unauthorized | .invalid_token:
                return StatusCode.UNAUTHORIZED
            case .forbidden | .path_traversal | .csrf_failed:
                return StatusCode.FORBIDDEN
            case .not_found:
                return StatusCode.NOT_FOUND
            case .method_not_allowed:
                return StatusCode.METHOD_NOT_ALLOWED
            case (
                .payload_too_large
                | .decompression_limit
                | .ws_message_too_big
                | .disk_spool_limit
            ):
                return StatusCode.PAYLOAD_TOO_LARGE
            case .unsupported_media_type:
                return StatusCode.UNSUPPORTED_MEDIA_TYPE
            case .range_not_satisfiable:
                return StatusCode.RANGE_NOT_SATISFIABLE
            case .timeout:
                return StatusCode.REQUEST_TIMEOUT
            case .upgrade_required:
                return StatusCode.UPGRADE_REQUIRED
            case .too_many_requests:
                return StatusCode.TOO_MANY_REQUESTS
            case _:
                return StatusCode.INTERNAL_SERVER_ERROR

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.name())


# ===-----------------------------------------------------------------------===#
# HttpErrorCode -> (StatusCode, WebErrorCode) Accurate Mapping
# ===-----------------------------------------------------------------------===#


def _map_http_error_code(
    hcode: HttpErrorCode,
) -> Tuple[StatusCode, WebErrorCode]:
    """Maps all 35 `perno_http.HttpErrorCode` variants to accurate HTTP statuses and `WebErrorCode`s.
    """
    match hcode.code:
        case 0:  # OK
            return (StatusCode.OK, WebErrorCode.OK)
        case 1:  # INVALID_METHOD
            return (StatusCode.BAD_REQUEST, WebErrorCode.BAD_REQUEST)
        case 2:  # INVALID_URI
            return (StatusCode.BAD_REQUEST, WebErrorCode.BAD_REQUEST)
        case 3:  # INVALID_VERSION
            return (StatusCode.HTTP_VERSION_NOT_SUPPORTED, WebErrorCode.HTTP)
        case 4:  # INVALID_STATUS
            return (StatusCode.BAD_GATEWAY, WebErrorCode.HTTP)
        case 5 | 6 | 7 | 8 | 9:  # INVALID_HEADER_*, *_CONTENT_LENGTH, SMUGGLING_CL_TE
            return (StatusCode.BAD_REQUEST, WebErrorCode.BAD_REQUEST)
        case 10:  # UNSUPPORTED_TRANSFER_ENCODING
            return (StatusCode.NOT_IMPLEMENTED, WebErrorCode.HTTP)
        case 11 | 12:  # HEADER_TOO_LARGE, TOO_MANY_HEADERS
            return (
                StatusCode.REQUEST_HEADER_FIELDS_TOO_LARGE,
                WebErrorCode.BAD_REQUEST,
            )
        case 13:  # URI_TOO_LONG
            return (StatusCode.URI_TOO_LONG, WebErrorCode.BAD_REQUEST)
        case 14:  # INCOMPLETE
            return (StatusCode.BAD_REQUEST, WebErrorCode.BAD_REQUEST)
        case 15:  # BODY_TOO_LARGE
            return (
                StatusCode.PAYLOAD_TOO_LARGE,
                WebErrorCode.PAYLOAD_TOO_LARGE,
            )
        case 16:  # EXPECTATION_FAILED
            return (StatusCode.EXPECTATION_FAILED, WebErrorCode.BAD_REQUEST)
        case 17 | 18 | 19 | 20 | 22:  # H2 PROTOCOL/FLOW_CONTROL/FRAME_SIZE/COMPRESSION/STREAM_CLOSED
            return (StatusCode.BAD_REQUEST, WebErrorCode.HTTP)
        case 21:  # ENHANCE_YOUR_CALM
            return (
                StatusCode.TOO_MANY_REQUESTS,
                WebErrorCode.TOO_MANY_REQUESTS,
            )
        case 23 | 26 | 31:  # REFUSED_STREAM, STOPPED, POOL_EXHAUSTED
            return (StatusCode.SERVICE_UNAVAILABLE, WebErrorCode.HTTP)
        case 24 | 25:  # CANCEL, TIMEOUT
            return (StatusCode.REQUEST_TIMEOUT, WebErrorCode.TIMEOUT)
        case 27:  # IO
            return (StatusCode.INTERNAL_SERVER_ERROR, WebErrorCode.IO)
        case 28 | 29:  # TLS, TOO_MANY_REDIRECTS
            return (StatusCode.BAD_GATEWAY, WebErrorCode.HTTP)
        case 30:  # NON_REPLAYABLE_REDIRECT_BODY
            return (StatusCode.BAD_REQUEST, WebErrorCode.HTTP)
        case 32:  # CONNECTION_CLOSED
            return (StatusCode.BAD_GATEWAY, WebErrorCode.IO)
        case 33 | 34:  # INVALID_CONFIG, INTERNAL_ERROR
            return (StatusCode.INTERNAL_SERVER_ERROR, WebErrorCode.INTERNAL)
        case _:
            return (StatusCode.INTERNAL_SERVER_ERROR, WebErrorCode.HTTP)


# ===-----------------------------------------------------------------------===#
# JSON Safe Escaping Helper (No Internal Stack / Path Leaks)
# ===-----------------------------------------------------------------------===#


def _format_rejection_json_span(
    code: WebErrorCode, msg_bytes: Span[UInt8, _]
) -> Bytes:
    var slug = code.slug().as_bytes()
    var msg_to_emit = msg_bytes if len(msg_bytes) > 0 else slug
    var est = 32 + len(slug) + len(msg_to_emit)
    var buf = BytesMut(capacity=est)
    buf.extend('{"error":{"code":"'.as_bytes())
    append_json_escaped(buf, slug)
    buf.extend('","message":"'.as_bytes())
    append_json_escaped(buf, msg_to_emit)
    buf.extend('"}}'.as_bytes())
    return buf^.freeze()


def _format_rejection_json(code: WebErrorCode, message: StaticString) -> Bytes:
    return _format_rejection_json_span(code, message.as_bytes())


# ===-----------------------------------------------------------------------===#
# Rejection (Typed HTTP Rejection Converting Cleanly Into Response)
# ===-----------------------------------------------------------------------===#


struct Rejection(
    Copyable,
    Deinitable,
    Equatable,
    IntoResponse,
    Movable,
    Send,
    Writable,
):
    """Structured HTTP rejection returned by extractors, routers, and middleware.

    Static rejections keep `detail`, `allow_header`, and `content_range` empty
    so zero heap allocations occur on construction.
    """

    var status: StatusCode
    var code: WebErrorCode
    var message: StaticString
    var detail: String
    var allow_header: Optional[String]
    var content_range: Optional[String]
    var retry_after: Optional[String]
    var www_authenticate: Optional[String]

    @inline(.always)
    def __init__(
        out self,
        status: StatusCode = StatusCode.BAD_REQUEST,
        code: WebErrorCode = WebErrorCode.BAD_REQUEST,
        message: StaticString = "",
        var detail: String = String(),
        var allow_header: Optional[String] = None,
        var content_range: Optional[String] = None,
        var retry_after: Optional[String] = None,
        var www_authenticate: Optional[String] = None,
    ):
        self.status = status
        self.code = code
        self.message = message
        self.detail = detail^
        self.allow_header = allow_header^
        self.content_range = content_range^
        self.retry_after = retry_after^
        self.www_authenticate = www_authenticate^

    @staticmethod
    @inline(.always)
    def simple(
        status: StatusCode,
        code: WebErrorCode,
        message: StaticString = "",
    ) -> Self:
        return Self(status=status, code=code, message=message)

    @staticmethod
    @inline(.always)
    def bad_request(
        message: StaticString = "bad request",
        code: WebErrorCode = WebErrorCode.BAD_REQUEST,
    ) -> Self:
        return Self(status=StatusCode.BAD_REQUEST, code=code, message=message)

    @staticmethod
    @inline(.always)
    def unauthorized(
        message: StaticString = "unauthorized",
        code: WebErrorCode = WebErrorCode.UNAUTHORIZED,
    ) -> Self:
        return Self(
            status=StatusCode.UNAUTHORIZED,
            code=code,
            message=message,
        )

    @staticmethod
    def unauthorized_bearer(
        message: StaticString = "unauthorized",
        code: WebErrorCode = WebErrorCode.UNAUTHORIZED,
        var realm: Optional[String] = None,
    ) -> Self:
        var hdr = String("Bearer")
        if case .some(ref r) = realm:
            hdr += String(' realm="', r, '"')
        return Self(
            status=StatusCode.UNAUTHORIZED,
            code=code,
            message=message,
            www_authenticate=Optional(hdr^),
        )

    @staticmethod
    def too_many_requests(
        retry_after_secs: UInt64 = 1,
        message: StaticString = "too many requests",
    ) -> Self:
        var secs = retry_after_secs if retry_after_secs > 0 else UInt64(1)
        return Self(
            status=StatusCode.TOO_MANY_REQUESTS,
            code=WebErrorCode.TOO_MANY_REQUESTS,
            message=message,
            retry_after=Optional(String(secs)),
        )

    @staticmethod
    @inline(.always)
    def forbidden(
        message: StaticString = "forbidden",
        code: WebErrorCode = WebErrorCode.FORBIDDEN,
    ) -> Self:
        return Self(status=StatusCode.FORBIDDEN, code=code, message=message)

    @staticmethod
    @inline(.always)
    def not_found(message: StaticString = "not found") -> Self:
        return Self(
            status=StatusCode.NOT_FOUND,
            code=WebErrorCode.NOT_FOUND,
            message=message,
        )

    @staticmethod
    def method_not_allowed(var allow: String) -> Self:
        return Self(
            status=StatusCode.METHOD_NOT_ALLOWED,
            code=WebErrorCode.METHOD_NOT_ALLOWED,
            message="method not allowed",
            allow_header=Optional(allow^),
        )

    @staticmethod
    @inline(.always)
    def payload_too_large(
        message: StaticString = "payload too large",
        code: WebErrorCode = WebErrorCode.PAYLOAD_TOO_LARGE,
    ) -> Self:
        return Self(
            status=StatusCode.PAYLOAD_TOO_LARGE, code=code, message=message
        )

    @staticmethod
    @inline(.always)
    def unsupported_media_type(
        message: StaticString = "unsupported media type",
    ) -> Self:
        return Self(
            status=StatusCode.UNSUPPORTED_MEDIA_TYPE,
            code=WebErrorCode.UNSUPPORTED_MEDIA_TYPE,
            message=message,
        )

    @staticmethod
    def range_not_satisfiable(total_len: Int64) -> Self:
        return Self(
            status=StatusCode.RANGE_NOT_SATISFIABLE,
            code=WebErrorCode.RANGE_NOT_SATISFIABLE,
            message="range not satisfiable",
            content_range=Optional("bytes */" + String(total_len)),
        )

    @staticmethod
    @inline(.always)
    def timeout(message: StaticString = "request timeout") -> Self:
        return Self(
            status=StatusCode.REQUEST_TIMEOUT,
            code=WebErrorCode.TIMEOUT,
            message=message,
        )

    @staticmethod
    @inline(.always)
    def internal(message: StaticString = "internal server error") -> Self:
        return Self(
            status=StatusCode.INTERNAL_SERVER_ERROR,
            code=WebErrorCode.INTERNAL,
            message=message,
        )

    @staticmethod
    def from_http_error(err: HttpError) -> Self:
        var mapped = _map_http_error_code(err.code)
        var st = mapped[0]
        var wcode = mapped[1]
        if st.as_u16() >= 500:
            var msg: StaticString = "internal server error"
            if st == StatusCode.NOT_IMPLEMENTED:
                msg = "not implemented"
            elif st == StatusCode.BAD_GATEWAY:
                msg = "bad gateway"
            elif st == StatusCode.SERVICE_UNAVAILABLE:
                msg = "service unavailable"
            elif st == StatusCode.HTTP_VERSION_NOT_SUPPORTED:
                msg = "http version not supported"
            return Self(status=st, code=wcode, message=msg)
        return Self(status=st, code=wcode, message=err.message)

    @staticmethod
    def from_web_error(err: WebError) -> Self:
        # Never expose internal detail (such as local filesystem paths) in HTTP responses.
        return Self(status=err.status, code=err.code, message=err.message)

    def __eq__(self, other: Self) -> Bool:
        return (
            self.status == other.status
            and self.code == other.code
            and self.message == other.message
            and self.detail == other.detail
            and self.allow_header == other.allow_header
            and self.content_range == other.content_range
            and self.retry_after == other.retry_after
            and self.www_authenticate == other.www_authenticate
        )

    def into_response(deinit self) -> Response:
        var hdrs = HeaderMap()
        hdrs.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/json; charset=utf-8"),
        )
        if case .some(allow) = self.allow_header:
            try:
                hdrs.append(HeaderId.ALLOW, allow)
            except:
                pass
        if case .some(cr) = self.content_range:
            try:
                hdrs.append(HeaderId.CONTENT_RANGE, cr)
            except:
                pass
        if case .some(ra) = self.retry_after:
            try:
                hdrs.append(HeaderId.RETRY_AFTER, ra)
            except:
                pass
        if case .some(wa) = self.www_authenticate:
            try:
                hdrs.append(HeaderId.WWW_AUTHENTICATE, wa)
            except:
                pass

        # Zero-alloc static bodies for the most common hot-path rejections.
        var body: Body
        if self.code == WebErrorCode.NOT_FOUND and self.message == "not found":
            body = Body.from_static(
                '{"error":{"code":"not_found","message":"not found"}}'
            )
        elif (
            self.code == WebErrorCode.METHOD_NOT_ALLOWED
            and self.message == "method not allowed"
        ):
            body = Body.from_static(
                '{"error":{"code":"method_not_allowed","message":"method not'
                ' allowed"}}'
            )
        elif (
            self.code == WebErrorCode.INTERNAL
            and self.message == "internal server error"
        ):
            body = Body.from_static(
                '{"error":{"code":"internal","message":"internal server'
                ' error"}}'
            )
        elif (
            self.code == WebErrorCode.PAYLOAD_TOO_LARGE
            and self.message == "payload too large"
        ):
            body = Body.from_static(
                '{"error":{"code":"payload_too_large","message":"payload too'
                ' large"}}'
            )
        elif (
            self.code == WebErrorCode.DECOMPRESSION_LIMIT
            and self.message == "decompressed payload exceeds limit"
        ):
            body = Body.from_static(
                '{"error":{"code":"decompression_limit","message":"decompressed'
                ' payload exceeds limit"}}'
            )
        else:
            body = Body.full(_format_rejection_json(self.code, self.message))

        return Response(
            status=self.status,
            headers=hdrs^,
            body=body^,
        )

    def write_to(self, mut writer: Some[Writer]):
        writer.write(
            "Rejection(",
            self.status.as_u16(),
            ", ",
            self.code,
            ", ",
            self.message,
        )
        if case .some(ref allow) = self.allow_header:
            writer.write(", allow=", allow)
        if case .some(ref cr) = self.content_range:
            writer.write(", content_range=", cr)
        if case .some(ref ra) = self.retry_after:
            writer.write(", retry_after=", ra)
        if case .some(ref wa) = self.www_authenticate:
            writer.write(", www_authenticate=", wa)
        if self.detail.byte_length() > 0:
            writer.write(", detail=", self.detail)
        writer.write(")")


# ===-----------------------------------------------------------------------===#
# WebError
# ===-----------------------------------------------------------------------===#


struct WebError(
    Copyable,
    Deinitable,
    Equatable,
    IntoResponse,
    Movable,
    Send,
    Writable,
):
    """Structured framework/runtime error for `perno_web` APIs."""

    var code: WebErrorCode
    var status: StatusCode
    var message: StaticString
    var detail: String
    var http_error: Optional[HttpError]

    @inline(.always)
    def __init__(
        out self,
        code: WebErrorCode = WebErrorCode.INTERNAL,
        status: Optional[StatusCode] = None,
        message: StaticString = "",
        var detail: String = String(),
        var http_error: Optional[HttpError] = None,
    ):
        self.code = code
        if case .some(s) = status:
            self.status = s
        else:
            self.status = code.default_status()
        self.message = message
        self.detail = detail^
        self.http_error = http_error^

    @staticmethod
    @inline(.always)
    def simple(
        code: WebErrorCode,
        message: StaticString = "",
        status: Optional[StatusCode] = None,
    ) -> Self:
        return Self(code=code, status=status, message=message)

    @staticmethod
    def with_detail(
        code: WebErrorCode,
        message: StaticString,
        var detail: String,
        status: Optional[StatusCode] = None,
    ) -> Self:
        return Self(code=code, status=status, message=message, detail=detail^)

    @staticmethod
    def from_http_error(err: HttpError) -> Self:
        var mapped = _map_http_error_code(err.code)
        var st = mapped[0]
        var wcode = mapped[1]
        return Self(
            code=wcode,
            status=Optional(st),
            message=err.message,
            http_error=Optional(err.copy()),
        )

    @staticmethod
    def from_io_error(
        err: IoError, message: StaticString = "i/o error"
    ) -> Self:
        return Self.from_http_error(HttpError.from_io_error(err, message))

    @inline(.always)
    def into_rejection(deinit self) -> Rejection:
        # Omit `detail` when transforming to an HTTP response so internal details are never leaked.
        return Rejection(
            status=self.status,
            code=self.code,
            message=self.message,
        )

    def into_response(deinit self) -> Response:
        return self^.into_rejection().into_response()

    def to_http_error(self) -> HttpError:
        if case .some(he) = self.http_error:
            return he.copy()
        var hcode = HttpErrorCode.INTERNAL_ERROR
        if self.code == WebErrorCode.TIMEOUT:
            hcode = HttpErrorCode.TIMEOUT
        elif self.code == WebErrorCode.PAYLOAD_TOO_LARGE:
            hcode = HttpErrorCode.BODY_TOO_LARGE
        elif self.code == WebErrorCode.INVALID_ROUTE:
            hcode = HttpErrorCode.INVALID_CONFIG
        return HttpError(
            code=hcode,
            message=self.message,
            detail=self.detail.copy(),
        )

    def __eq__(self, other: Self) -> Bool:
        return (
            self.code == other.code
            and self.status == other.status
            and self.message == other.message
            and self.detail == other.detail
            and self.http_error == other.http_error
        )

    def write_to(self, mut writer: Some[Writer]):
        writer.write("WebError(", self.code, ", ", self.status.as_u16())
        if self.message.byte_length() > 0:
            writer.write(", ", self.message)
        if self.detail.byte_length() > 0:
            writer.write(", detail=", self.detail)
        writer.write(")")
