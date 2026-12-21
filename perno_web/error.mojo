"""Core error, rejection, and `IntoResponse` contracts (`WebError`, `WebErrorCode`, `Rejection`, `IntoResponse`)."""

from std.collections import Span

from perno import IoError
from perno.bytes import Bytes, BytesMut
from perno.spi import Send
from perno_http import (
    Body,
    HeaderId,
    HeaderMap,
    HttpError,
    HttpErrorCode,
    Response,
    StatusCode,
)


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


@fieldwise_init
struct WebErrorCode(
    Defaultable, Equatable, Hashable, Send, TrivialRegisterPassable, Writable
):
    """Compact numeric web framework, extractor, routing, and protocol error codes.
    """

    var code: Int32

    comptime OK = Self(0)
    comptime BAD_REQUEST = Self(1)
    comptime UNAUTHORIZED = Self(2)
    comptime FORBIDDEN = Self(3)
    comptime NOT_FOUND = Self(4)
    comptime METHOD_NOT_ALLOWED = Self(5)
    comptime PAYLOAD_TOO_LARGE = Self(6)
    comptime UNSUPPORTED_MEDIA_TYPE = Self(7)
    comptime RANGE_NOT_SATISFIABLE = Self(8)
    comptime INVALID_JSON = Self(9)
    comptime INVALID_FORM = Self(10)
    comptime INVALID_MULTIPART = Self(11)
    comptime INVALID_PATH_PARAM = Self(12)
    comptime INVALID_QUERY = Self(13)
    comptime INVALID_COOKIE = Self(14)
    comptime DECOMPRESSION_LIMIT = Self(15)
    comptime CORRUPT_COMPRESSED_BODY = Self(16)
    comptime PATH_TRAVERSAL = Self(17)
    comptime WS_HANDSHAKE_FAILED = Self(18)
    comptime WS_PROTOCOL_ERROR = Self(19)
    comptime WS_INVALID_UTF8 = Self(20)
    comptime WS_MESSAGE_TOO_BIG = Self(21)
    comptime TIMEOUT = Self(22)
    comptime INTERNAL = Self(23)
    comptime INVALID_ROUTE = Self(24)
    comptime UPGRADE_REQUIRED = Self(25)
    comptime IO = Self(26)
    comptime HTTP = Self(27)
    comptime TOO_MANY_REQUESTS = Self(28)
    comptime CSRF_FAILED = Self(29)
    comptime INVALID_TOKEN = Self(30)
    comptime SESSION_ERROR = Self(31)
    comptime DISK_SPOOL_LIMIT = Self(32)

    @inline(.always)
    def __init__(out self):
        self.code = 0

    @inline(.always)
    def name(self) -> StaticString:
        match self.code:
            case 0:
                return "OK"
            case 1:
                return "BAD_REQUEST"
            case 2:
                return "UNAUTHORIZED"
            case 3:
                return "FORBIDDEN"
            case 4:
                return "NOT_FOUND"
            case 5:
                return "METHOD_NOT_ALLOWED"
            case 6:
                return "PAYLOAD_TOO_LARGE"
            case 7:
                return "UNSUPPORTED_MEDIA_TYPE"
            case 8:
                return "RANGE_NOT_SATISFIABLE"
            case 9:
                return "INVALID_JSON"
            case 10:
                return "INVALID_FORM"
            case 11:
                return "INVALID_MULTIPART"
            case 12:
                return "INVALID_PATH_PARAM"
            case 13:
                return "INVALID_QUERY"
            case 14:
                return "INVALID_COOKIE"
            case 15:
                return "DECOMPRESSION_LIMIT"
            case 16:
                return "CORRUPT_COMPRESSED_BODY"
            case 17:
                return "PATH_TRAVERSAL"
            case 18:
                return "WS_HANDSHAKE_FAILED"
            case 19:
                return "WS_PROTOCOL_ERROR"
            case 20:
                return "WS_INVALID_UTF8"
            case 21:
                return "WS_MESSAGE_TOO_BIG"
            case 22:
                return "TIMEOUT"
            case 23:
                return "INTERNAL"
            case 24:
                return "INVALID_ROUTE"
            case 25:
                return "UPGRADE_REQUIRED"
            case 26:
                return "IO"
            case 27:
                return "HTTP"
            case 28:
                return "TOO_MANY_REQUESTS"
            case 29:
                return "CSRF_FAILED"
            case 30:
                return "INVALID_TOKEN"
            case 31:
                return "SESSION_ERROR"
            case 32:
                return "DISK_SPOOL_LIMIT"
            case _:
                return "UNKNOWN"

    @inline(.always)
    def slug(self) -> StaticString:
        """Lowercase machine-readable error code for JSON error responses."""
        match self.code:
            case 0:
                return "ok"
            case 1:
                return "bad_request"
            case 2:
                return "unauthorized"
            case 3:
                return "forbidden"
            case 4:
                return "not_found"
            case 5:
                return "method_not_allowed"
            case 6:
                return "payload_too_large"
            case 7:
                return "unsupported_media_type"
            case 8:
                return "range_not_satisfiable"
            case 9:
                return "invalid_json"
            case 10:
                return "invalid_form"
            case 11:
                return "invalid_multipart"
            case 12:
                return "invalid_path_param"
            case 13:
                return "invalid_query"
            case 14:
                return "invalid_cookie"
            case 15:
                return "decompression_limit"
            case 16:
                return "corrupt_compressed_body"
            case 17:
                return "path_traversal"
            case 18:
                return "ws_handshake_failed"
            case 19:
                return "ws_protocol_error"
            case 20:
                return "ws_invalid_utf8"
            case 21:
                return "ws_message_too_big"
            case 22:
                return "timeout"
            case 23:
                return "internal"
            case 24:
                return "invalid_route"
            case 25:
                return "upgrade_required"
            case 26:
                return "io"
            case 27:
                return "http"
            case 28:
                return "too_many_requests"
            case 29:
                return "csrf_failed"
            case 30:
                return "invalid_token"
            case 31:
                return "session_error"
            case 32:
                return "disk_spool_limit"
            case _:
                return "unknown"

    @inline(.always)
    def default_status(self) -> StatusCode:
        match self.code:
            case 1 | 9 | 10 | 11 | 12 | 13 | 14 | 16 | 18 | 19 | 20:
                return StatusCode.BAD_REQUEST
            case 2 | 30:
                return StatusCode.UNAUTHORIZED
            case 3 | 17 | 29:
                return StatusCode.FORBIDDEN
            case 4:
                return StatusCode.NOT_FOUND
            case 5:
                return StatusCode.METHOD_NOT_ALLOWED
            case 6 | 15 | 21 | 32:
                return StatusCode.PAYLOAD_TOO_LARGE
            case 7:
                return StatusCode.UNSUPPORTED_MEDIA_TYPE
            case 8:
                return StatusCode.RANGE_NOT_SATISFIABLE
            case 22:
                return StatusCode.REQUEST_TIMEOUT
            case 25:
                return StatusCode.UPGRADE_REQUIRED
            case 28:
                return StatusCode.TOO_MANY_REQUESTS
            case _:
                return StatusCode.INTERNAL_SERVER_ERROR

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.name())


# ===-----------------------------------------------------------------------===#
# JSON Safe Escaping Helper (No Internal Stack / Path Leaks)
# ===-----------------------------------------------------------------------===#


def _append_json_escaped(mut out: BytesMut, data: Span[UInt8, _]):
    comptime hex = "0123456789abcdef"
    for i in range(len(data)):
        var b = data[i]
        if b == UInt8(ord('"')):
            out.extend('\\"'.as_bytes())
        elif b == UInt8(ord("\\")):
            out.extend("\\\\".as_bytes())
        elif b == 0x08:
            out.extend("\\b".as_bytes())
        elif b == 0x0C:
            out.extend("\\f".as_bytes())
        elif b == 0x0A:
            out.extend("\\n".as_bytes())
        elif b == 0x0D:
            out.extend("\\r".as_bytes())
        elif b == 0x09:
            out.extend("\\t".as_bytes())
        elif b < 0x20:
            out.extend("\\u00".as_bytes())
            out.push(hex.as_bytes()[Int(b >> 4)])
            out.push(hex.as_bytes()[Int(b & 0xF)])
        else:
            out.push(b)


def _format_rejection_json_span(
    code: WebErrorCode, msg_bytes: Span[UInt8, _]
) -> Bytes:
    var slug = code.slug().as_bytes()
    var msg_to_emit = msg_bytes if len(msg_bytes) > 0 else slug
    var est = 32 + len(slug) + len(msg_to_emit)
    var buf = BytesMut(capacity=est)
    buf.extend('{"error":{"code":"'.as_bytes())
    _append_json_escaped(buf, slug)
    buf.extend('","message":"'.as_bytes())
    _append_json_escaped(buf, msg_to_emit)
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
        if err.code == HttpErrorCode.BODY_TOO_LARGE:
            return Self.payload_too_large(err.message)
        if err.code == HttpErrorCode.TIMEOUT:
            return Self.timeout(err.message)
        if (
            err.code == HttpErrorCode.INVALID_METHOD
            or err.code == HttpErrorCode.INVALID_URI
            or err.code == HttpErrorCode.INVALID_HEADER_NAME
            or err.code == HttpErrorCode.INVALID_HEADER_VALUE
            or err.code == HttpErrorCode.INVALID_CONTENT_LENGTH
            or err.code == HttpErrorCode.CONFLICTING_CONTENT_LENGTH
            or err.code == HttpErrorCode.INCOMPLETE
        ):
            return Self.bad_request(err.message)
        return Self.internal("internal server error")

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
        var status = StatusCode.INTERNAL_SERVER_ERROR
        var code = WebErrorCode.HTTP
        if err.code == HttpErrorCode.BODY_TOO_LARGE:
            status = StatusCode.PAYLOAD_TOO_LARGE
            code = WebErrorCode.PAYLOAD_TOO_LARGE
        elif err.code == HttpErrorCode.TIMEOUT:
            status = StatusCode.REQUEST_TIMEOUT
            code = WebErrorCode.TIMEOUT
        return Self(
            code=code,
            status=Optional(status),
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
