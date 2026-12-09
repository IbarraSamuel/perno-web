"""Shared test helpers for `perno_web` unit, DST, and `alloc_spy` suites."""

from std.collections import Span
from std.testing import assert_equal, assert_true

from perno.bytes import Bytes, BytesMut
from perno.io.traits import Io
from perno_http.body import Body
from perno_http.headers import HeaderId, HeaderMap
from perno_http.method import Method
from perno_http.request import Request
from perno_http.response import Response
from perno_http.status import StatusCode
from perno_http.uri import Uri
from perno_http.version import Version


def make_test_request(
    method: Method = Method.GET,
    uri_str: StaticString = "/",
    var headers: HeaderMap = HeaderMap(),
    var body: Body = Body.empty(),
    version: Version = Version.HTTP_1_1,
) raises -> Request:
    """Constructs a `perno_http.Request` for unit and integration tests."""
    return Request(
        method=method,
        uri=Uri.from_static(uri_str),
        version=version,
        headers=headers^,
        body=body^,
    )


def make_json_request(
    method: Method,
    uri_str: StaticString,
    json_body: StaticString,
) raises -> Request:
    """Constructs a JSON `Request` with `Content-Type: application/json`."""
    var hdrs = HeaderMap()
    hdrs.append(HeaderId.CONTENT_TYPE, "application/json")
    return Request(
        method=method,
        uri=Uri.from_static(uri_str),
        headers=hdrs^,
        body=Body.from_static(json_body),
    )


def read_response_bytes[
    I: Io
](mut io: I, mut resp: Response, max_bytes: Int = 1024 * 1024) raises -> Bytes:
    """Consumes `resp.body` into `Bytes` (works for Static, Full, and Stream).
    """
    var b = resp.take_body()
    return b^.collect(io, max_bytes=max_bytes)


def read_response_string[
    I: Io
](mut io: I, mut resp: Response, max_bytes: Int = 1024 * 1024) raises -> String:
    """Consumes `resp.body` as UTF-8 `String`."""
    var raw = read_response_bytes(io, resp, max_bytes=max_bytes)
    return String(unsafe_from_utf8=raw.as_span())


def assert_status(ref resp: Response, expected: StatusCode) raises:
    assert_equal(resp.status, expected)


def assert_body_contains[
    I: Io
](mut io: I, mut resp: Response, needle: StaticString) raises -> String:
    var text = read_response_string(io, resp)
    if case .some(_) = text.find(needle):
        return text^
    raise Error("response body missing expected substring: " + String(needle))
