"""Unit tests for RFC 6265 safe cookies (`Cookie`, `SameSite`, `CookieJar`, `Cookies`)."""

from std.collections import List
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno.bytes import Bytes
from perno.core.stop import StopToken
from perno.io.traits import EagerIo
from perno.service import Service
from perno_http import HeaderId, HeaderMap, Request, Response, StatusCode
from perno_web.cookies import Cookie, CookieJar, Cookies, SameSite
from perno_web.error import WebErrorCode
from perno_web.response import text_response
from perno_web.router import App


def test_cookie_safe_defaults_and_prefixes() raises:
    var c = Cookie.create("sid", "abc123")
    assert_true(c.http_only)
    assert_true(c.secure)
    assert_equal(c.same_site, Optional(SameSite.Lax))
    assert_equal(c.path, Optional(String("/")))
    assert_equal(
        c.format_set_cookie(),
        "sid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax",
    )

    # __Host- requires secure=True, path="/", domain=None
    var host_ok = Cookie.create("__Host-csrf", "tok99")
    assert_true(Bool(host_ok.format_set_cookie().find("__Host-csrf=tok99")))

    var host_no_sec = False
    try:
        _ = Cookie.create("__Host-csrf", "tok99", secure=False)
    except err:
        host_no_sec = err.code == WebErrorCode.INVALID_COOKIE
    assert_true(host_no_sec)

    var host_with_dom = False
    try:
        _ = Cookie.create(
            "__Host-csrf", "tok99", domain=Optional(String("example.com"))
        )
    except err:
        host_with_dom = err.code == WebErrorCode.INVALID_COOKIE
    assert_true(host_with_dom)

    var host_bad_path = False
    try:
        _ = Cookie.create("__Host-csrf", "tok99", path=Optional(String("/app")))
    except err:
        host_bad_path = err.code == WebErrorCode.INVALID_COOKIE
    assert_true(host_bad_path)

    # __Secure- requires secure=True
    var sec_ok = Cookie.create(
        "__Secure-pref", "dark", domain=Optional(String("example.com"))
    )
    assert_true(Bool(sec_ok.format_set_cookie().find("Domain=example.com")))
    var sec_bad = False
    try:
        _ = Cookie.create("__Secure-pref", "dark", secure=False)
    except err:
        sec_bad = err.code == WebErrorCode.INVALID_COOKIE
    assert_true(sec_bad)

    # SameSite=None requires secure=True
    var ss_none_ok = Cookie.create(
        "third", "1", same_site=Optional(SameSite.None_), secure=True
    )
    assert_true(Bool(ss_none_ok.format_set_cookie().find("SameSite=None")))
    var ss_none_bad = False
    try:
        _ = Cookie.create(
            "third", "1", same_site=Optional(SameSite.None_), secure=False
        )
    except err:
        ss_none_bad = err.code == WebErrorCode.INVALID_COOKIE
    assert_true(ss_none_bad)


def test_cookie_rfc6265_name_value_validation() raises:
    for bad_name in ["", "bad name", "a;b", "a=b", "a\nb", "(foo)"]:
        var rejected = False
        try:
            _ = Cookie.create(bad_name, "val")
        except err:
            rejected = err.code == WebErrorCode.INVALID_COOKIE
        assert_true(rejected)

    for bad_val in ["a;b", "a b", "a,b", "a\\b", 'a"b', "a\r\nb"]:
        var rejected = False
        try:
            _ = Cookie.create("good", bad_val)
        except err:
            rejected = err.code == WebErrorCode.INVALID_COOKIE
        assert_true(rejected)

    # Quoted value allowed
    var q = Cookie.create("q", '"hello"')
    assert_equal(q.value, '"hello"')


def test_cookie_jar_multi_header_and_extractor() raises:
    def _cookie_handler(var cookies: Cookies) raises -> Response:
        var a = cookies.get("a").or_else("none")
        var b = cookies.get("b").or_else("none")
        var jar = cookies^.into_jar()
        jar.add(Cookie.create("c", "3"))
        jar.remove("a")
        var resp = text_response(String(a, ":", b))
        jar.apply(resp.headers)
        return resp^

    var app = App()
    app.get("/cookies", _cookie_handler)
    var svc = app^.into_service()
    var io = EagerIo()
    var tok = StopToken()

    # Multiple Cookie headers parsed via get_all_into without comma-folding
    var req = (
        Request.builder()
        .uri("/cookies")
        .header(HeaderId.COOKIE, 'a=1; ignored_bad_pair; b="2"')
        .header(HeaderId.COOKIE, "extra=xyz")
        .build()
    )
    var resp = svc.call(io, req^, tok)
    assert_equal(resp.status, StatusCode.OK)
    assert_equal(resp.take_body().collect(io), Bytes.from_static("1:2"))

    # Separate Set-Cookie headers (never comma-folded)
    var set_cookies = List[Bytes]()
    resp.headers.get_all_into(HeaderId.SET_COOKIE, set_cookies)
    assert_equal(len(set_cookies), 2)
    assert_equal(
        set_cookies[0],
        Bytes.from_static("c=3; Path=/; Secure; HttpOnly; SameSite=Lax"),
    )
    assert_true(
        Bool(
            String(from_utf8_lossy=set_cookies[1].as_span()).find(
                "a=; Path=/; Max-Age=0"
            )
        )
    )

    # Strict cookie header parsing rejects invalid pairs
    var hdrs = HeaderMap()
    hdrs.append(HeaderId.COOKIE, "good=1; bad pair; other=2")
    var lenient = Cookies.from_headers(hdrs, strict=False)
    assert_equal(len(lenient), 2)
    var strict_failed = False
    try:
        _ = Cookies.from_headers(hdrs, strict=True)
    except err:
        strict_failed = err.code == WebErrorCode.INVALID_COOKIE
    assert_true(strict_failed)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
