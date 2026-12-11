"""Cross-compilation verification for `perno-web` targeting `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`."""

from std.collections import List
from std.os import remove
from std.os.path import exists
from std.subprocess import run
from std.testing import TestSuite, assert_true


def _cleanup_file(path: String):
    if exists(path):
        try:
            remove(path)
        except:
            pass


def _run_checked(cmd: String) raises -> String:
    var marker = "__PERNO_WEB_CC_OK__"
    var full_cmd = String(t"{cmd} 2>&1 && echo {marker}")
    var out = run(full_cmd)
    if marker not in out:
        raise Error(String(t"command failed:\n  cmd: {cmd}\n  output:\n{out}"))
    return out


def _read_text(path: String) raises -> String:
    with open(path, "r") as f:
        return f.read()


def _verify_module_cross_compile(
    module_path: String, triple: String, emit: String = "llvm"
) raises:
    var sanitized = module_path.replace("/", "_").replace(".", "_")
    var ext = "s" if emit == "asm" else "ll"
    var out_path = String(t"/tmp/perno_web_cc_{sanitized}_{triple}.{ext}")
    try:
        _ = _run_checked(
            String(
                t"mojo build --Werror -I . --target-triple {triple}"
                t" --emit={emit} {module_path} -o {out_path}"
            )
        )
        assert_true(
            exists(out_path),
            String(t"missing {emit} output for {module_path} ({triple})"),
        )
        var content = _read_text(out_path)
        assert_true(
            content.byte_length() > 0,
            String(t"empty {emit} output for {module_path} ({triple})"),
        )
        if emit == "llvm":
            assert_true(
                triple in content,
                String(t"expected target triple {triple} in {out_path}"),
            )
    finally:
        _cleanup_file(out_path)


def _verify_linux_prelude_driver(triple: String) raises:
    var driver_path = String(t"/tmp/perno_web_cross_driver_{triple}.mojo")
    var out_ll = String(t"/tmp/perno_web_cross_driver_{triple}.ll")
    var driver_src = String(
        "from perno import SockAddr\nfrom perno.service import Service\nfrom"
        " perno_web import (\n    App,\n    BodyLimitLayer,\n   "
        " CompressionLayer,\n    ConnInfo,\n    Cookie,\n    CookieJar,\n   "
        " Cookies,\n    CorsLayer,\n    DecompressionLayer,\n    Extension,\n  "
        "  Form,\n    Headers,\n    Html,\n    Json,\n    MethodFilter,\n   "
        " Multipart,\n    Path,\n    Query,\n    RawBytes,\n    Redirect,\n   "
        " Request,\n    RequestIdLayer,\n    RequestParts,\n    Response,\n   "
        " RouteMeta,\n    Router,\n    SameSite,\n    SecurityHeadersLayer,\n  "
        "  ServeDir,\n    ServeFile,\n    ShardState,\n    Sse,\n   "
        " SseEvent,\n    State,\n    StatusCode,\n    Text,\n   "
        " TimeoutLayer,\n    WebContext,\n    WebError,\n    WebErrorCode,\n   "
        " WebSocketUpgrade,\n    WsCloseCode,\n    WsConfig,\n   "
        " WsMessage,\n)\nfrom perno_web.auth import BearerAuth,"
        " JwtKeyRing\nfrom perno_web.experimental import (\n   "
        " OpenApiRouteCatalog,\n    WebRuntimeStats,\n)\nfrom perno_web.metrics"
        " import MetricsLayer, MetricsRegistry\nfrom perno_web.openapi import"
        " OpenApiBuilder, OpenApiInfo\nfrom perno_web.security import ClientIp,"
        " RateLimitLayer, TrustedProxyLayer\nfrom perno_web.session import"
        " InMemorySessionStore, SessionLayer\nfrom perno_web.stream import"
        " NdjsonLineReader, is_ndjson_content_type\nfrom perno_web.spi import"
        " (\n    PERNO_WEB_VERSION,\n    DeflateEncoder,\n    GzipDecoder,\n   "
        " RadixTree,\n    ResponseScratchPool,\n   "
        " WsFrameCodec,\n)\n\n@fieldwise_init\nstruct _OutDto(Defaultable,"
        " Deinitable, Movable):\n    var ok: Bool\n    var id: Int\n\ndef"
        " _ping(var id: Path[Int]) -> Json[_OutDto]:\n    return"
        " Json(_OutDto(True, id.value))\n\ndef main() raises:\n    _ ="
        " PERNO_WEB_VERSION\n    var app = App()\n    app.get('/items/{id}',"
        " _ping)\n    var cat = OpenApiRouteCatalog.from_app(app)\n    _ ="
        " cat^\n    var svc = (\n        app^.into_service()\n        |"
        " RequestIdLayer()\n        | SecurityHeadersLayer()\n        |"
        " BodyLimitLayer(1024)\n    )\n    _ = svc^\n    var tree ="
        " RadixTree()\n    _ = tree^\n    var pool ="
        " ResponseScratchPool(shard_id=0)\n    _ = pool^\n    var codec ="
        " WsFrameCodec()\n    _ = codec^\n    var gz ="
        " DeflateEncoder.encode('hello'.as_bytes())\n    _ = gz^\n    var jar ="
        " CookieJar()\n    jar.add(Cookie.create('sid', '1'))\n    _ = jar^\n  "
        "  var ev = SseEvent().event('msg').data('ok')\n    _ = ev^\n    var"
        " stats = WebRuntimeStats()\n    stats.record_match()\n    var mreg ="
        " MetricsRegistry()\n    mreg.record_match(0)\n    _ ="
        " is_ndjson_content_type('application/x-ndjson'.as_bytes())\n    var nd"
        " = NdjsonLineReader()\n    _ = nd^\n    var sstore ="
        " InMemorySessionStore(max_sessions=8)\n    _ = sstore^\n    _ ="
        " SockAddr.loopback(8080)\n"
    )
    try:
        with open(driver_path, "w") as f:
            f.write(driver_src)

        _ = _run_checked(
            String(
                t"mojo build --Werror -I . --target-triple {triple}"
                t" --emit=llvm {driver_path} -o {out_ll}"
            )
        )
        assert_true(exists(out_ll))
        var ir = _read_text(out_ll)
        assert_true(triple in ir)
    finally:
        _cleanup_file(driver_path)
        _cleanup_file(out_ll)


def test_cross_compile_perno_web_modules_linux() raises:
    var modules: List[String] = [
        "perno_web/_compat/__init__.mojo",
        "perno_web/error.mojo",
        "perno_web/scratch.mojo",
        "perno_web/response.mojo",
        "perno_web/extract.mojo",
        "perno_web/_json_num.mojo",
        "perno_web/json.mojo",
        "perno_web/router.mojo",
        "perno_web/testing.mojo",
        "perno_web/middleware.mojo",
        "perno_web/ws.mojo",
        "perno_web/sse.mojo",
        "perno_web/cookies.mojo",
        "perno_web/form_multipart.mojo",
        "perno_web/static_files.mojo",
        "perno_web/compression.mojo",
        "perno_web/_crypto.mojo",
        "perno_web/_openapi_schema.mojo",
        "perno_web/metrics.mojo",
        "perno_web/auth.mojo",
        "perno_web/session.mojo",
        "perno_web/security.mojo",
        "perno_web/openapi.mojo",
        "perno_web/stream.mojo",
        "perno_web/server.mojo",
        "perno_web/__init__.mojo",
        "perno_web/spi/__init__.mojo",
        "perno_web/experimental/__init__.mojo",
    ]
    var triples: List[String] = [
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
    ]
    for mod in modules:
        for triple in triples:
            _verify_module_cross_compile(mod, triple, "llvm")


def test_cross_compile_linux_prelude_driver() raises:
    _verify_linux_prelude_driver("x86_64-unknown-linux-gnu")
    _verify_linux_prelude_driver("aarch64-unknown-linux-gnu")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
