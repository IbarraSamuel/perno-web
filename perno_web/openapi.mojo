"""Zero-private-API OpenAPI 3.1 builder, cached `/openapi.json` endpoint, and CSP-hardened docs UI.

Built solely on public `std.reflection.reflect[T]`, opt-in `OpenApiSchema` /
`OpenApiInput` / `OpenApiOutput` traits, and `SchemaRegistry.register_raw_schema`
(enabling wire-accurate `perno_web_mojn` integration via `mojn.write_json_schema[T]`).
Generates the OpenAPI 3.1.0 document once at startup and serves `GET /openapi.json`
from a single immutable cached `Bytes` (`alloc_spy == 0`).
"""

from std.collections import Array, Dict, List, Span

from perno.bytes import Bytes, BytesMut
from perno.spi import Send
from perno_http import Body, HeaderId, HeaderMap, Response, StatusCode
from perno_web._fmt import escape_html
from perno_web._openapi_schema import (
    OPENAPI_DEFAULT_MAX_DEPTH,
    OpenApiInput,
    OpenApiOutput,
    OpenApiParam,
    OpenApiSchema,
    RouteSchema,
    RouteSchemaFn,
    SchemaRegistry,
    _escape_json_str,
)
from perno_web.error import WebError
from perno_web.extract import State
from perno_web.router import App, MethodFilter, RouteRecord, Router


# ===-----------------------------------------------------------------------===#
# OpenApiInfo & OpenApiSpec (Cached Immutable Bytes, `alloc_spy == 0` Serve)
# ===-----------------------------------------------------------------------===#


struct OpenApiInfo(Copyable, Defaultable, Deinitable, Movable, Send):
    """Top-level OpenAPI 3.1 `info` object."""

    var title: String
    var version: String
    var description: Optional[String]

    def __init__(out self):
        self.title = String("Perno-Web API")
        self.version = String("0.2.0")
        self.description = None

    def __init__(
        out self,
        var title: String,
        var version: String = String("0.2.0"),
        var description: Optional[String] = None,
    ):
        self.title = title^
        self.version = version^
        self.description = description^

    def __init__(out self, *, copy: Self):
        self.title = copy.title
        self.version = copy.version
        self.description = copy.description.copy()


struct OpenApiSpec(Copyable, Deinitable, Movable, Send):
    """Pre-rendered immutable OpenAPI 3.1.0 JSON specification (`alloc_spy == 0` on serve).
    """

    var _json: Bytes
    var schema_count: Int
    var path_count: Int

    def __init__(
        out self, var json: Bytes, schema_count: Int = 0, path_count: Int = 0
    ):
        self._json = json^
        self.schema_count = schema_count
        self.path_count = path_count

    def __init__(out self, *, copy: Self):
        self._json = copy._json.copy()
        self.schema_count = copy.schema_count
        self.path_count = copy.path_count

    @inline(.always)
    def json_bytes(self) -> Bytes:
        """Zero-copy ref-counted `Bytes` view of the pre-rendered OpenAPI 3.1 JSON.
        """
        return self._json.copy()

    def to_response(self) -> Response:
        """Builds a `200 OK` `application/json` response with zero heap allocations (`alloc_spy == 0`).
        """
        var hdrs = HeaderMap()
        hdrs.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/json; charset=utf-8"),
        )
        return Response(
            status=StatusCode.OK,
            headers=hdrs^,
            body=Body.full(self._json.copy()),
        )

    def mount(
        self, mut router: Router, path: StaticString = "/openapi.json"
    ) raises WebError:
        """Mounts cached `GET /openapi.json` onto `router` (`alloc_spy == 0` per request).
        """
        router.with_state(self.copy())

        def _serve_openapi(var st: State[OpenApiSpec]) -> Response:
            return st.value.to_response()

        router.get(path, _serve_openapi)

    def mount(
        self, mut app: App, path: StaticString = "/openapi.json"
    ) raises WebError:
        """Mounts cached `GET /openapi.json` onto `app` (`alloc_spy == 0` per request).
        """
        app.with_state(self.copy())

        def _serve_openapi(var st: State[OpenApiSpec]) -> Response:
            return st.value.to_response()

        app.get(path, _serve_openapi)


# ===-----------------------------------------------------------------------===#
# OpenApiBuilder (Startup-Only OpenAPI 3.1.0 Generator)
# ===-----------------------------------------------------------------------===#


def _convert_route_pattern_to_openapi(pattern: String) -> String:
    """Converts `:id` / `*rest` route segments to OpenAPI `{id}` / `{rest}` path templates.
    """
    var sp = pattern.as_bytes()
    var n = len(sp)
    var out = List[UInt8](capacity=n + 8)
    var i = 0
    while i < n:
        var b = sp[i]
        if (b == UInt8(ord(":")) or b == UInt8(ord("*"))) and (
            i == 0 or sp[i - 1] == UInt8(ord("/"))
        ):
            out.append(UInt8(ord("{")))
            i += 1
            while i < n and sp[i] != UInt8(ord("/")):
                out.append(sp[i])
                i += 1
            out.append(UInt8(ord("}")))
        else:
            out.append(b)
            i += 1
    return String(unsafe_from_utf8=Span(out))


struct _OperationEntry(Copyable, Deinitable, Movable):
    var method_lower: StaticString
    var record: RouteRecord
    var schema: RouteSchema
    var api_key_scheme_name: Optional[String]

    def __init__(
        out self,
        method_lower: StaticString,
        record: RouteRecord,
        var schema: RouteSchema,
        var api_key_scheme_name: Optional[String] = None,
    ):
        self.method_lower = method_lower
        self.record = record.copy()
        self.schema = schema^
        self.api_key_scheme_name = api_key_scheme_name^

    def __init__(out self, *, copy: Self):
        self.method_lower = copy.method_lower
        self.record = copy.record.copy()
        self.schema = copy.schema.copy()
        self.api_key_scheme_name = copy.api_key_scheme_name.copy()


def _sanitize_scheme_suffix(header_name: StringSpan) -> String:
    var b = header_name.as_bytes()
    var out = List[UInt8](capacity=max(len(b), 1))
    for i in range(len(b)):
        var c = b[i]
        if c >= UInt8(ord("A")) and c <= UInt8(ord("Z")):
            out.append(c + 32)
        elif (
            (c >= UInt8(ord("a")) and c <= UInt8(ord("z")))
            or (c >= UInt8(ord("0")) and c <= UInt8(ord("9")))
            or c == UInt8(ord("_"))
        ):
            out.append(c)
        else:
            out.append(UInt8(ord("_")))
    if len(out) == 0:
        return String("header")
    return String(unsafe_from_utf8=Span(out))


@inline(.always)
def _allows_request_body(
    method_lower: StaticString, method_mask: UInt16
) -> Bool:
    if (
        method_lower == "get"
        or method_lower == "head"
        or method_lower == "trace"
    ):
        return False
    if method_mask == MethodFilter.ANY.bits and (
        method_lower == "delete"
        or method_lower == "options"
        or method_lower == "connect"
    ):
        return False
    return True


def _write_operation_json(op: _OperationEntry, mut out: BytesMut):
    out.push(UInt8(ord("{")))
    var need_comma = False

    if op.record.meta.summary.byte_length() > 0:
        out.extend('"summary":'.as_bytes())
        out.extend(
            _escape_json_str(op.record.meta.summary.as_bytes()).as_bytes()
        )
        need_comma = True

    if op.record.meta.description.byte_length() > 0:
        if need_comma:
            out.push(UInt8(ord(",")))
        out.extend('"description":'.as_bytes())
        out.extend(
            _escape_json_str(op.record.meta.description.as_bytes()).as_bytes()
        )
        need_comma = True

    if op.record.meta.tag.byte_length() > 0:
        if need_comma:
            out.push(UInt8(ord(",")))
        out.extend('"tags":['.as_bytes())
        out.extend(_escape_json_str(op.record.meta.tag.as_bytes()).as_bytes())
        out.push(UInt8(ord("]")))
        need_comma = True

    if op.record.meta.deprecated:
        if need_comma:
            out.push(UInt8(ord(",")))
        out.extend('"deprecated":true'.as_bytes())
        need_comma = True

    # Parameters: route path params (merged with typed Path[T] schemas, zero duplicates) + query/header params
    var has_params = len(op.record.param_names) > 0 or len(op.schema.params) > 0
    if has_params:
        if need_comma:
            out.push(UInt8(ord(",")))
        out.extend('"parameters":['.as_bytes())
        var p_first = True
        for pi in range(len(op.record.param_names)):
            ref pname = op.record.param_names[pi]
            var pschema = String('{"type":"string"}')
            var matched_exact = False
            for si in range(len(op.schema.params)):
                ref sp = op.schema.params[si]
                if sp.location == "path" and sp.name == pname:
                    pschema = sp.schema_json
                    matched_exact = True
                    break
            if not matched_exact and pi == 0:
                for si in range(len(op.schema.params)):
                    ref sp = op.schema.params[si]
                    if sp.location == "path" and sp.name.byte_length() == 0:
                        pschema = sp.schema_json
                        break
            if not p_first:
                out.push(UInt8(ord(",")))
            p_first = False
            out.extend('{"name":'.as_bytes())
            out.extend(_escape_json_str(pname.as_bytes()).as_bytes())
            out.extend(',"in":"path","required":true,"schema":'.as_bytes())
            out.extend(pschema.as_bytes())
            out.push(UInt8(ord("}")))
        for pi in range(len(op.schema.params)):
            ref p = op.schema.params[pi]
            if p.location == "path":
                if p.name.byte_length() == 0:
                    continue
                var already = False
                for ri in range(len(op.record.param_names)):
                    if op.record.param_names[ri] == p.name:
                        already = True
                        break
                if already:
                    continue
            if not p_first:
                out.push(UInt8(ord(",")))
            p_first = False
            out.extend('{"name":'.as_bytes())
            out.extend(_escape_json_str(p.name.as_bytes()).as_bytes())
            out.extend(',"in":'.as_bytes())
            out.extend(_escape_json_str(p.location.as_bytes()).as_bytes())
            out.extend(',"required":'.as_bytes())
            out.extend("true".as_bytes() if p.required else "false".as_bytes())
            out.extend(',"schema":'.as_bytes())
            out.extend(p.schema_json.as_bytes())
            out.push(UInt8(ord("}")))
        out.push(UInt8(ord("]")))
        need_comma = True

    # Request body (omitted on GET/HEAD/TRACE and non-body MethodFilter.ANY expansions)
    if _allows_request_body(op.method_lower, op.record.method_mask):
        if case .some(ref rct) = op.schema.request_content_type:
            if case .some(ref rsch) = op.schema.request_schema:
                if need_comma:
                    out.push(UInt8(ord(",")))
                out.extend('"requestBody":{"required":'.as_bytes())
                out.extend(
                    "true".as_bytes() if op.schema.request_required else "false".as_bytes()
                )
                out.extend(',"content":{'.as_bytes())
                out.extend(_escape_json_str(rct.as_bytes()).as_bytes())
                out.extend(':{"schema":'.as_bytes())
                out.extend(rsch.as_bytes())
                out.extend("}}}".as_bytes())
                need_comma = True

    # Security requirements
    if op.schema.security_bearer or Bool(op.api_key_scheme_name):
        if need_comma:
            out.push(UInt8(ord(",")))
        out.extend('"security":['.as_bytes())
        var s_first = True
        if op.schema.security_bearer:
            out.extend('{"bearerAuth":[]}'.as_bytes())
            s_first = False
        if case .some(ref ak_scheme) = op.api_key_scheme_name:
            if not s_first:
                out.push(UInt8(ord(",")))
            out.push(UInt8(ord("{")))
            out.extend(_escape_json_str(ak_scheme.as_bytes()).as_bytes())
            out.extend(":[]}".as_bytes())
        out.push(UInt8(ord("]")))
        need_comma = True

    # Responses (required in OpenAPI 3.1)
    if need_comma:
        out.push(UInt8(ord(",")))
    var status_str = String(op.schema.response_status)
    out.extend('"responses":{'.as_bytes())
    out.extend(_escape_json_str(status_str.as_bytes()).as_bytes())
    out.extend(':{"description":"OK"'.as_bytes())
    if case .some(ref ct) = op.schema.response_content_type:
        if case .some(ref sch) = op.schema.response_schema:
            out.extend(',"content":{'.as_bytes())
            out.extend(_escape_json_str(ct.as_bytes()).as_bytes())
            out.extend(':{"schema":'.as_bytes())
            out.extend(sch.as_bytes())
            out.extend("}}".as_bytes())
    out.extend("}}}".as_bytes())


struct OpenApiBuilder:
    """Startup-only OpenAPI 3.1.0 specification generator."""

    @staticmethod
    def from_records(
        records: List[RouteRecord],
        info: OpenApiInfo = OpenApiInfo(),
        max_depth: Int = OPENAPI_DEFAULT_MAX_DEPTH,
    ) -> OpenApiSpec:
        var reg = SchemaRegistry(max_depth=max_depth)
        var path_order = List[String]()
        var path_ops = Dict[String, List[_OperationEntry]]()
        var has_bearer_sec = False
        var api_key_header_to_scheme = Dict[String, String]()
        var api_key_scheme_order = List[String]()
        var api_key_scheme_to_header = Dict[String, String]()

        var method_names: Array[StaticString, 9] = [
            "get",
            "head",
            "post",
            "put",
            "delete",
            "options",
            "patch",
            "trace",
            "connect",
        ]

        for i in range(len(records)):
            ref rec = records[i]
            var oa_path = _convert_route_pattern_to_openapi(rec.pattern)
            var rs = RouteSchema()
            if case .some(sfn) = rec.schema_fn:
                rs = sfn(reg)
            if rs.security_bearer:
                has_bearer_sec = True
            var route_ak_scheme: Optional[String] = None
            if case .some(ref akh) = rs.security_api_key_header:
                if akh in api_key_header_to_scheme:
                    try:
                        route_ak_scheme = Optional(
                            api_key_header_to_scheme[akh]
                        )
                    except:
                        pass
                else:
                    var sname: String
                    if len(api_key_scheme_order) == 0:
                        sname = String("apiKeyAuth")
                    else:
                        var base = String(
                            "apiKeyAuth_",
                            _sanitize_scheme_suffix(StringSpan(akh)),
                        )
                        sname = base
                        var idx_s = 2
                        while sname in api_key_scheme_to_header:
                            sname = String(base, "_", idx_s)
                            idx_s += 1
                    api_key_header_to_scheme[akh] = sname
                    api_key_scheme_to_header[sname] = akh
                    api_key_scheme_order.append(sname)
                    route_ak_scheme = Optional(sname^)

            if not (oa_path in path_ops):
                path_order.append(oa_path)
                path_ops[oa_path] = List[_OperationEntry]()

            for bit in range(9):
                if (rec.method_mask & UInt16(1 << bit)) != 0:
                    try:
                        path_ops[oa_path].append(
                            _OperationEntry(
                                method_names[bit],
                                rec,
                                rs.copy(),
                                route_ak_scheme.copy(),
                            )
                        )
                    except:
                        pass

        var out = BytesMut(capacity=2048)
        out.extend('{"openapi":"3.1.0","info":{"title":'.as_bytes())
        out.extend(_escape_json_str(info.title.as_bytes()).as_bytes())
        out.extend(',"version":'.as_bytes())
        out.extend(_escape_json_str(info.version.as_bytes()).as_bytes())
        if case .some(ref desc) = info.description:
            out.extend(',"description":'.as_bytes())
            out.extend(_escape_json_str(desc.as_bytes()).as_bytes())
        out.extend('},"paths":{'.as_bytes())

        for pi in range(len(path_order)):
            if pi > 0:
                out.push(UInt8(ord(",")))
            var p = path_order[pi]
            out.extend(_escape_json_str(p.as_bytes()).as_bytes())
            out.extend(":{".as_bytes())
            try:
                ref ops = path_ops[p]
                for oi in range(len(ops)):
                    if oi > 0:
                        out.push(UInt8(ord(",")))
                    out.extend(
                        _escape_json_str(
                            ops[oi].method_lower.as_bytes()
                        ).as_bytes()
                    )
                    out.push(UInt8(ord(":")))
                    _write_operation_json(ops[oi], out)
            except:
                pass
            out.push(UInt8(ord("}")))

        out.push(UInt8(ord("}")))

        # Components (schemas + optional securitySchemes)
        var has_sec = has_bearer_sec or len(api_key_scheme_order) > 0
        if reg.schema_count() > 0 or has_sec:
            out.extend(',"components":{'.as_bytes())
            var comp_first = True
            if reg.schema_count() > 0:
                out.extend('"schemas":'.as_bytes())
                reg.write_components_schemas_json(out)
                comp_first = False
            if has_sec:
                if not comp_first:
                    out.push(UInt8(ord(",")))
                out.extend('"securitySchemes":{'.as_bytes())
                var ss_first = True
                if has_bearer_sec:
                    out.extend(
                        '"bearerAuth":{"type":"http","scheme":"bearer","bearerFormat":"JWT"}'
                        .as_bytes()
                    )
                    ss_first = False
                for si in range(len(api_key_scheme_order)):
                    var sname = api_key_scheme_order[si]
                    try:
                        var akh = api_key_scheme_to_header[sname]
                        if not ss_first:
                            out.push(UInt8(ord(",")))
                        ss_first = False
                        out.extend(
                            _escape_json_str(sname.as_bytes()).as_bytes()
                        )
                        out.extend(
                            ':{"type":"apiKey","in":"header","name":'.as_bytes()
                        )
                        out.extend(_escape_json_str(akh.as_bytes()).as_bytes())
                        out.push(UInt8(ord("}")))
                    except:
                        pass
                out.push(UInt8(ord("}")))
            out.push(UInt8(ord("}")))

        out.push(UInt8(ord("}")))
        return OpenApiSpec(
            out^.freeze(),
            schema_count=reg.schema_count(),
            path_count=len(path_order),
        )

    @staticmethod
    def from_router(
        router: Router,
        info: OpenApiInfo = OpenApiInfo(),
        max_depth: Int = OPENAPI_DEFAULT_MAX_DEPTH,
    ) -> OpenApiSpec:
        return Self.from_records(
            router.route_records(), info=info, max_depth=max_depth
        )

    @staticmethod
    def from_app(
        app: App,
        info: OpenApiInfo = OpenApiInfo(),
        max_depth: Int = OPENAPI_DEFAULT_MAX_DEPTH,
    ) -> OpenApiSpec:
        return Self.from_records(
            app.route_records(), info=info, max_depth=max_depth
        )


# ===-----------------------------------------------------------------------===#
# Opt-In CSP-Hardened OpenApiDocsRouter (Disabled By Default)
# ===-----------------------------------------------------------------------===#


struct OpenApiDocsConfig(Copyable, Deinitable, Movable, Send):
    """Opt-in CSP-hardened docs UI configuration (disabled by default)."""

    var enabled: Bool
    var docs_path: StaticString
    var spec_path: StaticString
    var docs_js_path: StaticString
    var docs_css_path: StaticString
    var title: String

    def __init__(
        out self,
        *,
        enabled: Bool = False,
        docs_path: StaticString = "/docs",
        spec_path: StaticString = "/openapi.json",
        docs_js_path: StaticString = "/_openapi_docs.js",
        docs_css_path: StaticString = "/_openapi_docs.css",
        var title: String = String("API Documentation"),
    ):
        self.enabled = enabled
        self.docs_path = docs_path
        self.spec_path = spec_path
        self.docs_js_path = docs_js_path
        self.docs_css_path = docs_css_path
        self.title = title^

    def __init__(out self, *, copy: Self):
        self.enabled = copy.enabled
        self.docs_path = copy.docs_path
        self.spec_path = copy.spec_path
        self.docs_js_path = copy.docs_js_path
        self.docs_css_path = copy.docs_css_path
        self.title = copy.title


struct _CachedDocsAssets(Copyable, Deinitable, Movable, Send):
    var html: Bytes
    var js: Bytes
    var css: Bytes

    def __init__(out self, var html: Bytes, var js: Bytes, var css: Bytes):
        self.html = html^
        self.js = js^
        self.css = css^

    def __init__(out self, *, copy: Self):
        self.html = copy.html.copy()
        self.js = copy.js.copy()
        self.css = copy.css.copy()


def _render_docs_css() -> Bytes:
    comptime CSS: StaticString = (
        "body{font-family:system-ui,-apple-system,sans-serif;max-width:960px;"
        "margin:2rem auto;padding:0 1rem;color:#111;background:#fafafa}"
        "h1{margin:0 0 .5rem}a{color:#0b57d0}.op{border:1px solid #ddd;"
        "border-radius:6px;margin:.75rem 0;background:#fff;padding:.6rem .9rem}"
        ".m{display:inline-block;min-width:4.5rem;font-weight:700;"
        "text-transform:uppercase;font-size:.8rem;padding:.15rem .45rem;"
        "border-radius:4px;background:#e8f0fe;color:#174ea6;margin-right:.5rem}"
        "pre{background:#f3f4f6;padding:.75rem;border-radius:6px;overflow:auto;"
        "font-size:.85rem}summary{cursor:pointer;font-weight:600}"
    )
    return Bytes.from_static(CSS)


def _render_docs_js(spec_path: StaticString) -> Bytes:
    var js = String(
        "(function(){var u=",
        _escape_json_str(spec_path.as_bytes()),
        (
            ';var root=document.getElementById("ops");'
            'var raw=document.getElementById("spec");'
            "function el(t,c,txt){var n=document.createElement(t);"
            "if(c)n.className=c;if(txt!=null)n.textContent=txt;return n;}"
            "function render(doc){"
            "if(raw)raw.textContent=JSON.stringify(doc,null,2);"
            'if(!root)return;root.textContent="";'
            "var paths=doc.paths||{};"
            "Object.keys(paths).forEach(function(p){"
            "var item=paths[p]||{};"
            "Object.keys(item).forEach(function(m){"
            "var op=item[m]||{};"
            'var d=el("details","op");'
            'var s=el("summary");'
            's.appendChild(el("span","m",m));'
            's.appendChild(el("code",null,p));'
            'if(op.summary)s.appendChild(el("span",null," — "+op.summary));'
            "d.appendChild(s);"
            'd.appendChild(el("pre",null,JSON.stringify(op,null,2)));'
            "root.appendChild(d);});});}"
            "fetch(u).then(function(r){return r.json();}).then(render).catch("
            "function(){try{if(raw)render(JSON.parse(raw.textContent));}catch(e){}});"
            "})();"
        ),
    )
    return Bytes.copy_from(js.as_bytes())


def _render_csp_docs_html(
    title: StringSpan,
    spec_path: StaticString,
    spec_json: Span[UInt8, _] = Span[UInt8, ImmStaticOrigin](),
    docs_js_path: StaticString = "/_openapi_docs.js",
    docs_css_path: StaticString = "/_openapi_docs.css",
) -> Bytes:
    """Renders an HTML-escaped, self-contained, zero-CDN OpenAPI 3.1 interactive viewer page under strict CSP.
    """
    var esc_title = escape_html(title.as_bytes())
    var esc_spec_path = escape_html(spec_path.as_bytes())
    var esc_js_path = escape_html(docs_js_path.as_bytes())
    var esc_css_path = escape_html(docs_css_path.as_bytes())
    var esc_spec_body = escape_html(spec_json)
    var s = String(
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>',
        esc_title,
        '</title><link rel="stylesheet" href="',
        esc_css_path,
        '"></head><body><h1>',
        esc_title,
        '</h1><p>OpenAPI 3.1 spec: <a href="',
        esc_spec_path,
        '">',
        esc_spec_path,
        (
            '</a></p><div id="ops"></div><details><summary>Raw OpenAPI 3.1'
            ' JSON</summary><pre id="spec">'
        ),
        esc_spec_body,
        '</pre></details><script src="',
        esc_js_path,
        '" defer></script></body></html>',
    )
    return Bytes.copy_from(s.as_bytes())


struct OpenApiDocsRouter:
    """Opt-in CSP-hardened OpenAPI docs UI mounter (disabled unless `config.enabled == True`).
    """

    @staticmethod
    def mount(
        mut router: Router,
        spec: OpenApiSpec,
        config: OpenApiDocsConfig,
    ) raises WebError:
        spec.mount(router, config.spec_path)
        if not config.enabled:
            return
        var spec_bytes = spec.json_bytes()
        router.with_state(
            _CachedDocsAssets(
                _render_csp_docs_html(
                    config.title,
                    config.spec_path,
                    spec_bytes.as_span(),
                    config.docs_js_path,
                    config.docs_css_path,
                ),
                _render_docs_js(config.spec_path),
                _render_docs_css(),
            )
        )

        def _serve_docs(var st: State[_CachedDocsAssets]) -> Response:
            var hdrs = HeaderMap()
            hdrs.append_validated(
                HeaderId.CONTENT_TYPE,
                Bytes(),
                Bytes.from_static("text/html; charset=utf-8"),
            )
            hdrs.append_validated(
                HeaderId.CUSTOM,
                Bytes.from_static("content-security-policy"),
                Bytes.from_static(
                    "default-src 'none'; script-src 'self'; style-src 'self';"
                    " connect-src 'self'; frame-ancestors 'none'; base-uri"
                    " 'none'"
                ),
            )
            hdrs.append_validated(
                HeaderId.X_CONTENT_TYPE_OPTIONS,
                Bytes(),
                Bytes.from_static("nosniff"),
            )
            return Response(
                status=StatusCode.OK,
                headers=hdrs^,
                body=Body.full(st.value.html.copy()),
            )

        def _serve_docs_js(var st: State[_CachedDocsAssets]) -> Response:
            var hdrs = HeaderMap()
            hdrs.append_validated(
                HeaderId.CONTENT_TYPE,
                Bytes(),
                Bytes.from_static("application/javascript; charset=utf-8"),
            )
            hdrs.append_validated(
                HeaderId.X_CONTENT_TYPE_OPTIONS,
                Bytes(),
                Bytes.from_static("nosniff"),
            )
            return Response(
                status=StatusCode.OK,
                headers=hdrs^,
                body=Body.full(st.value.js.copy()),
            )

        def _serve_docs_css(var st: State[_CachedDocsAssets]) -> Response:
            var hdrs = HeaderMap()
            hdrs.append_validated(
                HeaderId.CONTENT_TYPE,
                Bytes(),
                Bytes.from_static("text/css; charset=utf-8"),
            )
            hdrs.append_validated(
                HeaderId.X_CONTENT_TYPE_OPTIONS,
                Bytes(),
                Bytes.from_static("nosniff"),
            )
            return Response(
                status=StatusCode.OK,
                headers=hdrs^,
                body=Body.full(st.value.css.copy()),
            )

        router.get(config.docs_path, _serve_docs)
        router.get(config.docs_js_path, _serve_docs_js)
        router.get(config.docs_css_path, _serve_docs_css)
