"""Zero-private-API OpenAPI 3.1 schema traits, `SchemaRegistry`, and `RouteSchema` (`perno_web._openapi_schema`).

Uses ONLY public `std.reflection.reflect[T]` plus opt-in `OpenApiSchema` /
`OpenApiInput` / `OpenApiOutput` traits and `SchemaRegistry.register_raw_schema`
(enabling wire-accurate `perno_web_mojn` integration via `mojn.write_json_schema[T]`).
"""

from std.builtin.rebind import downcast
from std.collections import Dict, List, Span
from std.reflection import reflect

from perno.bytes import Bytes, BytesMut
from perno.spi import Send


comptime OPENAPI_DEFAULT_MAX_DEPTH: Int = 32


# ===-----------------------------------------------------------------------===#
# RouteSchema & OpenApiParam
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct OpenApiParam(
    Copyable, Defaultable, Deinitable, Equatable, Movable, Send
):
    """Describes a path, query, or header parameter on an OpenAPI operation."""

    var name: String
    var location: StaticString  # "path" | "query" | "header"
    var required: Bool
    var schema_json: String

    def __init__(out self):
        self.name = String()
        self.location = "query"
        self.required = False
        self.schema_json = String('{"type":"string"}')

    def __init__(out self, *, copy: Self):
        self.name = copy.name
        self.location = copy.location
        self.required = copy.required
        self.schema_json = copy.schema_json

    def __eq__(self, other: Self) -> Bool:
        return (
            self.name == other.name
            and self.location == other.location
            and self.required == other.required
            and self.schema_json == other.schema_json
        )


struct RouteSchema(Copyable, Defaultable, Deinitable, Movable, Send):
    """Startup-captured OpenAPI 3.1 operation input/output schema metadata."""

    var request_content_type: Optional[String]
    var request_schema: Optional[String]
    var request_required: Bool
    var response_status: UInt16
    var response_content_type: Optional[String]
    var response_schema: Optional[String]
    var params: List[OpenApiParam]
    var security_bearer: Bool
    var security_api_key_header: Optional[String]

    def __init__(out self):
        self.request_content_type = None
        self.request_schema = None
        self.request_required = True
        self.response_status = 200
        self.response_content_type = None
        self.response_schema = None
        self.params = List[OpenApiParam]()
        self.security_bearer = False
        self.security_api_key_header = None

    def __init__(out self, *, copy: Self):
        self.request_content_type = copy.request_content_type.copy()
        self.request_schema = copy.request_schema.copy()
        self.request_required = copy.request_required
        self.response_status = copy.response_status
        self.response_content_type = copy.response_content_type.copy()
        self.response_schema = copy.response_schema.copy()
        self.params = copy.params.copy()
        self.security_bearer = copy.security_bearer
        self.security_api_key_header = copy.security_api_key_header.copy()

    def set_request_body(
        mut self,
        content_type: StringSpan,
        schema_json: StringSpan,
        required: Bool = True,
    ):
        self.request_content_type = Optional(String(content_type))
        self.request_schema = Optional(String(schema_json))
        self.request_required = required

    def set_response(
        mut self,
        content_type: StringSpan,
        schema_json: StringSpan,
        status: UInt16 = 200,
    ):
        self.response_status = status
        self.response_content_type = Optional(String(content_type))
        self.response_schema = Optional(String(schema_json))

    def add_param(
        mut self,
        name: StringSpan,
        location: StaticString,
        required: Bool,
        schema_json: StringSpan = '{"type":"string"}',
    ):
        self.params.append(
            OpenApiParam(String(name), location, required, String(schema_json))
        )


comptime RouteSchemaFn = def(mut SchemaRegistry) thin -> RouteSchema


# ===-----------------------------------------------------------------------===#
# Public Opt-In Schema Traits (`OpenApiSchema`, `OpenApiInput`, `OpenApiOutput`)
# ===-----------------------------------------------------------------------===#


trait OpenApiSchema:
    """Opt-in OpenAPI 3.1 / JSON Schema 2020-12 schema provider for custom types.
    """

    @staticmethod
    def openapi_schema(mut reg: SchemaRegistry) -> String:
        ...


trait OpenApiInput:
    """Opt-in OpenAPI 3.1 request extractor descriptor (body, params, security).
    """

    @staticmethod
    def openapi_input(mut reg: SchemaRegistry, mut route: RouteSchema):
        ...


trait OpenApiOutput:
    """Opt-in OpenAPI 3.1 response descriptor (status, media type, schema)."""

    @staticmethod
    def openapi_output(mut reg: SchemaRegistry, mut route: RouteSchema):
        ...


# ===-----------------------------------------------------------------------===#
# Name & JSON Escaping Helpers
# ===-----------------------------------------------------------------------===#


def _sanitize_schema_name(raw: Span[UInt8, _]) -> String:
    """Sanitizes a Mojo reflected type name into a valid OpenAPI `#/components/schemas/<Name>` key.
    """
    var n = len(raw)
    # Strip module path prefix before final '.' when no '[' precedes it.
    var start = 0
    for i in range(n):
        var b = raw[i]
        if b == UInt8(ord("[")):
            break
        if b == UInt8(ord(".")):
            start = i + 1
    var out = List[UInt8](capacity=n - start)
    for i in range(start, n):
        var b = raw[i]
        var ok = (
            (b >= UInt8(ord("A")) and b <= UInt8(ord("Z")))
            or (b >= UInt8(ord("a")) and b <= UInt8(ord("z")))
            or (b >= UInt8(ord("0")) and b <= UInt8(ord("9")))
            or b == UInt8(ord("_"))
            or b == UInt8(ord("-"))
            or b == UInt8(ord("."))
        )
        if ok:
            out.append(b)
        else:
            out.append(UInt8(ord("_")))
    if len(out) == 0:
        return String("Anonymous")
    return String(unsafe_from_utf8=Span(out))


def _escape_json_str(s: Span[UInt8, _]) -> String:
    comptime HEX = "0123456789abcdef"
    var hb = HEX.as_bytes()
    var bm = BytesMut(capacity=len(s) + 8)
    bm.push(UInt8(ord('"')))
    for i in range(len(s)):
        var b = s[i]
        if b == UInt8(ord('"')):
            bm.extend('\\"'.as_bytes())
        elif b == UInt8(ord("\\")):
            bm.extend("\\\\".as_bytes())
        elif b == 0x0A:
            bm.extend("\\n".as_bytes())
        elif b == 0x0D:
            bm.extend("\\r".as_bytes())
        elif b == 0x09:
            bm.extend("\\t".as_bytes())
        elif b < 0x20:
            bm.extend("\\u00".as_bytes())
            bm.push(hb[Int(b >> 4)])
            bm.push(hb[Int(b & 0xF)])
        else:
            bm.push(b)
    bm.push(UInt8(ord('"')))
    return String(unsafe_from_utf8=bm.as_span())


def _starts_with(sp: Span[UInt8, _], prefix: StaticString) -> Bool:
    var pb = prefix.as_bytes()
    if len(sp) < len(pb):
        return False
    for i in range(len(pb)):
        if sp[i] != pb[i]:
            return False
    return True


def _is_optional_name(name: StaticString) -> Bool:
    var b = name.as_bytes()
    return _starts_with(b, "Optional[") or _starts_with(
        b, "std.collections.optional.Optional["
    )


def _is_list_name(name: StaticString) -> Bool:
    var b = name.as_bytes()
    return _starts_with(b, "List[") or _starts_with(
        b, "std.collections.list.List["
    )


def _is_dict_name(name: StaticString) -> Bool:
    var b = name.as_bytes()
    return _starts_with(b, "Dict[") or _starts_with(
        b, "std.collections.dict.Dict["
    )


def _is_field_optional[T: AnyType]() -> Bool:
    comptime if (
        T == Bool
        or T == Int
        or T == Int8
        or T == Int16
        or T == Int32
        or T == Int64
        or T == UInt
        or T == UInt8
        or T == UInt16
        or T == UInt32
        or T == UInt64
        or T == Float32
        or T == Float64
        or T == String
        or T == StaticString
        or T == Bytes
    ):
        return False
    else:
        comptime bname = reflect[T].base_name()
        comptime tname = reflect[T].name()
        return bname == "Optional" or _is_optional_name(tname)


# ===-----------------------------------------------------------------------===#
# SchemaRegistry (Deduplicated `#/components/schemas`, Cycle Guard, Max Depth 32)
# ===-----------------------------------------------------------------------===#


struct SchemaRegistry(Copyable, Deinitable, Movable, Send):
    """Startup-only OpenAPI 3.1 `#/components/schemas` registry with cycle & depth guards.
    """

    var max_depth: Int
    var _schemas: Dict[String, Bytes]
    var _order: List[String]
    var _visiting: List[String]

    def __init__(out self, *, max_depth: Int = OPENAPI_DEFAULT_MAX_DEPTH):
        self.max_depth = (
            max_depth if max_depth > 0 else OPENAPI_DEFAULT_MAX_DEPTH
        )
        self._schemas = Dict[String, Bytes]()
        self._order = List[String]()
        self._visiting = List[String]()

    def __init__(out self, *, copy: Self):
        self.max_depth = copy.max_depth
        self._schemas = copy._schemas.copy()
        self._order = copy._order.copy()
        self._visiting = copy._visiting.copy()

    @inline(.always)
    def schema_count(self) -> Int:
        return len(self._order)

    def is_visiting(self, name: StringSpan) -> Bool:
        """Returns `True` if `name` is currently on the active schema cycle-guard stack.
        """
        var key = _sanitize_schema_name(name.as_bytes())
        return self._is_visiting(key)

    def begin_visiting(mut self, name: StringSpan):
        """Pushes `name` onto the schema cycle-guard stack."""
        self._visiting.append(_sanitize_schema_name(name.as_bytes()))

    def end_visiting(mut self):
        """Pops the top entry from the schema cycle-guard stack."""
        self._pop_visiting()

    def _is_visiting(self, name: String) -> Bool:
        for i in range(len(self._visiting)):
            if self._visiting[i] == name:
                return True
        return False

    def _pop_visiting(mut self):
        if len(self._visiting) > 0:
            _ = self._visiting.pop()

    def register_raw_schema(
        mut self, name: StaticString, schema_json: Span[UInt8, _]
    ) -> String:
        """Registers raw OpenAPI 3.1 / JSON Schema bytes under `#/components/schemas/<name>` and returns `$ref`.
        """
        return self.register_raw_schema_str(StringSpan(name), schema_json)

    def register_raw_schema_str(
        mut self, name: StringSpan, schema_json: Span[UInt8, _]
    ) -> String:
        """Registers raw OpenAPI 3.1 / JSON Schema bytes under `#/components/schemas/<name>` and returns `$ref`.
        """
        var key = _sanitize_schema_name(name.as_bytes())
        if not (key in self._schemas):
            self._order.append(key)
            self._schemas[key] = Bytes.copy_from(schema_json)
        return String('{"$ref":"#/components/schemas/', key, '"}')

    def has_schema(self, name: StringSpan) -> Bool:
        var key = _sanitize_schema_name(name.as_bytes())
        return key in self._schemas

    def schema_for[T: AnyType](mut self, depth: Int = 0) -> String:
        """Reflects `T` via public `std.reflection.reflect[T]` (or `OpenApiSchema`) with cycle & depth guards.
        """
        if depth > self.max_depth:
            return String("{}")

        comptime if conforms_to(T, OpenApiSchema):
            return downcast[T, OpenApiSchema].openapi_schema(self)
        elif T == Bool:
            return String('{"type":"boolean"}')
        elif (
            T == Int
            or T == Int8
            or T == Int16
            or T == Int32
            or T == Int64
            or T == UInt
            or T == UInt8
            or T == UInt16
            or T == UInt32
            or T == UInt64
        ):
            return String('{"type":"integer"}')
        elif T == Float32 or T == Float64:
            return String('{"type":"number"}')
        elif T == String or T == StaticString or T == Bytes:
            return String('{"type":"string"}')
        else:
            comptime tname = reflect[T].name()
            comptime bname = reflect[T].base_name()
            comptime if bname == "Optional" and conforms_to(T, IterableOwned):
                comptime Elem = downcast[
                    T, IterableOwned
                ].IteratorOwnedType.Element
                var inner_s = self.schema_for[Elem](depth + 1)
                return String('{"anyOf":[', inner_s, ',{"type":"null"}]}')
            elif bname == "List" and conforms_to(T, IterableOwned):
                comptime Elem = downcast[
                    T, IterableOwned
                ].IteratorOwnedType.Element
                var inner_s = self.schema_for[Elem](depth + 1)
                return String('{"type":"array","items":', inner_s, "}")
            elif _is_optional_name(tname):
                return String('{"type":["string","null"]}')
            elif _is_list_name(tname):
                return String('{"type":"array"}')
            elif _is_dict_name(tname):
                return String('{"type":"object","additionalProperties":true}')
            elif reflect[T].is_struct():
                var key = _sanitize_schema_name(tname.as_bytes())
                var ref_str = String(
                    '{"$ref":"#/components/schemas/', key, '"}'
                )
                if key in self._schemas or self._is_visiting(key):
                    return ref_str^

                self._visiting.append(key)
                comptime fcount = reflect[T].field_count()
                comptime fnames = reflect[T].field_names()
                var props = String('{"type":"object","properties":{')
                var req_list = List[String]()
                var first_prop = True
                comptime for idx in range(fcount):
                    comptime fname = materialize[fnames[idx]]()
                    comptime FT = reflect[T].FieldAt[idx].T
                    if not first_prop:
                        props += ","
                    first_prop = False
                    props += _escape_json_str(fname.as_bytes())
                    props += ":"
                    var fschema = self.schema_for[FT](depth + 1)
                    props += fschema
                    comptime if not _is_field_optional[FT]():
                        req_list.append(String(fname))
                props += "}"
                if len(req_list) > 0:
                    props += ',"required":['
                    for ri in range(len(req_list)):
                        if ri > 0:
                            props += ","
                        props += _escape_json_str(req_list[ri].as_bytes())
                    props += "]"
                props += "}"
                self._pop_visiting()
                if not (key in self._schemas):
                    self._order.append(key)
                    self._schemas[key] = Bytes.copy_from(props.as_bytes())
                return ref_str^
            else:
                return String("{}")

    def write_components_schemas_json(self, mut out: BytesMut):
        out.push(UInt8(ord("{")))
        for i in range(len(self._order)):
            if i > 0:
                out.push(UInt8(ord(",")))
            var key = self._order[i]
            out.extend(_escape_json_str(key.as_bytes()).as_bytes())
            out.push(UInt8(ord(":")))
            try:
                out.extend(self._schemas[key].as_span())
            except:
                out.extend("{}".as_bytes())
        out.push(UInt8(ord("}")))


# ===-----------------------------------------------------------------------===#
# Generic Startup Route-Schema Capture Helpers (0 Hot-Path Cost)
# ===-----------------------------------------------------------------------===#


def describe_extractor[
    E: AnyType
](mut reg: SchemaRegistry, mut route: RouteSchema):
    comptime if conforms_to(E, OpenApiInput):
        downcast[E, OpenApiInput].openapi_input(reg, route)
    elif conforms_to(E, OpenApiSchema):
        var s = downcast[E, OpenApiSchema].openapi_schema(reg)
        route.set_request_body("application/json", s, required=True)


def describe_response[
    R: AnyType
](mut reg: SchemaRegistry, mut route: RouteSchema):
    comptime if conforms_to(R, OpenApiOutput):
        downcast[R, OpenApiOutput].openapi_output(reg, route)
    elif conforms_to(R, OpenApiSchema):
        var s = downcast[R, OpenApiSchema].openapi_schema(reg)
        route.set_response("application/json", s, status=200)
    elif R == StaticString or R == String:
        route.set_response(
            "text/plain; charset=utf-8", '{"type":"string"}', status=200
        )
    elif R == Bytes:
        route.set_response(
            "application/octet-stream",
            '{"type":"string","format":"binary"}',
            status=200,
        )


def capture_route_schema_0[R: AnyType](mut reg: SchemaRegistry) -> RouteSchema:
    var rs = RouteSchema()
    describe_response[R](reg, rs)
    return rs^


def capture_route_schema_1[
    E1: AnyType, R: AnyType
](mut reg: SchemaRegistry) -> RouteSchema:
    var rs = RouteSchema()
    describe_extractor[E1](reg, rs)
    describe_response[R](reg, rs)
    return rs^


def capture_route_schema_2[
    E1: AnyType, E2: AnyType, R: AnyType
](mut reg: SchemaRegistry) -> RouteSchema:
    var rs = RouteSchema()
    describe_extractor[E1](reg, rs)
    describe_extractor[E2](reg, rs)
    describe_response[R](reg, rs)
    return rs^


def capture_route_schema_3[
    E1: AnyType, E2: AnyType, E3: AnyType, R: AnyType
](mut reg: SchemaRegistry) -> RouteSchema:
    var rs = RouteSchema()
    describe_extractor[E1](reg, rs)
    describe_extractor[E2](reg, rs)
    describe_extractor[E3](reg, rs)
    describe_response[R](reg, rs)
    return rs^


def capture_route_schema_4[
    E1: AnyType, E2: AnyType, E3: AnyType, E4: AnyType, R: AnyType
](mut reg: SchemaRegistry) -> RouteSchema:
    var rs = RouteSchema()
    describe_extractor[E1](reg, rs)
    describe_extractor[E2](reg, rs)
    describe_extractor[E3](reg, rs)
    describe_extractor[E4](reg, rs)
    describe_response[R](reg, rs)
    return rs^
