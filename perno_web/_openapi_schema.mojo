"""Zero-private-API OpenAPI 3.1 schema traits, `SchemaRegistry`, and `RouteSchema` (`perno_web._openapi_schema`).

Uses ONLY public `std.reflection.reflect[T]` plus opt-in `OpenApiSchema` /
`OpenApiInput` / `OpenApiOutput` traits and `SchemaRegistry.register_raw_schema`
(enabling wire-accurate `perno_web_mojn` integration via `mojn.write_json_schema[T]`).
"""

from std.builtin.rebind import downcast
from std.builtin.tuple import __TupleLike
from std.collections import Array, Dict, List, Span
from std.reflection import reflect
from std.sys import size_of

from perno.bytes import Bytes, BytesMut
from perno.spi import Send
from perno_web._compat import EnumLike
from perno_web._fmt import escape_json_string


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


def _sanitize_full_schema_name(raw: Span[UInt8, _]) -> String:
    """Sanitizes a full module-qualified Mojo type name into a collision-free OpenAPI schema key.
    """
    var n = len(raw)
    var out = List[UInt8](capacity=max(n, 1))
    for i in range(n):
        var b = raw[i]
        var ok = (
            (b >= UInt8(ord("A")) and b <= UInt8(ord("Z")))
            or (b >= UInt8(ord("a")) and b <= UInt8(ord("z")))
            or (b >= UInt8(ord("0")) and b <= UInt8(ord("9")))
            or b == UInt8(ord("_"))
            or b == UInt8(ord("-"))
        )
        out.append(b if ok else UInt8(ord("_")))
    if len(out) == 0:
        return String("Anonymous")
    return String(unsafe_from_utf8=Span(out))


def _escape_json_str(s: Span[UInt8, _]) -> String:
    return escape_json_string(s)


def _is_array_schema_type[T: AnyType]() -> Bool:
    comptime if reflect[T].base_name() == "Array" and conforms_to(
        T, IterableOwned
    ):
        comptime Elem = downcast[T, IterableOwned].IteratorOwnedType.Element
        comptime esz = size_of[Elem]()
        comptime count = (size_of[T]() // esz) if esz > 0 else 0
        return T == Array[Elem, count]
    return False


def _is_typed_string_dict_schema_type[T: AnyType]() -> Bool:
    comptime if reflect[T].base_name() == "Dict" and conforms_to(T, Iterable):
        comptime It = downcast[T, Iterable].IteratorType[origin_of()]
        comptime if reflect[It].field_count() >= 1:
            comptime EntryIt = reflect[It].FieldAt[0].T
            comptime if conforms_to(EntryIt, Iterator):
                comptime Entry = downcast[EntryIt, Iterator].Element
                comptime if reflect[Entry].field_count() >= 3:
                    comptime K = reflect[Entry].FieldAt[1].T
                    comptime V = reflect[Entry].FieldAt[2].T
                    comptime if K == String and conforms_to(
                        V, Copyable
                    ) and conforms_to(V, Deinitable):
                        return (
                            T
                            == Dict[String, downcast[V, Copyable & Deinitable]]
                        )
    return False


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
    """Startup-only OpenAPI 3.1 `#/components/schemas` registry with cycle, depth, and name-collision guards.
    """

    var max_depth: Int
    var _schemas: Dict[String, Bytes]
    var _order: List[String]
    var _visiting: List[String]
    var _full_to_key: Dict[String, String]
    var _key_to_full: Dict[String, String]

    def __init__(out self, *, max_depth: Int = OPENAPI_DEFAULT_MAX_DEPTH):
        self.max_depth = (
            max_depth if max_depth > 0 else OPENAPI_DEFAULT_MAX_DEPTH
        )
        self._schemas = Dict[String, Bytes]()
        self._order = List[String]()
        self._visiting = List[String]()
        self._full_to_key = Dict[String, String]()
        self._key_to_full = Dict[String, String]()

    def __init__(out self, *, copy: Self):
        self.max_depth = copy.max_depth
        self._schemas = copy._schemas.copy()
        self._order = copy._order.copy()
        self._visiting = copy._visiting.copy()
        self._full_to_key = copy._full_to_key.copy()
        self._key_to_full = copy._key_to_full.copy()

    @inline(.always)
    def schema_count(self) -> Int:
        return len(self._order)

    def resolve_component_key(mut self, full_name: StringSpan) -> String:
        """Resolves a collision-free `#/components/schemas/<Key>` name for `full_name`.

        Uses the short sanitized struct name by default; if two distinct
        module-qualified types share the same short name (e.g. `v1.User` vs
        `v2.User`), disambiguates the colliding type using its full sanitized
        path (and numeric suffix if needed) so schemas never overwrite each other.
        """
        var full_str = String(full_name)
        if full_str in self._full_to_key:
            try:
                return self._full_to_key[full_str]
            except:
                pass

        var short_key = _sanitize_schema_name(full_name.as_bytes())
        var chosen = short_key
        var conflict = False
        if short_key in self._key_to_full:
            try:
                conflict = self._key_to_full[short_key] != full_str
            except:
                conflict = True
        elif short_key in self._schemas:
            conflict = True

        if conflict:
            var qual_key = _sanitize_full_schema_name(full_name.as_bytes())
            chosen = qual_key
            var suffix = 2
            while chosen in self._key_to_full or chosen in self._schemas:
                chosen = String(qual_key, "_", suffix)
                suffix += 1

        self._full_to_key[full_str] = chosen
        self._key_to_full[chosen] = full_str
        return chosen^

    def register_component_schema(
        mut self, key: StringSpan, schema_json: Span[UInt8, _]
    ) -> String:
        """Registers raw schema bytes under an already-resolved component `key` and returns `$ref`.
        """
        var k = String(key)
        if not (k in self._schemas):
            self._order.append(k)
            self._schemas[k] = Bytes.copy_from(schema_json)
        return String('{"$ref":"#/components/schemas/', k, '"}')

    def has_component_key(self, key: StringSpan) -> Bool:
        return String(key) in self._schemas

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
            elif _is_array_schema_type[T]():
                comptime if conforms_to(T, IterableOwned):
                    comptime Elem = downcast[
                        T, IterableOwned
                    ].IteratorOwnedType.Element
                    comptime esz = size_of[Elem]()
                    comptime count = (size_of[T]() // esz) if esz > 0 else 0
                    var inner_s = self.schema_for[Elem](depth + 1)
                    return String(
                        '{"type":"array","items":',
                        inner_s,
                        ',"minItems":',
                        count,
                        ',"maxItems":',
                        count,
                        "}",
                    )
                else:
                    return String('{"type":"array"}')
            elif conforms_to(T, __TupleLike):
                comptime Elems = TypeList[
                    Trait=AnyType, downcast[T, __TupleLike].__element_types
                ]()
                var s = String('{"type":"array","prefixItems":[')
                comptime for idx in range(Elems.length):
                    comptime if idx > 0:
                        s += ","
                    s += self.schema_for[Elems[idx]](depth + 1)
                s += String(
                    '],"minItems":',
                    Elems.length,
                    ',"maxItems":',
                    Elems.length,
                    ',"items":false}',
                )
                return s^
            elif _is_typed_string_dict_schema_type[T]():
                comptime if conforms_to(T, Iterable):
                    comptime It = downcast[T, Iterable].IteratorType[
                        origin_of()
                    ]
                    comptime Entry = downcast[
                        reflect[It].FieldAt[0].T, Iterator
                    ].Element
                    comptime V = reflect[Entry].FieldAt[2].T
                    var val_s = self.schema_for[V](depth + 1)
                    return String(
                        '{"type":"object","additionalProperties":', val_s, "}"
                    )
                else:
                    return String(
                        '{"type":"object","additionalProperties":true}'
                    )
            elif conforms_to(T, EnumLike):
                comptime E = downcast[T, EnumLike]
                comptime if E._enum_has_no_payloads and E._enum_is_exhaustive:
                    comptime case_names = ParameterList[E._enum_case_names]()
                    var s = String('{"type":"string","enum":[')
                    comptime for i in range(len(case_names)):
                        comptime if i > 0:
                            s += ","
                        s += _escape_json_str(
                            StaticString(
                                StringLiteral[case_names[i]]()
                            ).as_bytes()
                        )
                    s += "]}"
                    return s^
                else:
                    return String("{}")
            elif _is_optional_name(tname):
                return String('{"type":["string","null"]}')
            elif _is_list_name(tname):
                return String('{"type":"array"}')
            elif _is_dict_name(tname):
                return String('{"type":"object","additionalProperties":true}')
            elif reflect[T].is_struct():
                var key = self.resolve_component_key(StringSpan(tname))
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
