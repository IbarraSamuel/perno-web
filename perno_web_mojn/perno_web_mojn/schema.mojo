"""OpenAPI 3.1 / JSON Schema Draft 2020-12 bridge between `mojn` v0.3.1 and `perno_web.spi.SchemaRegistry`.

Emits wire-accurate schemas honoring `@__annotation(json_attr.*)`, fieldless
`enum`, tagged/untagged `union` (`oneOf` + `discriminator`), `OneOf[*Ts]`,
recursive cycle guards (`#/components/schemas/<Name>/$defs/...`), and custom
`JsonSchemaOverride` codecs (`JsonBytes`, `JsonInlineStr`, `JsonRaw`) with zero
`mojn` coupling in core `perno_web`.
"""

from std.collections import List, Span
from std.reflection import reflect

from mojn import JsonSchemaOverride
from perno.bytes import BytesMut
from perno_web.spi import SchemaRegistry

from .sink import write_mojn_schema_to_bytes_mut


def _is_inline_mojn_schema_type[T: AnyType]() -> Bool:
    """Returns `True` for primitive and custom leaf override types emitted inline.
    """
    comptime if conforms_to(T, JsonSchemaOverride):
        return True
    comptime match T:
        case (
            == Bool |
            == Int |
            == Int8 |
            == Int16 |
            == Int32 |
            == Int64 |
            == UInt |
            == UInt8 |
            == UInt16 |
            == UInt32 |
            == UInt64 |
            == Float32 |
            == Float64 |
            == String |
            == StaticString |
            == NoneType
        ):
            return True
        case _:
            return False


def _sanitize_component_name(raw: Span[UInt8, _]) -> String:
    """Sanitizes a Mojo reflected type name into an idempotent `#/components/schemas/<Name>` key.

    Strips the leading module path before any `[` and maps `.` inside generic
    arguments to `_` so `SchemaRegistry.register_raw_schema_str` and
    `has_schema` never re-truncate generic component keys.
    """
    var n = len(raw)
    var start = 0
    for i in range(n):
        var b = raw[i]
        if b == UInt8(ord("[")):
            break
        if b == UInt8(ord(".")):
            start = i + 1
    var out = List[UInt8](capacity=max(n - start, 1))
    for i in range(start, n):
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


def register_mojn_schema[T: AnyType](mut reg: SchemaRegistry) -> String:
    """Registers `T`'s `mojn` JSON Schema 2020-12 in `reg` and returns its schema or `$ref`.

    - Primitives and `JsonSchemaOverride` leaves are returned inline.
    - Structs, enums, unions, `OneOf`, and containers are registered under
      `#/components/schemas/<Name>` via `SchemaRegistry.register_raw_schema_str`
      with `ref_prefix = "#/components/schemas/<Name>/$defs/"` so recursive
      types resolve cleanly inside OpenAPI 3.1 documents.
    """
    comptime if _is_inline_mojn_schema_type[T]():
        var buf = BytesMut(capacity=128)
        try:
            write_mojn_schema_to_bytes_mut[T](buf, max_depth=reg.max_depth)
            return String(unsafe_from_utf8=buf.as_span())
        except:
            return String("{}")

    comptime raw_name = reflect[T].name()
    var key = reg.resolve_component_key(StringSpan(raw_name))
    if reg.has_component_key(StringSpan(key)):
        return String('{"$ref":"#/components/schemas/', key, '"}')

    var ref_prefix = String("#/components/schemas/", key, "/$defs/")
    var buf = BytesMut(capacity=256)
    try:
        write_mojn_schema_to_bytes_mut[T](
            buf,
            max_depth=reg.max_depth,
            ref_prefix=StringSpan(ref_prefix),
        )
    except:
        return String("{}")

    return reg.register_component_schema(StringSpan(key), buf.as_span())
