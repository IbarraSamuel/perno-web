"""Internal zero-allocation formatting and escaping helpers (`perno_web._fmt`).

Centralizes decimal/hex integer formatting, RFC 8259 JSON string escaping, and
HTML escaping shared across `error`, `scratch`, `openapi`, `_openapi_schema`,
`static_files`, `session`, and `metrics`.
"""

from std.collections import Array, List, Span

from perno.bytes import BytesMut


comptime HEX_LOWER: StaticString = "0123456789abcdef"


@inline(.always)
def append_hex_u64(val: UInt64, mut out: BytesMut):
    """Appends minimal lowercase hex digits of `val` (e.g. `0` -> `"0"`, `255` -> `"ff"`).
    """
    if val == 0:
        out.push(UInt8(ord("0")))
        return
    var digits = HEX_LOWER.as_bytes()
    var tmp = Array[UInt8, 16](fill=UInt8(0))
    var n = 0
    var v = val
    while v > 0:
        tmp[n] = digits[Int(v & UInt64(0xF))]
        v >>= UInt64(4)
        n += 1
    for i in range(n - 1, -1, -1):
        out.push(tmp[i])


@inline(.always)
def append_hex_bytes(data: Span[UInt8, _], mut out: List[UInt8]):
    """Appends 2 lowercase hex characters per byte in `data` into `out`."""
    var digits = HEX_LOWER.as_bytes()
    for i in range(len(data)):
        var b = Int(data[i])
        out.append(digits[(b >> 4) & 0xF])
        out.append(digits[b & 0xF])


@inline(.always)
def append_u64_decimal(val: UInt64, mut out: BytesMut):
    """Appends unsigned decimal ASCII digits of `val` into `out` (0 heap allocs).
    """
    if val == 0:
        out.push(UInt8(ord("0")))
        return
    var tmp = Array[UInt8, 20](fill=UInt8(0))
    var n = 0
    var v = val
    while v > 0:
        tmp[n] = UInt8(ord("0")) + UInt8(v % UInt64(10))
        v //= UInt64(10)
        n += 1
    for i in range(n - 1, -1, -1):
        out.push(tmp[i])


def append_json_escaped(mut out: BytesMut, data: Span[UInt8, _]):
    """Appends RFC 8259 JSON-escaped bytes (without surrounding quotes) into `out`.
    """
    var hb = HEX_LOWER.as_bytes()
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
            out.push(hb[Int(b >> 4)])
            out.push(hb[Int(b & 0xF)])
        else:
            out.push(b)


def escape_json_string(data: Span[UInt8, _]) -> String:
    """Returns a double-quoted RFC 8259 JSON string literal for `data`."""
    var bm = BytesMut(capacity=len(data) + 8)
    bm.push(UInt8(ord('"')))
    append_json_escaped(bm, data)
    bm.push(UInt8(ord('"')))
    return String(unsafe_from_utf8=bm.as_span())


def escape_html(data: Span[UInt8, _]) -> String:
    """Escapes `&`, `<`, `>`, `"`, and `'` for safe HTML text and attribute interpolation.
    """
    var bm = BytesMut(capacity=len(data) + 16)
    for i in range(len(data)):
        var b = data[i]
        if b == UInt8(ord("&")):
            bm.extend("&amp;".as_bytes())
        elif b == UInt8(ord("<")):
            bm.extend("&lt;".as_bytes())
        elif b == UInt8(ord(">")):
            bm.extend("&gt;".as_bytes())
        elif b == UInt8(ord('"')):
            bm.extend("&quot;".as_bytes())
        elif b == UInt8(ord("'")):
            bm.extend("&#39;".as_bytes())
        else:
            bm.push(b)
    return String(unsafe_from_utf8=bm.as_span())
