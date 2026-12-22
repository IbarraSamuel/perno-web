"""Pure-Mojo RFC 8259 JSON parser/writer, `reflect[T]` `JsonCodec`, and `Json[T]` (`alloc_spy == 0` scratch pool).

Features:
- Portable 16-byte SIMD string scanning & escaping (`pack_bits` + `ctz`).
- Fast 2-digit LUT `itoa`, pure-integer Dragonbox `Float64` formatting, and
  exact zero-alloc Clinger + Eisel-Lemire + stack-`Decimal` `Float64` parsing.
- Non-`Defaultable` `MaybeUninit[T]` struct/array/tuple/enum deserialization
  with leak-free partial-initialization cleanup on error.
- Borrowed `Span[UInt8]` struct-key and enum-variant matching (zero per-key
  `String` allocation) and iterative O(1)-stack `skip_value`.
- Reflection serde for structs, `Optional`, `List`, `Dict[String, V]`,
  `Array[T, N]`, `Tuple`, fieldless `enum`, and custom `JsonCodec`.
- Cold-path `line:col` and field-path diagnostics in `Rejection.detail`.
"""

from std.bit import count_trailing_zeros
from std.builtin.rebind import downcast, rebind_var
from std.builtin.tuple import __TupleLike
from std.collections import Array, Dict, List, Span
from std.math import isfinite
from std.memory import (
    ImmPointer,
    MaybeUninit,
    MutPointer,
    Pointer,
    forget_deinit,
    pack_bits,
)
from std.reflection import reflect
from std.sys import size_of

from perno.bytes import Bytes, BytesMut, validate_utf8
from perno.spi import Io, Send
from perno_http import Body, HeaderId, HeaderMap, Response, StatusCode
from perno_web._compat import EnumLike
from perno_web._json_num import (
    parse_f64_span,
    write_f64_into,
    write_i64_into,
    write_u64_into,
)
from perno_web._openapi_schema import (
    OpenApiInput,
    OpenApiOutput,
    RouteSchema,
    SchemaRegistry,
)
from perno_web.error import IntoResponse, Rejection, WebErrorCode
from perno_web.extract import (
    FromRequest,
    RequestParts,
    check_content_length_and_collect,
)
from perno_web.response import PooledIntoResponse
from perno_web.scratch import ResponseScratchPool


comptime JSON_DEFAULT_MAX_BYTES: Int = 2 * 1024 * 1024
comptime JSON_DEFAULT_MAX_DEPTH: Int = 64


# ===-----------------------------------------------------------------------===#
# JsonWriter (Zero Intermediate String Allocations, SIMD Escaping, Dragonbox)
# ===-----------------------------------------------------------------------===#


struct JsonWriter(Deinitable, Movable):
    """Streaming RFC 8259 JSON writer writing directly into a `BytesMut` buffer.
    """

    var _buf: MutPointer[BytesMut, MutUnsafeUntrackedOrigin]
    var _depth: Int
    var _comma_mask: UInt64
    var _comma_overflow: List[Bool]

    @inline(.always)
    def __init__(out self, buf: MutPointer[BytesMut, MutUnsafeUntrackedOrigin]):
        self._buf = buf
        self._depth = 0
        self._comma_mask = 0
        self._comma_overflow = List[Bool]()

    @inline(.always)
    def _needs_comma(self) -> Bool:
        if self._depth == 0:
            return False
        var idx = self._depth - 1
        if idx < 64:
            return ((self._comma_mask >> UInt64(idx)) & UInt64(1)) != 0
        return self._comma_overflow[idx - 64]

    @inline(.always)
    def _set_comma(mut self, val: Bool):
        if self._depth == 0:
            return
        var idx = self._depth - 1
        if idx < 64:
            var bit = UInt64(1) << UInt64(idx)
            if val:
                self._comma_mask |= bit
            else:
                self._comma_mask &= ~bit
        else:
            self._comma_overflow[idx - 64] = val

    @inline(.always)
    def _push_container(mut self):
        self._depth += 1
        var idx = self._depth - 1
        if idx < 64:
            self._comma_mask &= ~(UInt64(1) << UInt64(idx))
        else:
            self._comma_overflow.append(False)

    @inline(.always)
    def _pop_container(mut self):
        if self._depth > 0:
            if self._depth > 64:
                _ = self._comma_overflow.pop()
            self._depth -= 1

    @inline(.always)
    def _before_value(mut self):
        if self._needs_comma():
            self._buf[].push(UInt8(ord(",")))
        self._set_comma(True)

    @inline(.always)
    def begin_object(mut self):
        self._before_value()
        self._buf[].push(UInt8(ord("{")))
        self._push_container()

    @inline(.always)
    def end_object(mut self):
        self._pop_container()
        self._buf[].push(UInt8(ord("}")))

    @inline(.always)
    def begin_array(mut self):
        self._before_value()
        self._buf[].push(UInt8(ord("[")))
        self._push_container()

    @inline(.always)
    def end_array(mut self):
        self._pop_container()
        self._buf[].push(UInt8(ord("]")))

    @inline(.always)
    def key(mut self, name: StaticString):
        self.key_span(name.as_bytes())

    @inline(.always)
    def key_span(mut self, name: Span[UInt8, _]):
        if self._needs_comma():
            self._buf[].push(UInt8(ord(",")))
        self._set_comma(False)
        self._write_escaped_string_bytes(name)
        self._buf[].push(UInt8(ord(":")))

    @inline(.always)
    def write_null(mut self):
        self._before_value()
        self._buf[].extend("null".as_bytes())

    @inline(.always)
    def write_bool(mut self, v: Bool):
        self._before_value()
        if v:
            self._buf[].extend("true".as_bytes())
        else:
            self._buf[].extend("false".as_bytes())

    @inline(.always)
    def write_int(mut self, v: Int):
        self.write_i64(Int64(v))

    @inline(.always)
    def write_i64(mut self, v: Int64):
        self._before_value()
        write_i64_into(v, self._buf[])

    @inline(.always)
    def write_u64(mut self, v: UInt64):
        self._before_value()
        write_u64_into(v, self._buf[])

    @inline(.always)
    def write_f64(mut self, v: Float64):
        self._before_value()
        write_f64_into(v, self._buf[])

    @inline(.always)
    def write_static_str(mut self, s: StaticString):
        self._before_value()
        self._write_escaped_string_bytes(s.as_bytes())

    @inline(.always)
    def write_str(mut self, s: StringSpan):
        self._before_value()
        self._write_escaped_string_bytes(s.as_bytes())

    @inline(.always)
    def write_bytes_str(mut self, data: Span[UInt8, _]):
        self._before_value()
        self._write_escaped_string_bytes(data)

    def _emit_escape_byte(mut self, b: UInt8):
        comptime hex = "0123456789abcdef"
        if b == UInt8(ord('"')):
            self._buf[].extend('\\"'.as_bytes())
        elif b == UInt8(ord("\\")):
            self._buf[].extend("\\\\".as_bytes())
        elif b == 0x08:
            self._buf[].extend("\\b".as_bytes())
        elif b == 0x0C:
            self._buf[].extend("\\f".as_bytes())
        elif b == 0x0A:
            self._buf[].extend("\\n".as_bytes())
        elif b == 0x0D:
            self._buf[].extend("\\r".as_bytes())
        elif b == 0x09:
            self._buf[].extend("\\t".as_bytes())
        else:
            self._buf[].extend("\\u00".as_bytes())
            self._buf[].push(hex.as_bytes()[Int(b >> 4)])
            self._buf[].push(hex.as_bytes()[Int(b & 0xF)])

    def _write_escaped_string_bytes(mut self, data: Span[UInt8, _]):
        var n = len(data)
        self._buf[].reserve(n + 2)
        self._buf[].push(UInt8(ord('"')))
        var ptr = data.unsafe_ptr()
        var clean_start = 0
        var i = 0
        while i < n:
            if i + 16 <= n:
                var chunk = ptr.unsafe_offset(i).unsafe_load[width=16]()
                var esc_mask = (
                    chunk.eq(UInt8(ord('"')))
                    | chunk.eq(UInt8(ord("\\")))
                    | chunk.lt(UInt8(0x20))
                )
                var bits = pack_bits(esc_mask)
                if bits == 0:
                    i += 16
                    continue
                i += Int(count_trailing_zeros(bits))
                if i > clean_start:
                    self._buf[].extend(
                        data.unsafe_subspan(
                            offset=clean_start, length=i - clean_start
                        )
                    )
                self._emit_escape_byte(data[i])
                clean_start = i + 1
                i += 1
                continue
            var b = data[i]
            if b == UInt8(ord('"')) or b == UInt8(ord("\\")) or b < 0x20:
                if i > clean_start:
                    self._buf[].extend(
                        data.unsafe_subspan(
                            offset=clean_start, length=i - clean_start
                        )
                    )
                self._emit_escape_byte(b)
                clean_start = i + 1
            i += 1
        if n > clean_start:
            self._buf[].extend(
                data.unsafe_subspan(offset=clean_start, length=n - clean_start)
            )
        self._buf[].push(UInt8(ord('"')))


# ===-----------------------------------------------------------------------===#
# Diagnostic Helpers (Cold-Path Only, Zero Cost on Happy Path)
# ===-----------------------------------------------------------------------===#


def _prepend_field_path(var err: Rejection, seg: StringSpan) -> Rejection:
    if err.detail.byte_length() == 0:
        err.detail = String("field '", seg, "'")
    elif err.detail.startswith("line "):
        err.detail = String("field '", seg, "' at ", err.detail)
    elif err.detail.startswith("field '"):
        var rest = err.detail.as_bytes()
        var after_prefix = rest.unsafe_subspan(offset=7, length=len(rest) - 7)
        var out = String("field '")
        out += seg
        if len(after_prefix) > 0 and after_prefix[0] != UInt8(ord("[")):
            out += "."
        out += String(unsafe_from_utf8=after_prefix)
        err.detail = out^
    else:
        err.detail = String("field '", seg, "': ", err.detail)
    return err^


def _prepend_index_path(var err: Rejection, idx: Int) -> Rejection:
    var seg = String("[", idx, "]")
    return _prepend_field_path(err^, seg)


# ===-----------------------------------------------------------------------===#
# JsonReader (Strict RFC 8259 Parser with Surrogate Pairs, SIMD & O(1) Skip)
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _json_hex_digit(b: UInt8) -> Int:
    if b >= UInt8(ord("0")) and b <= UInt8(ord("9")):
        return Int(b - UInt8(ord("0")))
    if b >= UInt8(ord("a")) and b <= UInt8(ord("f")):
        return Int(b - UInt8(ord("a"))) + 10
    if b >= UInt8(ord("A")) and b <= UInt8(ord("F")):
        return Int(b - UInt8(ord("A"))) + 10
    return -1


@inline(.always)
def _is_json_ws(b: UInt8) -> Bool:
    return b == 0x20 or b == 0x09 or b == 0x0A or b == 0x0D


@inline(.always)
def _append_utf8_codepoint_str(mut dst: String, cp: UInt32):
    var buf = Array[UInt8, 4](fill=UInt8(0))
    var n: Int
    if cp <= 0x7F:
        buf[0] = UInt8(cp)
        n = 1
    elif cp <= 0x7FF:
        buf[0] = UInt8(0xC0 | (cp >> 6))
        buf[1] = UInt8(0x80 | (cp & 0x3F))
        n = 2
    elif cp <= 0xFFFF:
        buf[0] = UInt8(0xE0 | (cp >> 12))
        buf[1] = UInt8(0x80 | ((cp >> 6) & 0x3F))
        buf[2] = UInt8(0x80 | (cp & 0x3F))
        n = 3
    else:
        buf[0] = UInt8(0xF0 | (cp >> 18))
        buf[1] = UInt8(0x80 | ((cp >> 12) & 0x3F))
        buf[2] = UInt8(0x80 | ((cp >> 6) & 0x3F))
        buf[3] = UInt8(0x80 | (cp & 0x3F))
        n = 4
    dst.write(
        StringSpan(
            unsafe_from_utf8=Span(buf).unsafe_subspan(offset=0, length=n)
        )
    )


struct JsonReader[origin: ImmOrigin](Movable):
    """Strict RFC 8259 UTF-8 JSON pull parser with bounded nesting depth."""

    var _data: Span[UInt8, Self.origin]
    var _pos: Int
    var _max_depth: Int

    def __init__(
        out self,
        data: Span[UInt8, Self.origin],
        max_depth: Int = JSON_DEFAULT_MAX_DEPTH,
    ):
        self._data = data
        self._pos = 0
        self._max_depth = max_depth if max_depth > 0 else 1

    def _line_col(self, pos: Int) -> Tuple[Int, Int]:
        """Cold-path 1-based `(line, col)` computation for error diagnostics."""
        var lim = pos
        if lim > len(self._data):
            lim = len(self._data)
        if lim < 0:
            lim = 0
        var line = 1
        var col = 1
        for i in range(lim):
            if self._data[i] == 0x0A:
                line += 1
                col = 1
            else:
                col += 1
        return (line, col)

    def _err_at(
        self,
        pos: Int,
        message: StaticString,
        status: StatusCode = StatusCode.BAD_REQUEST,
    ) -> Rejection:
        var line, col = self._line_col(pos)
        return Rejection(
            status=status,
            code=WebErrorCode.INVALID_JSON,
            message=message,
            detail=String("line ", line, ", col ", col),
        )

    def _err(
        self,
        message: StaticString,
        status: StatusCode = StatusCode.BAD_REQUEST,
    ) -> Rejection:
        return self._err_at(self._pos, message, status)

    def _err_field(
        self,
        field_name: StaticString,
        message: StaticString,
        status: StatusCode = StatusCode.BAD_REQUEST,
    ) -> Rejection:
        var line, col = self._line_col(self._pos)
        return Rejection(
            status=status,
            code=WebErrorCode.INVALID_JSON,
            message=message,
            detail=String(
                "field '", field_name, "' at line ", line, ", col ", col
            ),
        )

    @inline(.always)
    def skip_ws(mut self):
        var n = len(self._data)
        while self._pos < n and _is_json_ws(self._data[self._pos]):
            self._pos += 1

    @inline(.always)
    def peek_non_ws(mut self) -> Optional[UInt8]:
        self.skip_ws()
        if self._pos < len(self._data):
            return Optional(self._data[self._pos])
        return None

    def expect_eof(mut self) raises Rejection:
        self.skip_ws()
        if self._pos != len(self._data):
            raise self._err("trailing data after json value")

    def consume_byte(mut self, expected: UInt8) raises Rejection:
        self.skip_ws()
        if self._pos >= len(self._data) or self._data[self._pos] != expected:
            raise self._err("unexpected json token")
        self._pos += 1

    def try_consume_null(mut self) -> Bool:
        self.skip_ws()
        var n = len(self._data)
        if self._pos + 4 <= n:
            if (
                self._data[self._pos] == UInt8(ord("n"))
                and self._data[self._pos + 1] == UInt8(ord("u"))
                and self._data[self._pos + 2] == UInt8(ord("l"))
                and self._data[self._pos + 3] == UInt8(ord("l"))
            ):
                self._pos += 4
                return True
        return False

    def read_null(mut self) raises Rejection:
        if not self.try_consume_null():
            raise self._err("expected json null")

    def read_bool(mut self) raises Rejection -> Bool:
        self.skip_ws()
        var n = len(self._data)
        if self._pos + 4 <= n:
            if (
                self._data[self._pos] == UInt8(ord("t"))
                and self._data[self._pos + 1] == UInt8(ord("r"))
                and self._data[self._pos + 2] == UInt8(ord("u"))
                and self._data[self._pos + 3] == UInt8(ord("e"))
            ):
                self._pos += 4
                return True
        if self._pos + 5 <= n:
            if (
                self._data[self._pos] == UInt8(ord("f"))
                and self._data[self._pos + 1] == UInt8(ord("a"))
                and self._data[self._pos + 2] == UInt8(ord("l"))
                and self._data[self._pos + 3] == UInt8(ord("s"))
                and self._data[self._pos + 4] == UInt8(ord("e"))
            ):
                self._pos += 5
                return False
        raise self._err("expected json boolean")

    def _parse_u16_hex4_at(
        self, mut cur: Int, end_quote: Int
    ) raises Rejection -> UInt32:
        if cur + 4 > end_quote:
            raise self._err_at(cur, "truncated json unicode escape")
        var acc: UInt32 = 0
        for i in range(4):
            var d = _json_hex_digit(self._data[cur + i])
            if d < 0:
                raise self._err_at(
                    cur + i, "invalid hex digit in json unicode escape"
                )
            acc = (acc << 4) | UInt32(d)
        cur += 4
        return acc

    def _scan_string_fast(mut self) raises Rejection -> Tuple[Int, Int, Bool]:
        """Scans a JSON string using 16-byte SIMD, advancing `_pos` past closing `"`.

        Returns `(content_start, end_quote, has_escape)`.
        """
        self.skip_ws()
        var n = len(self._data)
        if self._pos >= n or self._data[self._pos] != UInt8(ord('"')):
            raise self._err("expected json string")
        self._pos += 1
        var start = self._pos
        var ptr = self._data.unsafe_ptr()
        var has_escape = False
        while self._pos < n:
            if self._pos + 16 <= n:
                var chunk = ptr.unsafe_offset(self._pos).unsafe_load[width=16]()
                var special = (
                    chunk.eq(UInt8(ord('"')))
                    | chunk.eq(UInt8(ord("\\")))
                    | chunk.lt(UInt8(0x20))
                )
                var bits = pack_bits(special)
                if bits == 0:
                    self._pos += 16
                    continue
                self._pos += Int(count_trailing_zeros(bits))
            var b = self._data[self._pos]
            if b < 0x20:
                raise self._err("unescaped control character in json string")
            if b == UInt8(ord('"')):
                var end_q = self._pos
                self._pos += 1
                return (start, end_q, has_escape)
            if b == UInt8(ord("\\")):
                has_escape = True
                self._pos += 1
                if self._pos >= n:
                    raise self._err("unterminated json string escape")
                var esc = self._data[self._pos]
                self._pos += 1
                if esc == UInt8(ord("u")):
                    if self._pos + 4 > n:
                        raise self._err("truncated json unicode escape")
                    self._pos += 4
                continue
            self._pos += 1

        raise self._err("unterminated json string")

    def _unescape_string(
        self, start: Int, end_quote: Int
    ) raises Rejection -> String:
        var cur = start
        var out = String(capacity_bytes=end_quote - start)
        while cur < end_quote:
            var chunk_start = cur
            while cur < end_quote and self._data[cur] != UInt8(ord("\\")):
                cur += 1
            if cur > chunk_start:
                out.write(
                    StringSpan(
                        unsafe_from_utf8=self._data.unsafe_subspan(
                            offset=chunk_start, length=cur - chunk_start
                        )
                    )
                )
            if cur >= end_quote:
                break
            cur += 1
            var esc = self._data[cur]
            cur += 1
            if esc == UInt8(ord('"')):
                out.write('"')
            elif esc == UInt8(ord("\\")):
                out.write("\\")
            elif esc == UInt8(ord("/")):
                out.write("/")
            elif esc == UInt8(ord("b")):
                _append_utf8_codepoint_str(out, 0x08)
            elif esc == UInt8(ord("f")):
                _append_utf8_codepoint_str(out, 0x0C)
            elif esc == UInt8(ord("n")):
                out.write("\n")
            elif esc == UInt8(ord("r")):
                out.write("\r")
            elif esc == UInt8(ord("t")):
                out.write("\t")
            elif esc == UInt8(ord("u")):
                var cp = self._parse_u16_hex4_at(cur, end_quote)
                if cp >= 0xD800 and cp <= 0xDBFF:
                    if (
                        cur + 2 > end_quote
                        or self._data[cur] != UInt8(ord("\\"))
                        or self._data[cur + 1] != UInt8(ord("u"))
                    ):
                        raise self._err_at(
                            cur, "unpaired high surrogate in json string"
                        )
                    cur += 2
                    var low = self._parse_u16_hex4_at(cur, end_quote)
                    if low < 0xDC00 or low > 0xDFFF:
                        raise self._err_at(
                            cur, "invalid low surrogate in json string"
                        )
                    var full = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00)
                    _append_utf8_codepoint_str(out, full)
                elif cp >= 0xDC00 and cp <= 0xDFFF:
                    raise self._err_at(
                        cur, "unexpected low surrogate in json string"
                    )
                else:
                    _append_utf8_codepoint_str(out, cp)
            else:
                raise self._err_at(
                    cur - 1, "invalid escape sequence in json string"
                )
        return out^

    def _validate_escaped_string(
        self, start: Int, end_quote: Int
    ) raises Rejection:
        """Validates escape sequences & UTF-16 surrogates in-place with 0 allocs.
        """
        var cur = start
        while cur < end_quote:
            var b = self._data[cur]
            if b != UInt8(ord("\\")):
                cur += 1
                continue
            cur += 1
            var esc = self._data[cur]
            cur += 1
            if (
                esc == UInt8(ord('"'))
                or esc == UInt8(ord("\\"))
                or esc == UInt8(ord("/"))
                or esc == UInt8(ord("b"))
                or esc == UInt8(ord("f"))
                or esc == UInt8(ord("n"))
                or esc == UInt8(ord("r"))
                or esc == UInt8(ord("t"))
            ):
                continue
            elif esc == UInt8(ord("u")):
                var cp = self._parse_u16_hex4_at(cur, end_quote)
                if cp >= 0xD800 and cp <= 0xDBFF:
                    if (
                        cur + 2 > end_quote
                        or self._data[cur] != UInt8(ord("\\"))
                        or self._data[cur + 1] != UInt8(ord("u"))
                    ):
                        raise self._err_at(
                            cur, "unpaired high surrogate in json string"
                        )
                    cur += 2
                    var low = self._parse_u16_hex4_at(cur, end_quote)
                    if low < 0xDC00 or low > 0xDFFF:
                        raise self._err_at(
                            cur, "invalid low surrogate in json string"
                        )
                elif cp >= 0xDC00 and cp <= 0xDFFF:
                    raise self._err_at(
                        cur, "unexpected low surrogate in json string"
                    )
            else:
                raise self._err_at(
                    cur - 1, "invalid escape sequence in json string"
                )

    def _skip_string(mut self) raises Rejection:
        var start, end_q, has_escape = self._scan_string_fast()
        if has_escape:
            self._validate_escaped_string(start, end_q)

    def read_string(mut self) raises Rejection -> String:
        var start, end_q, has_escape = self._scan_string_fast()
        if not has_escape:
            var sp = self._data.unsafe_subspan(
                offset=start, length=end_q - start
            )
            return String(unsafe_from_utf8=sp)
        return self._unescape_string(start, end_q)

    def _scan_number_span(
        mut self,
    ) raises Rejection -> Tuple[Span[UInt8, Self.origin], Bool]:
        """Scans strict RFC 8259 number, returning `(span, has_fraction_or_exp)`.
        """
        self.skip_ws()
        var n = len(self._data)
        var start = self._pos
        if self._pos >= n:
            raise self._err("expected json number")
        if self._data[self._pos] == UInt8(ord("-")):
            self._pos += 1
        if self._pos >= n:
            raise self._err("invalid json number")
        var d0 = self._data[self._pos]
        if d0 == UInt8(ord("0")):
            self._pos += 1
            if self._pos < n and (
                self._data[self._pos] >= UInt8(ord("0"))
                and self._data[self._pos] <= UInt8(ord("9"))
            ):
                raise self._err("leading zero in json number")
        elif d0 >= UInt8(ord("1")) and d0 <= UInt8(ord("9")):
            self._pos += 1
            while (
                self._pos < n
                and self._data[self._pos] >= UInt8(ord("0"))
                and self._data[self._pos] <= UInt8(ord("9"))
            ):
                self._pos += 1
        else:
            raise self._err("invalid json number")

        var is_float = False
        if self._pos < n and self._data[self._pos] == UInt8(ord(".")):
            is_float = True
            self._pos += 1
            if (
                self._pos >= n
                or self._data[self._pos] < UInt8(ord("0"))
                or self._data[self._pos] > UInt8(ord("9"))
            ):
                raise self._err(
                    "expected digits after decimal point in json number"
                )
            while (
                self._pos < n
                and self._data[self._pos] >= UInt8(ord("0"))
                and self._data[self._pos] <= UInt8(ord("9"))
            ):
                self._pos += 1

        if self._pos < n and (
            self._data[self._pos] == UInt8(ord("e"))
            or self._data[self._pos] == UInt8(ord("E"))
        ):
            is_float = True
            self._pos += 1
            if self._pos < n and (
                self._data[self._pos] == UInt8(ord("+"))
                or self._data[self._pos] == UInt8(ord("-"))
            ):
                self._pos += 1
            if (
                self._pos >= n
                or self._data[self._pos] < UInt8(ord("0"))
                or self._data[self._pos] > UInt8(ord("9"))
            ):
                raise self._err("expected digits in json number exponent")
            while (
                self._pos < n
                and self._data[self._pos] >= UInt8(ord("0"))
                and self._data[self._pos] <= UInt8(ord("9"))
            ):
                self._pos += 1

        var sp = self._data.unsafe_subspan(
            offset=start, length=self._pos - start
        )
        return (sp, is_float)

    def read_i64(mut self) raises Rejection -> Int64:
        self.skip_ws()
        var start = self._pos
        var sp, is_float = self._scan_number_span()
        if is_float:
            raise self._err_at(start, "expected integer json number")
        var neg = sp[0] == UInt8(ord("-"))
        var i = 1 if neg else 0
        var acc: UInt64 = 0
        var lim: UInt64 = UInt64(9223372036854775808) if neg else UInt64(
            9223372036854775807
        )
        while i < len(sp):
            var d = UInt64(sp[i] - UInt8(ord("0")))
            if acc > (lim - d) // UInt64(10):
                raise self._err_at(start, "json integer overflow")
            acc = acc * UInt64(10) + d
            i += 1
        if neg:
            if acc == UInt64(9223372036854775808):
                return Int64.min
            return -Int64(acc)
        return Int64(acc)

    def read_u64(mut self) raises Rejection -> UInt64:
        self.skip_ws()
        var start = self._pos
        var sp, is_float = self._scan_number_span()
        if is_float or sp[0] == UInt8(ord("-")):
            raise self._err_at(
                start, "expected non-negative integer json number"
            )
        var acc: UInt64 = 0
        for i in range(len(sp)):
            var d = UInt64(sp[i] - UInt8(ord("0")))
            if acc > (UInt64.max - d) // UInt64(10):
                raise self._err_at(start, "json unsigned integer overflow")
            acc = acc * UInt64(10) + d
        return acc

    def read_f64(mut self) raises Rejection -> Float64:
        self.skip_ws()
        var start = self._pos
        var sp, _ = self._scan_number_span()
        guard case .some(v) = parse_f64_span(sp) else:
            raise self._err_at(start, "json float overflow")
        if not isfinite(v):
            raise self._err_at(start, "json float overflow")
        return v

    def skip_value(mut self, depth: Int = 0) raises Rejection:
        """Iteratively validates and skips an RFC 8259 JSON value in O(1) stack.
        """
        var rel_depth = 0
        var is_obj_mask: UInt64 = 0
        var is_obj_overflow = List[Bool]()

        while True:
            if depth + rel_depth > self._max_depth:
                raise self._err("json max depth exceeded")
            guard case .some(c) = self.peek_non_ws() else:
                raise self._err("unexpected end of json input")

            if c == UInt8(ord('"')):
                self._skip_string()
            elif c == UInt8(ord("n")):
                self.read_null()
            elif c == UInt8(ord("t")) or c == UInt8(ord("f")):
                _ = self.read_bool()
            elif c == UInt8(ord("-")) or (
                c >= UInt8(ord("0")) and c <= UInt8(ord("9"))
            ):
                _ = self._scan_number_span()
            elif c == UInt8(ord("{")):
                if depth + rel_depth + 1 > self._max_depth:
                    raise self._err("json max depth exceeded")
                self._pos += 1
                guard case .some(next_c) = self.peek_non_ws() else:
                    raise self._err("unterminated json object")
                if next_c == UInt8(ord("}")):
                    self._pos += 1
                else:
                    if rel_depth < 64:
                        is_obj_mask |= UInt64(1) << UInt64(rel_depth)
                    else:
                        is_obj_overflow.append(True)
                    rel_depth += 1
                    self._skip_string()
                    self.consume_byte(UInt8(ord(":")))
                    continue
            elif c == UInt8(ord("[")):
                if depth + rel_depth + 1 > self._max_depth:
                    raise self._err("json max depth exceeded")
                self._pos += 1
                guard case .some(next_c) = self.peek_non_ws() else:
                    raise self._err("unterminated json array")
                if next_c == UInt8(ord("]")):
                    self._pos += 1
                else:
                    if rel_depth < 64:
                        is_obj_mask &= ~(UInt64(1) << UInt64(rel_depth))
                    else:
                        is_obj_overflow.append(False)
                    rel_depth += 1
                    continue
            else:
                raise self._err("invalid json token")

            while rel_depth > 0:
                var top_idx = rel_depth - 1
                var in_obj: Bool
                if top_idx < 64:
                    in_obj = (
                        (is_obj_mask >> UInt64(top_idx)) & UInt64(1)
                    ) != UInt64(0)
                else:
                    in_obj = is_obj_overflow[top_idx - 64]

                guard case .some(sep) = self.peek_non_ws() else:
                    if in_obj:
                        raise self._err("unterminated json object")
                    raise self._err("unterminated json array")

                if in_obj:
                    if sep == UInt8(ord("}")):
                        self._pos += 1
                        if rel_depth > 64:
                            _ = is_obj_overflow.pop()
                        rel_depth -= 1
                        continue
                    if sep == UInt8(ord(",")):
                        self._pos += 1
                        self._skip_string()
                        self.consume_byte(UInt8(ord(":")))
                        break
                    raise self._err("expected ',' or '}' in json object")
                else:
                    if sep == UInt8(ord("]")):
                        self._pos += 1
                        if rel_depth > 64:
                            _ = is_obj_overflow.pop()
                        rel_depth -= 1
                        continue
                    if sep == UInt8(ord(",")):
                        self._pos += 1
                        break
                    raise self._err("expected ',' or ']' in json array")

            if rel_depth == 0:
                return


# ===-----------------------------------------------------------------------===#
# JsonCodec Trait & Automatic reflect[T] Serializer/Deserializer
# ===-----------------------------------------------------------------------===#


trait JsonCodec(Movable):
    """Optional custom JSON codec; any struct without it uses `reflect[T]` automatically.
    """

    def write_json(self, mut w: JsonWriter):
        ...

    @staticmethod
    def read_json[
        origin: ImmOrigin
    ](mut r: JsonReader[origin], depth: Int) raises Rejection -> Self:
        ...


def _is_optional_json_type[T: AnyType]() -> Bool:
    comptime if reflect[T].base_name() == "Optional" and conforms_to(
        T, IterableOwned
    ):
        comptime Elem = downcast[T, IterableOwned].IteratorOwnedType.Element
        return T == Optional[Elem]
    return False


def _is_list_json_type[T: AnyType]() -> Bool:
    comptime if reflect[T].base_name() == "List" and conforms_to(
        T, IterableOwned
    ):
        comptime Elem = downcast[T, IterableOwned].IteratorOwnedType.Element
        return T == List[Elem]
    return False


def _is_dict_json_type[T: AnyType]() -> Bool:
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


def _is_array_json_type[T: AnyType]() -> Bool:
    comptime if reflect[T].base_name() == "Array" and conforms_to(
        T, IterableOwned
    ):
        comptime Elem = downcast[T, IterableOwned].IteratorOwnedType.Element
        comptime esz = size_of[Elem]()
        comptime count = (size_of[T]() // esz) if esz > 0 else 0
        return T == Array[Elem, count]
    return False


def _destroy_partial_struct[
    T: Deinitable & Movable, count: Int
](mut uninit: MaybeUninit[T], ref seen: Array[Bool, count]):
    """Destroys only initialized struct fields when deserialization fails."""
    comptime for idx in range(count):
        comptime FT = reflect[T].FieldAt[idx].T
        comptime assert conforms_to(FT, Deinitable) and conforms_to(
            FT, Movable
        ), "JSON struct fields must be Deinitable & Movable"
        if seen[idx]:
            MutPointer(
                to=reflect[T].field_ref[idx](uninit.unsafe_ptr()[])
            ).unsafe_bitcast[
                downcast[FT, Deinitable & Movable]
            ]().unsafe_deinit_pointee()


def write_json_value[T: AnyType](ref val: T, mut w: JsonWriter):
    """Serializes `val` into `w` via `JsonCodec`, scalar fast paths, or `reflect[T]`.
    """
    comptime if conforms_to(T, JsonCodec):
        Pointer(to=val).unsafe_bitcast[downcast[T, JsonCodec]]()[].write_json(w)
    elif T == Int:
        w.write_int(rebind[Int](val))
    elif T == Int64:
        w.write_i64(rebind[Int64](val))
    elif T == Int32:
        w.write_i64(Int64(rebind[Int32](val)))
    elif T == Int16:
        w.write_i64(Int64(rebind[Int16](val)))
    elif T == Int8:
        w.write_i64(Int64(rebind[Int8](val)))
    elif T == UInt:
        w.write_u64(UInt64(rebind[UInt](val)))
    elif T == UInt64:
        w.write_u64(rebind[UInt64](val))
    elif T == UInt32:
        w.write_u64(UInt64(rebind[UInt32](val)))
    elif T == UInt16:
        w.write_u64(UInt64(rebind[UInt16](val)))
    elif T == UInt8:
        w.write_u64(UInt64(rebind[UInt8](val)))
    elif T == Float64:
        w.write_f64(rebind[Float64](val))
    elif T == Float32:
        w.write_f64(Float64(rebind[Float32](val)))
    elif T == Bool:
        w.write_bool(rebind[Bool](val))
    elif T == StaticString:
        w.write_static_str(rebind[StaticString](val))
    elif T == String:
        ref s = Pointer(to=val).unsafe_bitcast[String]()[]
        w.write_bytes_str(s.as_bytes())
    elif _is_optional_json_type[T]():
        comptime if conforms_to(T, IterableOwned):
            comptime Elem = downcast[T, IterableOwned].IteratorOwnedType.Element
            ref opt = Pointer(to=val).unsafe_bitcast[Optional[Elem]]()[]
            if case .some(ref inner) = opt:
                write_json_value(inner, w)
            else:
                w.write_null()
    elif _is_list_json_type[T]():
        comptime if conforms_to(T, IterableOwned):
            comptime Elem = downcast[T, IterableOwned].IteratorOwnedType.Element
            ref lst = Pointer(to=val).unsafe_bitcast[List[Elem]]()[]
            w.begin_array()
            for i in range(len(lst)):
                write_json_value(lst[i], w)
            w.end_array()
    elif _is_dict_json_type[T]():
        comptime if conforms_to(T, Iterable):
            comptime It = downcast[T, Iterable].IteratorType[origin_of()]
            comptime Entry = downcast[
                reflect[It].FieldAt[0].T, Iterator
            ].Element
            comptime enames = reflect[Entry].field_names()
            comptime assert (
                materialize[enames[1]]() == "key"
                and materialize[enames[2]]() == "value"
            ), "unexpected DictEntry layout"
            comptime K = reflect[Entry].FieldAt[1].T
            comptime V = reflect[Entry].FieldAt[2].T
            comptime assert K == String, "JSON Dict key type must be String"
            comptime assert conforms_to(V, Copyable) and conforms_to(
                V, Deinitable
            ), "JSON Dict value type must be Copyable & Deinitable"
            ref d = Pointer(to=val).unsafe_bitcast[
                Dict[String, downcast[V, Copyable & Deinitable]]
            ]()[]
            w.begin_object()
            for item in d.items():
                w.key_span(item.key.as_bytes())
                write_json_value(item.value, w)
            w.end_object()
    elif _is_array_json_type[T]():
        comptime if conforms_to(T, IterableOwned):
            comptime Elem = downcast[T, IterableOwned].IteratorOwnedType.Element
            comptime esz = size_of[Elem]()
            comptime count = (size_of[T]() // esz) if esz > 0 else 0
            var base = ImmPointer(to=val).unsafe_bitcast[Elem]()
            w.begin_array()
            for i in range(count):
                write_json_value(base.unsafe_offset(i)[], w)
            w.end_array()
    elif conforms_to(T, __TupleLike):
        comptime Elems = TypeList[
            Trait=AnyType, downcast[T, __TupleLike].__element_types
        ]()
        ref tup = Pointer(to=val).unsafe_bitcast[downcast[T, __TupleLike]]()[]
        w.begin_array()
        comptime for idx in range(Elems.length):
            write_json_value(tup[idx], w)
        w.end_array()
    elif conforms_to(T, EnumLike):
        comptime E = downcast[T, EnumLike]
        comptime assert E._enum_has_no_payloads and E._enum_is_exhaustive, (
            "JSON reflection supports exhaustive fieldless enum only;"
            " implement JsonCodec for payload or open enums"
        )
        comptime case_names = ParameterList[E._enum_case_names]()
        var disc = (
            Pointer(to=val).unsafe_bitcast[E]()[]._get_enum_discriminant()
        )
        comptime for i in range(len(case_names)):
            if disc == i:
                w.write_static_str(StaticString(StringLiteral[case_names[i]]()))
                return
        w.write_null()
    elif reflect[T].is_struct():
        w.begin_object()
        comptime count = reflect[T].field_count()
        comptime names = reflect[T].field_names()
        comptime for idx in range(count):
            comptime fname = materialize[names[idx]]()
            w.key(fname)
            write_json_value(reflect[T].field_ref[idx](val), w)
        w.end_object()
    else:
        w.write_null()


def read_json_value[
    T: Deinitable & Movable,
    origin: ImmOrigin,
](mut r: JsonReader[origin], depth: Int) raises Rejection -> T:
    """Deserializes `T` from `r` via `JsonCodec`, scalars, or `reflect[T]`.

    Does NOT require `T: Defaultable`; structs, arrays, tuples, and fieldless
    enums are constructed directly into `MaybeUninit[T]` with leak-free
    partial-initialization cleanup on error.
    """
    if depth > r._max_depth:
        raise r._err("json max depth exceeded")
    comptime if conforms_to(T, JsonCodec):
        var res = downcast[T, JsonCodec].read_json(r, depth)
        return rebind_var[T](res^)
    elif T == Int:
        var v = r.read_i64()
        var out = Int(v)
        return rebind_var[T](out)
    elif T == Int64:
        var v = r.read_i64()
        return rebind_var[T](v)
    elif T == Int32:
        r.skip_ws()
        var start = r._pos
        var v = r.read_i64()
        if v < Int64(Int32.min) or v > Int64(Int32.max):
            raise r._err_at(start, "json int32 overflow")
        var out = Int32(v)
        return rebind_var[T](out)
    elif T == Int16:
        r.skip_ws()
        var start = r._pos
        var v = r.read_i64()
        if v < Int64(Int16.min) or v > Int64(Int16.max):
            raise r._err_at(start, "json int16 overflow")
        var out = Int16(v)
        return rebind_var[T](out)
    elif T == Int8:
        r.skip_ws()
        var start = r._pos
        var v = r.read_i64()
        if v < Int64(Int8.min) or v > Int64(Int8.max):
            raise r._err_at(start, "json int8 overflow")
        var out = Int8(v)
        return rebind_var[T](out)
    elif T == UInt:
        var v = r.read_u64()
        var out = UInt(v)
        return rebind_var[T](out)
    elif T == UInt64:
        var v = r.read_u64()
        return rebind_var[T](v)
    elif T == UInt32:
        r.skip_ws()
        var start = r._pos
        var v = r.read_u64()
        if v > UInt64(UInt32.max):
            raise r._err_at(start, "json uint32 overflow")
        var out = UInt32(v)
        return rebind_var[T](out)
    elif T == UInt16:
        r.skip_ws()
        var start = r._pos
        var v = r.read_u64()
        if v > UInt64(UInt16.max):
            raise r._err_at(start, "json uint16 overflow")
        var out = UInt16(v)
        return rebind_var[T](out)
    elif T == UInt8:
        r.skip_ws()
        var start = r._pos
        var v = r.read_u64()
        if v > UInt64(UInt8.max):
            raise r._err_at(start, "json uint8 overflow")
        var out = UInt8(v)
        return rebind_var[T](out)
    elif T == Float64:
        var v = r.read_f64()
        return rebind_var[T](v)
    elif T == Float32:
        r.skip_ws()
        var start = r._pos
        var v = Float32(r.read_f64())
        if not isfinite(v):
            raise r._err_at(start, "json float32 overflow")
        return rebind_var[T](v)
    elif T == Bool:
        var v = r.read_bool()
        return rebind_var[T](v)
    elif T == String:
        var s = r.read_string()
        return rebind_var[T](s^)
    elif T == StaticString:
        raise r._err("cannot deserialize json into StaticString; use String")
    elif _is_optional_json_type[T]():
        comptime if conforms_to(T, IterableOwned):
            comptime Elem = downcast[T, IterableOwned].IteratorOwnedType.Element
            comptime assert conforms_to(Elem, Deinitable) and conforms_to(
                Elem, Movable
            ), "Optional[V] element must be Deinitable & Movable"
            if r.try_consume_null():
                var none_opt = Optional[downcast[Elem, Deinitable & Movable]]()
                return rebind_var[T](none_opt^)
            var inner = read_json_value[
                downcast[Elem, Deinitable & Movable], origin
            ](r, depth)
            var opt = Optional[downcast[Elem, Deinitable & Movable]](inner^)
            return rebind_var[T](opt^)
        raise r._err("unsupported optional json type")
    elif _is_list_json_type[T]():
        if depth + 1 > r._max_depth:
            raise r._err("json max depth exceeded")
        r.consume_byte(UInt8(ord("[")))
        comptime if conforms_to(T, IterableOwned):
            comptime Elem = downcast[T, IterableOwned].IteratorOwnedType.Element
            comptime assert conforms_to(Elem, Deinitable) and conforms_to(
                Elem, Movable
            ), "List[V] element must be Deinitable & Movable"
            var out_list = List[downcast[Elem, Deinitable & Movable]]()
            guard case .some(first_c) = r.peek_non_ws() else:
                raise r._err("unterminated json array")
            if first_c == UInt8(ord("]")):
                r._pos += 1
                return rebind_var[T](out_list^)
            var idx = 0
            while True:
                try:
                    var item = read_json_value[
                        downcast[Elem, Deinitable & Movable], origin
                    ](r, depth + 1)
                    out_list.append(item^)
                except err:
                    raise _prepend_index_path(err^, idx)
                idx += 1
                guard case .some(sep) = r.peek_non_ws() else:
                    raise r._err("unterminated json array")
                if sep == UInt8(ord(",")):
                    r._pos += 1
                    continue
                if sep == UInt8(ord("]")):
                    r._pos += 1
                    break
                raise r._err("expected ',' or ']' in json array")
            return rebind_var[T](out_list^)
        raise r._err("unsupported list json type")
    elif _is_dict_json_type[T]():
        if depth + 1 > r._max_depth:
            raise r._err("json max depth exceeded")
        r.consume_byte(UInt8(ord("{")))
        comptime if conforms_to(T, Iterable):
            comptime It = downcast[T, Iterable].IteratorType[origin_of()]
            comptime Entry = downcast[
                reflect[It].FieldAt[0].T, Iterator
            ].Element
            comptime enames = reflect[Entry].field_names()
            comptime assert (
                materialize[enames[1]]() == "key"
                and materialize[enames[2]]() == "value"
            ), "unexpected DictEntry layout"
            comptime K = reflect[Entry].FieldAt[1].T
            comptime V = reflect[Entry].FieldAt[2].T
            comptime assert K == String, "JSON Dict key type must be String"
            comptime assert conforms_to(V, Copyable) and conforms_to(
                V, Deinitable
            ), "JSON Dict value type must be Copyable & Deinitable"
            var out_dict = Dict[String, downcast[V, Copyable & Deinitable]]()
            guard case .some(first_c) = r.peek_non_ws() else:
                raise r._err("unterminated json object")
            if first_c == UInt8(ord("}")):
                r._pos += 1
                return rebind_var[T](out_dict^)
            while True:
                var k = r.read_string()
                r.consume_byte(UInt8(ord(":")))
                var parsed_v: downcast[V, Deinitable & Movable]
                try:
                    parsed_v = read_json_value[
                        downcast[V, Deinitable & Movable], origin
                    ](r, depth + 1)
                except err:
                    raise _prepend_field_path(err^, k)
                out_dict[k^] = rebind_var[downcast[V, Copyable & Deinitable]](
                    parsed_v^
                )
                guard case .some(sep) = r.peek_non_ws() else:
                    raise r._err("unterminated json object")
                if sep == UInt8(ord(",")):
                    r._pos += 1
                    continue
                if sep == UInt8(ord("}")):
                    r._pos += 1
                    break
                raise r._err("expected ',' or '}' in json object")
            return rebind_var[T](out_dict^)
        raise r._err("unsupported dict json type")
    elif _is_array_json_type[T]():
        if depth + 1 > r._max_depth:
            raise r._err("json max depth exceeded")
        r.consume_byte(UInt8(ord("[")))
        comptime if conforms_to(T, IterableOwned):
            comptime Elem = downcast[T, IterableOwned].IteratorOwnedType.Element
            comptime assert conforms_to(Elem, Deinitable) and conforms_to(
                Elem, Movable
            ), "Array[E, N] element must be Deinitable & Movable"
            comptime esz = size_of[Elem]()
            comptime count = (size_of[T]() // esz) if esz > 0 else 0
            var uninit = MaybeUninit[T]()
            var base_ptr = uninit.unsafe_ptr().unsafe_bitcast[
                downcast[Elem, Deinitable & Movable]
            ]()
            var init_count = 0
            try:
                for i in range(count):
                    if i > 0:
                        r.consume_byte(UInt8(ord(",")))
                    try:
                        var item = read_json_value[
                            downcast[Elem, Deinitable & Movable], origin
                        ](r, depth + 1)
                        base_ptr.unsafe_offset(i).unsafe_write(item^)
                        init_count = i + 1
                    except err:
                        raise _prepend_index_path(err^, i)
                r.consume_byte(UInt8(ord("]")))
            except err:
                for j in range(init_count):
                    base_ptr.unsafe_offset(j).unsafe_deinit_pointee()
                forget_deinit(uninit^)
                raise err^
            return uninit^.unsafe_assume_init()
        raise r._err("unsupported array json type")
    elif conforms_to(T, __TupleLike):
        if depth + 1 > r._max_depth:
            raise r._err("json max depth exceeded")
        r.consume_byte(UInt8(ord("[")))
        comptime Elems = TypeList[
            Trait=AnyType, downcast[T, __TupleLike].__element_types
        ]()
        var uninit = MaybeUninit[T]()
        var init_count = 0
        try:
            comptime for idx in range(Elems.length):
                comptime ET = Elems[idx]
                comptime assert conforms_to(ET, Deinitable) and conforms_to(
                    ET, Movable
                ), "JSON Tuple elements must be Deinitable & Movable"
                comptime if idx > 0:
                    r.consume_byte(UInt8(ord(",")))
                try:
                    var elem = read_json_value[
                        downcast[ET, Deinitable & Movable], origin
                    ](r, depth + 1)
                    ref slot = uninit.unsafe_ptr().unsafe_bitcast[
                        downcast[T, __TupleLike]
                    ]()[][idx]
                    MutPointer(to=slot).unsafe_bitcast[
                        downcast[ET, Deinitable & Movable]
                    ]().unsafe_write(elem^)
                    init_count = idx + 1
                except err:
                    raise _prepend_index_path(err^, idx)
            r.consume_byte(UInt8(ord("]")))
        except err:
            comptime for idx in range(Elems.length):
                comptime ET = Elems[idx]
                comptime assert conforms_to(ET, Deinitable) and conforms_to(
                    ET, Movable
                )
                if idx < init_count:
                    ref slot = uninit.unsafe_ptr().unsafe_bitcast[
                        downcast[T, __TupleLike]
                    ]()[][idx]
                    MutPointer(to=slot).unsafe_bitcast[
                        downcast[ET, Deinitable & Movable]
                    ]().unsafe_deinit_pointee()
            forget_deinit(uninit^)
            raise err^
        return uninit^.unsafe_assume_init()
    elif conforms_to(T, EnumLike):
        comptime E = downcast[T, EnumLike]
        comptime assert E._enum_has_no_payloads and E._enum_is_exhaustive, (
            "JSON reflection supports exhaustive fieldless enum only;"
            " implement JsonCodec for payload or open enums"
        )
        comptime case_names = ParameterList[E._enum_case_names]()
        comptime assert (
            len(case_names) > 0
        ), "cannot deserialize empty fieldless enum"
        var start, end_q, has_escape = r._scan_string_fast()
        var matched_disc = -1
        if not has_escape:
            var sp = r._data.unsafe_subspan(offset=start, length=end_q - start)
            comptime for i in range(len(case_names)):
                comptime cname = StaticString(StringLiteral[case_names[i]]())
                if matched_disc < 0 and sp == cname.as_bytes():
                    matched_disc = i
        else:
            var s = r._unescape_string(start, end_q)
            var sp = s.as_bytes()
            comptime for i in range(len(case_names)):
                comptime cname = StaticString(StringLiteral[case_names[i]]())
                if matched_disc < 0 and sp == cname.as_bytes():
                    matched_disc = i
        if matched_disc < 0:
            raise r._err_at(
                start,
                "unknown json enum variant",
                StatusCode.UNPROCESSABLE_CONTENT,
            )
        var uninit = MaybeUninit[T]()
        comptime if size_of[T]() == 0:
            pass
        elif size_of[T]() == 1:
            uninit.unsafe_ptr().unsafe_bitcast[UInt8]().unsafe_write(
                UInt8(matched_disc)
            )
        elif size_of[T]() == 2:
            uninit.unsafe_ptr().unsafe_bitcast[UInt16]().unsafe_write(
                UInt16(matched_disc)
            )
        elif size_of[T]() == 4:
            uninit.unsafe_ptr().unsafe_bitcast[UInt32]().unsafe_write(
                UInt32(matched_disc)
            )
        elif size_of[T]() == 8:
            uninit.unsafe_ptr().unsafe_bitcast[UInt64]().unsafe_write(
                UInt64(matched_disc)
            )
        else:
            comptime assert False, "unsupported fieldless enum size"
        return uninit^.unsafe_assume_init()
    elif reflect[T].is_struct():
        if depth + 1 > r._max_depth:
            raise r._err("json max depth exceeded")
        r.consume_byte(UInt8(ord("{")))
        comptime count = reflect[T].field_count()
        comptime names = reflect[T].field_names()
        var uninit = MaybeUninit[T]()
        var seen = Array[Bool, count](fill=False)

        try:
            guard case .some(first_c) = r.peek_non_ws() else:
                raise r._err("unterminated json object")
            if first_c == UInt8(ord("}")):
                r._pos += 1
            else:
                while True:
                    var k_start, k_end, k_has_esc = r._scan_string_fast()
                    r.consume_byte(UInt8(ord(":")))
                    var matched = False
                    if not k_has_esc:
                        var k_sp = r._data.unsafe_subspan(
                            offset=k_start, length=k_end - k_start
                        )
                        comptime for idx in range(count):
                            comptime fname = materialize[names[idx]]()
                            comptime FT = reflect[T].FieldAt[idx].T
                            comptime assert conforms_to(
                                FT, Deinitable
                            ) and conforms_to(
                                FT, Movable
                            ), "JSON struct fields must be Deinitable & Movable"
                            if not matched and k_sp == fname.as_bytes():
                                var parsed: downcast[FT, Deinitable & Movable]
                                try:
                                    parsed = read_json_value[
                                        downcast[FT, Deinitable & Movable],
                                        origin,
                                    ](r, depth + 1)
                                except err:
                                    raise _prepend_field_path(err^, fname)
                                var fptr = MutPointer(
                                    to=reflect[T].field_ref[idx](
                                        uninit.unsafe_ptr()[]
                                    )
                                ).unsafe_bitcast[
                                    downcast[FT, Deinitable & Movable]
                                ]()
                                if seen[idx]:
                                    fptr.unsafe_deinit_pointee()
                                fptr.unsafe_write(parsed^)
                                seen[idx] = True
                                matched = True
                    else:
                        var k_str = r._unescape_string(k_start, k_end)
                        var k_sp = k_str.as_bytes()
                        comptime for idx in range(count):
                            comptime fname = materialize[names[idx]]()
                            comptime FT = reflect[T].FieldAt[idx].T
                            comptime assert conforms_to(
                                FT, Deinitable
                            ) and conforms_to(
                                FT, Movable
                            ), "JSON struct fields must be Deinitable & Movable"
                            if not matched and k_sp == fname.as_bytes():
                                var parsed: downcast[FT, Deinitable & Movable]
                                try:
                                    parsed = read_json_value[
                                        downcast[FT, Deinitable & Movable],
                                        origin,
                                    ](r, depth + 1)
                                except err:
                                    raise _prepend_field_path(err^, fname)
                                var fptr = MutPointer(
                                    to=reflect[T].field_ref[idx](
                                        uninit.unsafe_ptr()[]
                                    )
                                ).unsafe_bitcast[
                                    downcast[FT, Deinitable & Movable]
                                ]()
                                if seen[idx]:
                                    fptr.unsafe_deinit_pointee()
                                fptr.unsafe_write(parsed^)
                                seen[idx] = True
                                matched = True
                    if not matched:
                        r.skip_value(depth + 1)

                    guard case .some(sep) = r.peek_non_ws() else:
                        raise r._err("unterminated json object")
                    if sep == UInt8(ord(",")):
                        r._pos += 1
                        continue
                    if sep == UInt8(ord("}")):
                        r._pos += 1
                        break
                    raise r._err("expected ',' or '}' in json object")

            # Verify required fields and default omitted Optional[V] fields to None.
            comptime for idx in range(count):
                comptime FT = reflect[T].FieldAt[idx].T
                comptime fname = materialize[names[idx]]()
                comptime if _is_optional_json_type[FT]():
                    if not seen[idx]:
                        comptime OptElem = downcast[
                            FT, IterableOwned
                        ].IteratorOwnedType.Element
                        var empty_opt = Optional[OptElem]()
                        MutPointer(
                            to=reflect[T].field_ref[idx](uninit.unsafe_ptr()[])
                        ).unsafe_bitcast[Optional[OptElem]]().unsafe_write(
                            empty_opt^
                        )
                        seen[idx] = True
                else:
                    if not seen[idx]:
                        raise r._err_field(
                            fname,
                            "missing required json field",
                            StatusCode.UNPROCESSABLE_CONTENT,
                        )
        except err:
            _destroy_partial_struct(uninit, seen)
            forget_deinit(uninit^)
            raise err^

        return uninit^.unsafe_assume_init()
    else:
        raise r._err("unsupported json type")


# ===-----------------------------------------------------------------------===#
# Content-Type Validation Helper
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _ascii_lower(b: UInt8) -> UInt8:
    if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
        return b + 32
    return b


def is_json_content_type(ct: Span[UInt8, _]) -> Bool:
    """Validates `application/json` or `<type>/<subtype>+json` media type."""
    var n = len(ct)
    var end = n
    for i in range(n):
        if ct[i] == UInt8(ord(";")):
            end = i
            break
    var start = 0
    while start < end and (ct[start] == 0x20 or ct[start] == 0x09):
        start += 1
    while end > start and (ct[end - 1] == 0x20 or ct[end - 1] == 0x09):
        end -= 1
    var mlen = end - start
    if mlen == 16:
        var expected = "application/json".as_bytes()
        var eq = True
        for i in range(16):
            if _ascii_lower(ct[start + i]) != expected[i]:
                eq = False
                break
        if eq:
            return True
    # Check `+json` suffix after `/`
    var slash = -1
    for i in range(start, end):
        if ct[i] == UInt8(ord("/")):
            slash = i
            break
    if slash > start and end - slash >= 6:
        var suf = "+json".as_bytes()
        var base = end - 5
        var eq = True
        for i in range(5):
            if _ascii_lower(ct[base + i]) != suf[i]:
                eq = False
                break
        if eq:
            return True
    return False


# ===-----------------------------------------------------------------------===#
# Json[T] Extractor & PooledIntoResponse
# ===-----------------------------------------------------------------------===#


struct Json[T: Deinitable & Movable](
    Copyable where conforms_to(T, Copyable),
    Defaultable where conforms_to(T, Defaultable),
    Deinitable,
    FromRequest,
    IntoResponse,
    Movable,
    OpenApiInput,
    OpenApiOutput,
    PooledIntoResponse,
    Send where conforms_to(T, Send),
):
    """JSON body extractor and response wrapper (`alloc_spy == 0` via `ResponseScratchPool`).
    """

    var value: Self.T

    @inline(.always)
    def __init__(out self) where conforms_to(Self.T, Defaultable):
        var v = downcast[Self.T, Defaultable & Deinitable & Movable]()
        self.value = rebind_var[Self.T](v^)

    @inline(.always)
    def __init__(out self, var value: Self.T):
        self.value = value^

    @staticmethod
    def openapi_input(mut reg: SchemaRegistry, mut route: RouteSchema):
        var s = reg.schema_for[Self.T]()
        route.set_request_body("application/json", s, True)

    @staticmethod
    def openapi_output(mut reg: SchemaRegistry, mut route: RouteSchema):
        var s = reg.schema_for[Self.T]()
        route.set_response("application/json; charset=utf-8", s, status=200)

    @inline(.always)
    def into_value(deinit self) -> Self.T:
        return self.value^

    @staticmethod
    def from_bytes(
        data: Span[UInt8, _], max_depth: Int = JSON_DEFAULT_MAX_DEPTH
    ) raises Rejection -> Self:
        if len(data) == 0:
            raise Rejection.bad_request(
                "empty json body", WebErrorCode.INVALID_JSON
            )
        if not validate_utf8(data):
            raise Rejection.bad_request(
                "invalid utf-8 in json body", WebErrorCode.INVALID_JSON
            )
        var reader = JsonReader(data, max_depth=max_depth)
        var val = read_json_value[Self.T](reader, 0)
        reader.expect_eof()
        return Self(val^)

    @staticmethod
    def from_request[
        I: Io
    ](
        mut io: I, mut parts: RequestParts, var body: Body
    ) raises Rejection -> Self:
        var valid_ct = False
        if case .some(ct_sp) = parts.headers.get_span(HeaderId.CONTENT_TYPE):
            valid_ct = is_json_content_type(ct_sp)
        if not valid_ct:
            body^.abort()
            raise Rejection.unsupported_media_type(
                "expected Content-Type: application/json"
            )
        var limit = parts.effective_json_limit()
        var raw = check_content_length_and_collect(io, parts, body^, limit)
        return Self.from_bytes(raw.as_span(), parts.limits.json_max_depth)

    @inline(.always)
    def write_into_buf(self, mut buf: BytesMut):
        var w = JsonWriter(
            Pointer(to=buf).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        )
        write_json_value(self.value, w)

    def into_response_pooled(
        deinit self, mut pool: ResponseScratchPool
    ) -> Response:
        var slab = pool.acquire_slab(4096)
        var w = JsonWriter(slab.unsafe_origin_cast[MutUnsafeUntrackedOrigin]())
        write_json_value(self.value, w)
        var n = len(slab[])
        var body_bytes = slab[].split_to(n).freeze()
        var hdrs = HeaderMap()
        hdrs.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/json; charset=utf-8"),
        )
        return Response(
            status=StatusCode.OK,
            headers=hdrs^,
            body=Body.full(body_bytes^),
        )

    def into_response(deinit self) -> Response:
        var buf = BytesMut(capacity=256)
        self.write_into_buf(buf)
        var body_bytes = buf^.freeze()
        var hdrs = HeaderMap()
        hdrs.append_validated(
            HeaderId.CONTENT_TYPE,
            Bytes(),
            Bytes.from_static("application/json; charset=utf-8"),
        )
        return Response(
            status=StatusCode.OK,
            headers=hdrs^,
            body=Body.full(body_bytes^),
        )
