"""Pure-Mojo RFC 8259 JSON parser/writer, `reflect[T]` `JsonCodec`, and `Json[T]` (`alloc_spy == 0` scratch pool)."""

from std.builtin.rebind import downcast, rebind_var
from std.collections import Array, List, Span
from std.math import isfinite
from std.memory import MutPointer, Pointer

from perno.bytes import Bytes, BytesMut
from perno.core.traits import Send
from perno.io.traits import Io
from perno_http.body import Body
from perno_http.headers import HeaderId, HeaderMap
from perno_http.response import Response
from perno_http.status import StatusCode
from perno_web.error import IntoResponse, Rejection, WebErrorCode
from perno_web.extract import (
    FromRequest,
    RequestParts,
    check_content_length_and_collect,
    validate_utf8,
)
from perno_web.response import PooledIntoResponse
from perno_web.scratch import ResponseScratchPool


comptime JSON_DEFAULT_MAX_BYTES: Int = 2 * 1024 * 1024
comptime JSON_DEFAULT_MAX_DEPTH: Int = 64


# ===-----------------------------------------------------------------------===#
# Zero-Alloc BytesMut Writer Adapter
# ===-----------------------------------------------------------------------===#


struct _BytesMutWriter(Writer):
    var _buf: MutPointer[BytesMut, MutUntrackedOrigin]

    @inline(.always)
    def __init__(out self, buf: MutPointer[BytesMut, MutUntrackedOrigin]):
        self._buf = buf

    @inline(.always)
    def write_string(mut self, string: StringSpan):
        self._buf[].extend(string.as_bytes())


# ===-----------------------------------------------------------------------===#
# JsonWriter (Zero Intermediate String Allocations)
# ===-----------------------------------------------------------------------===#


struct JsonWriter(Deinitable, Movable):
    """Streaming RFC 8259 JSON writer writing directly into a `BytesMut` buffer.
    """

    var _buf: MutPointer[BytesMut, MutUntrackedOrigin]
    var _depth: Int
    var _comma_mask: UInt64
    var _comma_overflow: List[Bool]

    @inline(.always)
    def __init__(out self, buf: MutPointer[BytesMut, MutUntrackedOrigin]):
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

    def write_i64(mut self, v: Int64):
        self._before_value()
        if v == 0:
            self._buf[].push(UInt8(ord("0")))
            return
        var tmp = Array[UInt8, 24](fill=UInt8(0))
        var pos = 24
        var mag: UInt64
        var neg = v < 0
        if neg:
            if v == Int64.min:
                self._buf[].extend("-9223372036854775808".as_bytes())
                return
            mag = UInt64(-v)
        else:
            mag = UInt64(v)
        while mag > 0:
            pos -= 1
            tmp[pos] = UInt8(ord("0")) + UInt8(mag % UInt64(10))
            mag //= UInt64(10)
        if neg:
            pos -= 1
            tmp[pos] = UInt8(ord("-"))
        self._buf[].extend(
            Span(tmp).unsafe_subspan(offset=pos, length=24 - pos)
        )

    def write_u64(mut self, v: UInt64):
        self._before_value()
        if v == 0:
            self._buf[].push(UInt8(ord("0")))
            return
        var tmp = Array[UInt8, 24](fill=UInt8(0))
        var pos = 24
        var mag = v
        while mag > 0:
            pos -= 1
            tmp[pos] = UInt8(ord("0")) + UInt8(mag % UInt64(10))
            mag //= UInt64(10)
        self._buf[].extend(
            Span(tmp).unsafe_subspan(offset=pos, length=24 - pos)
        )

    def write_f64(mut self, v: Float64):
        self._before_value()
        if not isfinite(v):
            self._buf[].extend("null".as_bytes())
            return
        var w = _BytesMutWriter(self._buf)
        v.write_to(w)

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

    def _write_escaped_string_bytes(mut self, data: Span[UInt8, _]):
        comptime hex = "0123456789abcdef"
        var n = len(data)
        self._buf[].reserve(n + 2)
        self._buf[].push(UInt8(ord('"')))
        var clean_start = 0
        for i in range(n):
            var b = data[i]
            if b == UInt8(ord('"')) or b == UInt8(ord("\\")) or b < 0x20:
                if i > clean_start:
                    self._buf[].extend(
                        data.unsafe_subspan(
                            offset=clean_start, length=i - clean_start
                        )
                    )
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
                clean_start = i + 1
        if n > clean_start:
            self._buf[].extend(
                data.unsafe_subspan(offset=clean_start, length=n - clean_start)
            )
        self._buf[].push(UInt8(ord('"')))


# ===-----------------------------------------------------------------------===#
# JsonReader (Strict RFC 8259 Parser with Surrogate Pairs & Max Depth)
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
def _append_utf8_codepoint(mut dst: List[UInt8], cp: UInt32):
    if cp <= 0x7F:
        dst.append(UInt8(cp))
    elif cp <= 0x7FF:
        dst.append(UInt8(0xC0 | (cp >> 6)))
        dst.append(UInt8(0x80 | (cp & 0x3F)))
    elif cp <= 0xFFFF:
        dst.append(UInt8(0xE0 | (cp >> 12)))
        dst.append(UInt8(0x80 | ((cp >> 6) & 0x3F)))
        dst.append(UInt8(0x80 | (cp & 0x3F)))
    else:
        dst.append(UInt8(0xF0 | (cp >> 18)))
        dst.append(UInt8(0x80 | ((cp >> 12) & 0x3F)))
        dst.append(UInt8(0x80 | ((cp >> 6) & 0x3F)))
        dst.append(UInt8(0x80 | (cp & 0x3F)))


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
            raise Rejection.bad_request(
                "trailing data after json value", WebErrorCode.INVALID_JSON
            )

    def consume_byte(mut self, expected: UInt8) raises Rejection:
        self.skip_ws()
        if self._pos >= len(self._data) or self._data[self._pos] != expected:
            raise Rejection.bad_request(
                "unexpected json token", WebErrorCode.INVALID_JSON
            )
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
            raise Rejection.bad_request(
                "expected json null", WebErrorCode.INVALID_JSON
            )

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
        raise Rejection.bad_request(
            "expected json boolean", WebErrorCode.INVALID_JSON
        )

    def _parse_u16_hex4(mut self) raises Rejection -> UInt32:
        if self._pos + 4 > len(self._data):
            raise Rejection.bad_request(
                "truncated json unicode escape", WebErrorCode.INVALID_JSON
            )
        var acc: UInt32 = 0
        for i in range(4):
            var d = _json_hex_digit(self._data[self._pos + i])
            if d < 0:
                raise Rejection.bad_request(
                    "invalid hex digit in json unicode escape",
                    WebErrorCode.INVALID_JSON,
                )
            acc = (acc << 4) | UInt32(d)
        self._pos += 4
        return acc

    def read_string(mut self) raises Rejection -> String:
        self.skip_ws()
        var n = len(self._data)
        if self._pos >= n or self._data[self._pos] != UInt8(ord('"')):
            raise Rejection.bad_request(
                "expected json string", WebErrorCode.INVALID_JSON
            )
        self._pos += 1
        var start = self._pos
        var has_escape = False
        while self._pos < n:
            var b = self._data[self._pos]
            if b < 0x20:
                raise Rejection.bad_request(
                    "unescaped control character in json string",
                    WebErrorCode.INVALID_JSON,
                )
            if b == UInt8(ord('"')):
                if not has_escape:
                    var sp = self._data.unsafe_subspan(
                        offset=start, length=self._pos - start
                    )
                    self._pos += 1
                    return String(unsafe_from_utf8=sp)
                break
            if b == UInt8(ord("\\")):
                has_escape = True
                self._pos += 1
                if self._pos >= n:
                    raise Rejection.bad_request(
                        "unterminated json string escape",
                        WebErrorCode.INVALID_JSON,
                    )
                var esc = self._data[self._pos]
                self._pos += 1
                if esc == UInt8(ord("u")):
                    if self._pos + 4 > n:
                        raise Rejection.bad_request(
                            "truncated json unicode escape",
                            WebErrorCode.INVALID_JSON,
                        )
                    self._pos += 4
                continue
            self._pos += 1

        if self._pos >= n:
            raise Rejection.bad_request(
                "unterminated json string", WebErrorCode.INVALID_JSON
            )

        # Slow path: unescape from `start`
        var end_quote = self._pos
        self._pos = start
        var out = List[UInt8](capacity=end_quote - start)
        while self._pos < end_quote:
            var b = self._data[self._pos]
            if b != UInt8(ord("\\")):
                out.append(b)
                self._pos += 1
                continue
            self._pos += 1
            var esc = self._data[self._pos]
            self._pos += 1
            if esc == UInt8(ord('"')):
                out.append(UInt8(ord('"')))
            elif esc == UInt8(ord("\\")):
                out.append(UInt8(ord("\\")))
            elif esc == UInt8(ord("/")):
                out.append(UInt8(ord("/")))
            elif esc == UInt8(ord("b")):
                out.append(0x08)
            elif esc == UInt8(ord("f")):
                out.append(0x0C)
            elif esc == UInt8(ord("n")):
                out.append(0x0A)
            elif esc == UInt8(ord("r")):
                out.append(0x0D)
            elif esc == UInt8(ord("t")):
                out.append(0x09)
            elif esc == UInt8(ord("u")):
                var cp = self._parse_u16_hex4()
                if cp >= 0xD800 and cp <= 0xDBFF:
                    if (
                        self._pos + 2 > end_quote
                        or self._data[self._pos] != UInt8(ord("\\"))
                        or self._data[self._pos + 1] != UInt8(ord("u"))
                    ):
                        raise Rejection.bad_request(
                            "unpaired high surrogate in json string",
                            WebErrorCode.INVALID_JSON,
                        )
                    self._pos += 2
                    var low = self._parse_u16_hex4()
                    if low < 0xDC00 or low > 0xDFFF:
                        raise Rejection.bad_request(
                            "invalid low surrogate in json string",
                            WebErrorCode.INVALID_JSON,
                        )
                    var full = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00)
                    _append_utf8_codepoint(out, full)
                elif cp >= 0xDC00 and cp <= 0xDFFF:
                    raise Rejection.bad_request(
                        "unexpected low surrogate in json string",
                        WebErrorCode.INVALID_JSON,
                    )
                else:
                    _append_utf8_codepoint(out, cp)
            else:
                raise Rejection.bad_request(
                    "invalid escape sequence in json string",
                    WebErrorCode.INVALID_JSON,
                )
        self._pos = end_quote + 1
        return String(unsafe_from_utf8=Span(out))

    def _scan_number_span(
        mut self,
    ) raises Rejection -> Tuple[Span[UInt8, Self.origin], Bool]:
        """Scans strict RFC 8259 number, returning `(span, has_fraction_or_exp)`.
        """
        self.skip_ws()
        var n = len(self._data)
        var start = self._pos
        if self._pos >= n:
            raise Rejection.bad_request(
                "expected json number", WebErrorCode.INVALID_JSON
            )
        if self._data[self._pos] == UInt8(ord("-")):
            self._pos += 1
        if self._pos >= n:
            raise Rejection.bad_request(
                "invalid json number", WebErrorCode.INVALID_JSON
            )
        var d0 = self._data[self._pos]
        if d0 == UInt8(ord("0")):
            self._pos += 1
            if self._pos < n and (
                self._data[self._pos] >= UInt8(ord("0"))
                and self._data[self._pos] <= UInt8(ord("9"))
            ):
                raise Rejection.bad_request(
                    "leading zero in json number", WebErrorCode.INVALID_JSON
                )
        elif d0 >= UInt8(ord("1")) and d0 <= UInt8(ord("9")):
            self._pos += 1
            while (
                self._pos < n
                and self._data[self._pos] >= UInt8(ord("0"))
                and self._data[self._pos] <= UInt8(ord("9"))
            ):
                self._pos += 1
        else:
            raise Rejection.bad_request(
                "invalid json number", WebErrorCode.INVALID_JSON
            )

        var is_float = False
        if self._pos < n and self._data[self._pos] == UInt8(ord(".")):
            is_float = True
            self._pos += 1
            if (
                self._pos >= n
                or self._data[self._pos] < UInt8(ord("0"))
                or self._data[self._pos] > UInt8(ord("9"))
            ):
                raise Rejection.bad_request(
                    "expected digits after decimal point in json number",
                    WebErrorCode.INVALID_JSON,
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
                raise Rejection.bad_request(
                    "expected digits in json number exponent",
                    WebErrorCode.INVALID_JSON,
                )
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
        var sp, is_float = self._scan_number_span()
        if is_float:
            raise Rejection.bad_request(
                "expected integer json number", WebErrorCode.INVALID_JSON
            )
        var neg = sp[0] == UInt8(ord("-"))
        var i = 1 if neg else 0
        var acc: UInt64 = 0
        var lim: UInt64 = UInt64(9223372036854775808) if neg else UInt64(
            9223372036854775807
        )
        while i < len(sp):
            var d = UInt64(sp[i] - UInt8(ord("0")))
            if acc > (lim - d) // UInt64(10):
                raise Rejection.bad_request(
                    "json integer overflow", WebErrorCode.INVALID_JSON
                )
            acc = acc * UInt64(10) + d
            i += 1
        if neg:
            if acc == UInt64(9223372036854775808):
                return Int64.min
            return -Int64(acc)
        return Int64(acc)

    def read_u64(mut self) raises Rejection -> UInt64:
        var sp, is_float = self._scan_number_span()
        if is_float or sp[0] == UInt8(ord("-")):
            raise Rejection.bad_request(
                "expected non-negative integer json number",
                WebErrorCode.INVALID_JSON,
            )
        var acc: UInt64 = 0
        for i in range(len(sp)):
            var d = UInt64(sp[i] - UInt8(ord("0")))
            if acc > (UInt64.max - d) // UInt64(10):
                raise Rejection.bad_request(
                    "json unsigned integer overflow", WebErrorCode.INVALID_JSON
                )
            acc = acc * UInt64(10) + d
        return acc

    def read_f64(mut self) raises Rejection -> Float64:
        var sp, _ = self._scan_number_span()
        var s = String(unsafe_from_utf8=sp)
        try:
            var v = atof(s)
            if not isfinite(v):
                raise Rejection.bad_request(
                    "json float overflow", WebErrorCode.INVALID_JSON
                )
            return v
        except:
            raise Rejection.bad_request(
                "invalid json float", WebErrorCode.INVALID_JSON
            )

    def skip_value(mut self, depth: Int = 0) raises Rejection:
        if depth > self._max_depth:
            raise Rejection.bad_request(
                "json max depth exceeded", WebErrorCode.INVALID_JSON
            )
        guard case .some(c) = self.peek_non_ws() else:
            raise Rejection.bad_request(
                "unexpected end of json input", WebErrorCode.INVALID_JSON
            )
        if c == UInt8(ord('"')):
            _ = self.read_string()
            return
        if c == UInt8(ord("n")):
            self.read_null()
            return
        if c == UInt8(ord("t")) or c == UInt8(ord("f")):
            _ = self.read_bool()
            return
        if c == UInt8(ord("-")) or (
            c >= UInt8(ord("0")) and c <= UInt8(ord("9"))
        ):
            _ = self._scan_number_span()
            return
        if c == UInt8(ord("{")):
            if depth + 1 > self._max_depth:
                raise Rejection.bad_request(
                    "json max depth exceeded", WebErrorCode.INVALID_JSON
                )
            self._pos += 1
            guard case .some(next_c) = self.peek_non_ws() else:
                raise Rejection.bad_request(
                    "unterminated json object", WebErrorCode.INVALID_JSON
                )
            if next_c == UInt8(ord("}")):
                self._pos += 1
                return
            while True:
                _ = self.read_string()
                self.consume_byte(UInt8(ord(":")))
                self.skip_value(depth + 1)
                guard case .some(sep) = self.peek_non_ws() else:
                    raise Rejection.bad_request(
                        "unterminated json object", WebErrorCode.INVALID_JSON
                    )
                if sep == UInt8(ord(",")):
                    self._pos += 1
                    continue
                if sep == UInt8(ord("}")):
                    self._pos += 1
                    return
                raise Rejection.bad_request(
                    "expected ',' or '}' in json object",
                    WebErrorCode.INVALID_JSON,
                )
        if c == UInt8(ord("[")):
            if depth + 1 > self._max_depth:
                raise Rejection.bad_request(
                    "json max depth exceeded", WebErrorCode.INVALID_JSON
                )
            self._pos += 1
            guard case .some(next_c) = self.peek_non_ws() else:
                raise Rejection.bad_request(
                    "unterminated json array", WebErrorCode.INVALID_JSON
                )
            if next_c == UInt8(ord("]")):
                self._pos += 1
                return
            while True:
                self.skip_value(depth + 1)
                guard case .some(sep) = self.peek_non_ws() else:
                    raise Rejection.bad_request(
                        "unterminated json array", WebErrorCode.INVALID_JSON
                    )
                if sep == UInt8(ord(",")):
                    self._pos += 1
                    continue
                if sep == UInt8(ord("]")):
                    self._pos += 1
                    return
                raise Rejection.bad_request(
                    "expected ',' or ']' in json array",
                    WebErrorCode.INVALID_JSON,
                )
        raise Rejection.bad_request(
            "invalid json token", WebErrorCode.INVALID_JSON
        )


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
    return reflect[T].base_name() == "Optional"


def _is_list_json_type[T: AnyType]() -> Bool:
    return reflect[T].base_name() == "List"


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
    T: Defaultable & Deinitable & Movable,
    origin: ImmOrigin,
](mut r: JsonReader[origin], depth: Int) raises Rejection -> T:
    """Deserializes `T` from `r` via `JsonCodec`, scalars, or `reflect[T]`."""
    if depth > r._max_depth:
        raise Rejection.bad_request(
            "json max depth exceeded", WebErrorCode.INVALID_JSON
        )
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
        var v = r.read_i64()
        if v < Int64(Int32.min) or v > Int64(Int32.max):
            raise Rejection.bad_request(
                "json int32 overflow", WebErrorCode.INVALID_JSON
            )
        var out = Int32(v)
        return rebind_var[T](out)
    elif T == Int16:
        var v = r.read_i64()
        if v < Int64(Int16.min) or v > Int64(Int16.max):
            raise Rejection.bad_request(
                "json int16 overflow", WebErrorCode.INVALID_JSON
            )
        var out = Int16(v)
        return rebind_var[T](out)
    elif T == Int8:
        var v = r.read_i64()
        if v < Int64(Int8.min) or v > Int64(Int8.max):
            raise Rejection.bad_request(
                "json int8 overflow", WebErrorCode.INVALID_JSON
            )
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
        var v = r.read_u64()
        if v > UInt64(UInt32.max):
            raise Rejection.bad_request(
                "json uint32 overflow", WebErrorCode.INVALID_JSON
            )
        var out = UInt32(v)
        return rebind_var[T](out)
    elif T == UInt16:
        var v = r.read_u64()
        if v > UInt64(UInt16.max):
            raise Rejection.bad_request(
                "json uint16 overflow", WebErrorCode.INVALID_JSON
            )
        var out = UInt16(v)
        return rebind_var[T](out)
    elif T == UInt8:
        var v = r.read_u64()
        if v > UInt64(UInt8.max):
            raise Rejection.bad_request(
                "json uint8 overflow", WebErrorCode.INVALID_JSON
            )
        var out = UInt8(v)
        return rebind_var[T](out)
    elif T == Float64:
        var v = r.read_f64()
        return rebind_var[T](v)
    elif T == Float32:
        var v = Float32(r.read_f64())
        return rebind_var[T](v)
    elif T == Bool:
        var v = r.read_bool()
        return rebind_var[T](v)
    elif T == String:
        var s = r.read_string()
        return rebind_var[T](s^)
    elif T == StaticString:
        raise Rejection.bad_request(
            "cannot deserialize json into StaticString; use String",
            WebErrorCode.INVALID_JSON,
        )
    elif _is_optional_json_type[T]():
        if r.try_consume_null():
            return T()
        comptime if conforms_to(T, IterableOwned):
            comptime Elem = downcast[T, IterableOwned].IteratorOwnedType.Element
            comptime assert (
                conforms_to(Elem, Defaultable)
                and conforms_to(Elem, Deinitable)
                and conforms_to(Elem, Movable)
            ), "Optional[V] element must be Defaultable & Deinitable & Movable"
            var inner = read_json_value[
                downcast[Elem, Defaultable & Deinitable & Movable], origin
            ](r, depth)
            var opt = Optional(rebind_var[downcast[Elem, Movable]](inner^))
            return rebind_var[T](opt^)
        return T()
    elif _is_list_json_type[T]():
        if depth + 1 > r._max_depth:
            raise Rejection.bad_request(
                "json max depth exceeded", WebErrorCode.INVALID_JSON
            )
        r.consume_byte(UInt8(ord("[")))
        var out_raw = T()
        comptime if conforms_to(T, IterableOwned):
            comptime Elem = downcast[T, IterableOwned].IteratorOwnedType.Element
            comptime assert (
                conforms_to(Elem, Defaultable)
                and conforms_to(Elem, Deinitable)
                and conforms_to(Elem, Movable)
            ), "List[V] element must be Defaultable & Deinitable & Movable"
            var list_ptr = Pointer(to=out_raw).unsafe_bitcast[
                List[downcast[Elem, Defaultable & Deinitable & Movable]]
            ]()
            guard case .some(first_c) = r.peek_non_ws() else:
                raise Rejection.bad_request(
                    "unterminated json array", WebErrorCode.INVALID_JSON
                )
            if first_c == UInt8(ord("]")):
                r._pos += 1
                return out_raw^
            while True:
                var item = read_json_value[
                    downcast[Elem, Defaultable & Deinitable & Movable], origin
                ](r, depth + 1)
                list_ptr[].append(item^)
                guard case .some(sep) = r.peek_non_ws() else:
                    raise Rejection.bad_request(
                        "unterminated json array", WebErrorCode.INVALID_JSON
                    )
                if sep == UInt8(ord(",")):
                    r._pos += 1
                    continue
                if sep == UInt8(ord("]")):
                    r._pos += 1
                    break
                raise Rejection.bad_request(
                    "expected ',' or ']' in json array",
                    WebErrorCode.INVALID_JSON,
                )
        return out_raw^
    elif reflect[T].is_struct():
        if depth + 1 > r._max_depth:
            raise Rejection.bad_request(
                "json max depth exceeded", WebErrorCode.INVALID_JSON
            )
        r.consume_byte(UInt8(ord("{")))
        var out = T()
        comptime count = reflect[T].field_count()
        comptime names = reflect[T].field_names()
        var seen = Array[Bool, count](fill=False)

        guard case .some(first_c) = r.peek_non_ws() else:
            raise Rejection.bad_request(
                "unterminated json object", WebErrorCode.INVALID_JSON
            )
        if first_c == UInt8(ord("}")):
            r._pos += 1
        else:
            while True:
                var k = r.read_string()
                r.consume_byte(UInt8(ord(":")))
                var matched = False
                comptime for idx in range(count):
                    comptime fname = materialize[names[idx]]()
                    comptime FT = reflect[T].FieldAt[idx].T
                    comptime assert (
                        conforms_to(FT, Defaultable)
                        and conforms_to(FT, Deinitable)
                        and conforms_to(FT, Movable)
                    ), (
                        "JSON struct fields must be Defaultable & Deinitable &"
                        " Movable"
                    )
                    if not matched and k.as_bytes() == fname.as_bytes():
                        var parsed = read_json_value[
                            downcast[FT, Defaultable & Deinitable & Movable],
                            origin,
                        ](r, depth + 1)
                        Pointer(
                            to=reflect[T].field_ref[idx](out)
                        ).unsafe_bitcast[
                            downcast[FT, Defaultable & Deinitable & Movable]
                        ]()[] = (
                            parsed^
                        )
                        seen[idx] = True
                        matched = True
                if not matched:
                    r.skip_value(depth + 1)

                guard case .some(sep) = r.peek_non_ws() else:
                    raise Rejection.bad_request(
                        "unterminated json object", WebErrorCode.INVALID_JSON
                    )
                if sep == UInt8(ord(",")):
                    r._pos += 1
                    continue
                if sep == UInt8(ord("}")):
                    r._pos += 1
                    break
                raise Rejection.bad_request(
                    "expected ',' or '}' in json object",
                    WebErrorCode.INVALID_JSON,
                )

        comptime for idx in range(count):
            comptime FT = reflect[T].FieldAt[idx].T
            comptime if not _is_optional_json_type[FT]():
                if not seen[idx]:
                    raise Rejection.simple(
                        StatusCode.UNPROCESSABLE_CONTENT,
                        WebErrorCode.INVALID_JSON,
                        "missing required json field",
                    )
        return out^
    else:
        raise Rejection.bad_request(
            "unsupported json type", WebErrorCode.INVALID_JSON
        )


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


struct Json[T: Defaultable & Deinitable & Movable](
    Copyable where conforms_to(T, Copyable),
    Defaultable,
    Deinitable,
    FromRequest,
    IntoResponse,
    Movable,
    PooledIntoResponse,
    Send where conforms_to(T, Send),
):
    """JSON body extractor and response wrapper (`alloc_spy == 0` via `ResponseScratchPool`).
    """

    var value: Self.T

    @inline(.always)
    def __init__(out self):
        self.value = Self.T()

    @inline(.always)
    def __init__(out self, var value: Self.T):
        self.value = value^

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
        var limit = parts.body_limit
        if limit > JSON_DEFAULT_MAX_BYTES:
            limit = JSON_DEFAULT_MAX_BYTES
        var raw = check_content_length_and_collect(io, parts, body^, limit)
        return Self.from_bytes(raw.as_span(), JSON_DEFAULT_MAX_DEPTH)

    @inline(.always)
    def write_into_buf(self, mut buf: BytesMut):
        var w = JsonWriter(
            Pointer(to=buf).unsafe_origin_cast[MutUntrackedOrigin]()
        )
        write_json_value(self.value, w)

    def into_response_pooled(
        deinit self, mut pool: ResponseScratchPool
    ) -> Response:
        var slab = pool.acquire_slab(4096)
        var w = JsonWriter(slab.unsafe_origin_cast[MutUntrackedOrigin]())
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
