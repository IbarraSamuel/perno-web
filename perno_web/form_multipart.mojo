"""URL-encoded forms (`Form[T]`) and streaming RFC 7578/2046 multipart (`Multipart`, `MultipartParser`, `UploadedFile`)."""

from std.builtin.rebind import downcast, rebind_var
from std.collections import Array, List, Span
from std.memory import MutPointer, Pointer
from std.reflection import reflect

from perno.bytes import Bytes, BytesMut
from perno.core.traits import Send
from perno.io.traits import Io
from perno_http.body import Body, BodyStream
from perno_http.headers import (
    HeaderId,
    validate_header_name,
    validate_header_value,
)
from perno_http.status import StatusCode
from perno_web.error import Rejection, WebErrorCode
from perno_web.extract import (
    FromRequest,
    RequestParts,
    WebIo,
    _is_optional_query_type,
    _parse_scalar_field,
    _try_assign_optional_scalar,
    check_content_length_and_collect,
    parse_decimal_int,
    percent_decode_span,
    validate_utf8,
)


comptime FORM_DEFAULT_MAX_BYTES: Int = 2 * 1024 * 1024
comptime FORM_DEFAULT_MAX_FIELDS: Int = 1024

comptime MULTIPART_DEFAULT_MAX_BYTES: Int = 32 * 1024 * 1024
comptime MULTIPART_DEFAULT_MAX_PARTS: Int = 128
comptime MULTIPART_DEFAULT_MAX_PART_HEADERS: Int = 32
comptime MULTIPART_DEFAULT_MAX_PART_HEADER_BYTES: Int = 8192
comptime MULTIPART_DEFAULT_MAX_FIELD_BYTES: Int = 1024 * 1024


# ===-----------------------------------------------------------------------===#
# Shared ASCII / Media-Type Helpers
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _fm_ascii_lower(b: UInt8) -> UInt8:
    if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
        return b + 32
    return b


@inline(.always)
def _fm_trim_ows[
    mut: Bool, //, origin: Origin[mut=mut]
](sp: Span[UInt8, origin]) -> Span[UInt8, origin]:
    var s = 0
    var e = len(sp)
    while s < e and (sp[s] == 0x20 or sp[s] == 0x09):
        s += 1
    while e > s and (sp[e - 1] == 0x20 or sp[e - 1] == 0x09):
        e -= 1
    return sp.unsafe_subspan(offset=s, length=e - s)


@inline(.always)
def _eq_ascii_lower(sp: Span[UInt8, _], lower: StaticString) -> Bool:
    var lb = lower.as_bytes()
    if len(sp) != len(lb):
        return False
    for i in range(len(lb)):
        if _fm_ascii_lower(sp[i]) != lb[i]:
            return False
    return True


def is_form_content_type(ct: Span[UInt8, _]) -> Bool:
    """Returns True iff the media type is `application/x-www-form-urlencoded`.
    """
    var semi = len(ct)
    for i in range(len(ct)):
        if ct[i] == UInt8(ord(";")):
            semi = i
            break
    var media = _fm_trim_ows(ct.unsafe_subspan(offset=0, length=semi))
    return _eq_ascii_lower(media, "application/x-www-form-urlencoded")


# ===-----------------------------------------------------------------------===#
# FormParams & Form[T] Extractor
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct FormField(Copyable, Defaultable, Deinitable, Equatable, Movable, Send):
    """Single decoded key/value entry from `application/x-www-form-urlencoded`.
    """

    var name: String
    var value: String

    @inline(.always)
    def __init__(out self):
        self.name = String()
        self.value = String()

    def __eq__(self, other: Self) -> Bool:
        return self.name == other.name and self.value == other.value


struct FormParams(Copyable, Defaultable, Deinitable, Movable, Send, Sized):
    """Dynamic `application/x-www-form-urlencoded` field bag supporting multi-value keys.
    """

    var fields: List[FormField]

    @inline(.always)
    def __init__(out self):
        self.fields = List[FormField]()

    def __init__(out self, *, copy: Self):
        self.fields = copy.fields.copy()

    @inline(.always)
    def __len__(self) -> Int:
        return len(self.fields)

    def get(self, name: StringSpan) -> Optional[String]:
        var n_str = String(name)
        for i in range(len(self.fields)):
            if self.fields[i].name == n_str:
                return Optional(self.fields[i].value)
        return None

    def get_all(self, name: StringSpan) -> List[String]:
        var out = List[String]()
        var n_str = String(name)
        for i in range(len(self.fields)):
            if self.fields[i].name == n_str:
                out.append(self.fields[i].value)
        return out^


struct Form[T: Defaultable & Deinitable & Movable](
    Copyable where conforms_to(T, Copyable),
    Defaultable,
    Deinitable,
    FromRequest,
    Movable,
    Send where conforms_to(T, Send),
):
    """`FromRequest` extractor for `application/x-www-form-urlencoded` payloads via `reflect[T]`.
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
        data: Span[UInt8, _],
        max_fields: Int = FORM_DEFAULT_MAX_FIELDS,
    ) raises Rejection -> Self:
        var n = len(data)
        comptime if Self.T == FormParams:
            var bag = FormParams()
            if n > 0:
                var pos = 0
                var count = 0
                while pos <= n:
                    var amp = pos
                    while amp < n and data[amp] != UInt8(ord("&")):
                        amp += 1
                    if amp > pos:
                        count += 1
                        if count > max_fields:
                            raise Rejection.bad_request(
                                "too many form fields",
                                WebErrorCode.INVALID_FORM,
                            )
                        var eq = -1
                        for j in range(pos, amp):
                            if data[j] == UInt8(ord("=")):
                                eq = j
                                break
                        var k_sp = data.unsafe_subspan(
                            offset=pos, length=eq - pos
                        ) if eq >= 0 else data.unsafe_subspan(
                            offset=pos, length=amp - pos
                        )
                        var v_sp = (
                            data.unsafe_subspan(
                                offset=eq + 1, length=amp - (eq + 1)
                            ) if eq
                            >= 0 else Span[UInt8, ImmStaticOrigin]()
                        )
                        var k_dec = percent_decode_span(
                            k_sp, True, WebErrorCode.INVALID_FORM
                        )
                        var v_dec = percent_decode_span(
                            v_sp, True, WebErrorCode.INVALID_FORM
                        )
                        bag.fields.append(FormField(k_dec^, v_dec^))
                    pos = amp + 1
            return Self(rebind_var[Self.T](bag^))

        comptime if not reflect[Self.T].is_struct():
            raise Rejection.bad_request(
                "Form[T] requires a struct type", WebErrorCode.INVALID_FORM
            )

        var out = Self.T()
        comptime count = reflect[Self.T].field_count()
        comptime names = reflect[Self.T].field_names()
        var seen = Array[Bool, count](fill=False)

        if n > 0:
            var pos = 0
            var field_count = 0
            while pos <= n:
                var amp = pos
                while amp < n and data[amp] != UInt8(ord("&")):
                    amp += 1
                if amp > pos:
                    field_count += 1
                    if field_count > max_fields:
                        raise Rejection.bad_request(
                            "too many form fields",
                            WebErrorCode.INVALID_FORM,
                        )
                    var eq = -1
                    for j in range(pos, amp):
                        if data[j] == UInt8(ord("=")):
                            eq = j
                            break
                    var k_sp = data.unsafe_subspan(
                        offset=pos, length=eq - pos
                    ) if eq >= 0 else data.unsafe_subspan(
                        offset=pos, length=amp - pos
                    )
                    var v_sp = (
                        data.unsafe_subspan(
                            offset=eq + 1, length=amp - (eq + 1)
                        ) if eq
                        >= 0 else Span[UInt8, ImmStaticOrigin]()
                    )
                    var k_dec = percent_decode_span(
                        k_sp, True, WebErrorCode.INVALID_FORM
                    )
                    comptime for idx in range(count):
                        comptime fname = materialize[names[idx]]()
                        comptime FT = reflect[Self.T].FieldAt[idx].T
                        comptime assert (
                            conforms_to(FT, Defaultable)
                            and conforms_to(FT, Deinitable)
                            and conforms_to(FT, Movable)
                        ), (
                            "Form[T] fields must be Defaultable & Deinitable &"
                            " Movable"
                        )
                        if k_dec.as_bytes() == fname.as_bytes():
                            var dst_ptr = Pointer(
                                to=reflect[Self.T].field_ref[idx](out)
                            ).unsafe_bitcast[
                                downcast[FT, Defaultable & Deinitable & Movable]
                            ]()
                            comptime if FT == List[String]:
                                var v_dec = percent_decode_span(
                                    v_sp, True, WebErrorCode.INVALID_FORM
                                )
                                Pointer(to=dst_ptr[]).unsafe_bitcast[
                                    List[String]
                                ]()[].append(v_dec^)
                            elif _is_optional_query_type[FT]():
                                _ = _try_assign_optional_scalar(
                                    v_sp,
                                    True,
                                    WebErrorCode.INVALID_FORM,
                                    dst_ptr[],
                                )
                            else:
                                _parse_scalar_field(
                                    v_sp,
                                    True,
                                    WebErrorCode.INVALID_FORM,
                                    dst_ptr[],
                                )
                            seen[idx] = True
                pos = amp + 1

        comptime for idx in range(count):
            comptime FT = reflect[Self.T].FieldAt[idx].T
            comptime if not _is_optional_query_type[FT]() and FT != List[
                String
            ]:
                if not seen[idx]:
                    raise Rejection.bad_request(
                        "missing required form field",
                        WebErrorCode.INVALID_FORM,
                    )
        return Self(out^)

    @staticmethod
    def from_request[
        I: Io
    ](
        mut io: I, mut parts: RequestParts, var body: Body
    ) raises Rejection -> Self:
        var valid_ct = False
        if case .some(ct_sp) = parts.headers.get_span(HeaderId.CONTENT_TYPE):
            valid_ct = is_form_content_type(ct_sp)
        if not valid_ct:
            body^.abort()
            raise Rejection.unsupported_media_type(
                "expected Content-Type: application/x-www-form-urlencoded"
            )
        var limit = parts.effective_form_limit()
        var raw = check_content_length_and_collect(io, parts, body^, limit)
        return Self.from_bytes(raw.as_span(), parts.limits.form_max_fields)


# ===-----------------------------------------------------------------------===#
# MultipartConfig & RFC 2046 Boundary Validation
# ===-----------------------------------------------------------------------===#


struct MultipartConfig(
    Copyable, Defaultable, Movable, Send, TrivialRegisterPassable
):
    """Security caps for streaming `Multipart` / `MultipartParser`."""

    var max_body_bytes: Int
    var max_parts: Int
    var max_part_headers: Int
    var max_part_header_bytes: Int
    var max_field_bytes: Int

    @inline(.always)
    def __init__(
        out self,
        max_body_bytes: Int = MULTIPART_DEFAULT_MAX_BYTES,
        max_parts: Int = MULTIPART_DEFAULT_MAX_PARTS,
        max_part_headers: Int = MULTIPART_DEFAULT_MAX_PART_HEADERS,
        max_part_header_bytes: Int = MULTIPART_DEFAULT_MAX_PART_HEADER_BYTES,
        max_field_bytes: Int = MULTIPART_DEFAULT_MAX_FIELD_BYTES,
    ):
        self.max_body_bytes = max_body_bytes
        self.max_parts = max_parts
        self.max_part_headers = max_part_headers
        self.max_part_header_bytes = max_part_header_bytes
        self.max_field_bytes = max_field_bytes


@inline(.always)
def _is_rfc2046_boundary_char(b: UInt8) -> Bool:
    if b >= UInt8(ord("0")) and b <= UInt8(ord("9")):
        return True
    if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
        return True
    if b >= UInt8(ord("a")) and b <= UInt8(ord("z")):
        return True
    return (
        b == UInt8(ord("'"))
        or b == UInt8(ord("("))
        or b == UInt8(ord(")"))
        or b == UInt8(ord("+"))
        or b == UInt8(ord("_"))
        or b == UInt8(ord(","))
        or b == UInt8(ord("-"))
        or b == UInt8(ord("."))
        or b == UInt8(ord("/"))
        or b == UInt8(ord(":"))
        or b == UInt8(ord("="))
        or b == UInt8(ord("?"))
        or b == UInt8(ord(" "))
    )


def validate_multipart_boundary(b: Span[UInt8, _]) raises Rejection:
    """Validates RFC 2046 Section 5.1.1 boundary (1..70 chars, `bchars`, no trailing space).
    """
    var n = len(b)
    if n < 1 or n > 70:
        raise Rejection.bad_request(
            "invalid multipart boundary length",
            WebErrorCode.INVALID_MULTIPART,
        )
    if b[n - 1] == UInt8(ord(" ")):
        raise Rejection.bad_request(
            "multipart boundary cannot end with space",
            WebErrorCode.INVALID_MULTIPART,
        )
    for i in range(n):
        if not _is_rfc2046_boundary_char(b[i]):
            raise Rejection.bad_request(
                "invalid character in multipart boundary",
                WebErrorCode.INVALID_MULTIPART,
            )


def parse_multipart_boundary(ct: Span[UInt8, _]) raises Rejection -> String:
    """Validates `multipart/form-data; boundary=...` and extracts the RFC 2046 boundary.
    """
    var n = len(ct)
    var semi = -1
    for i in range(n):
        if ct[i] == UInt8(ord(";")):
            semi = i
            break
    var media_end = semi if semi >= 0 else n
    var media = _fm_trim_ows(ct.unsafe_subspan(offset=0, length=media_end))
    if not _eq_ascii_lower(media, "multipart/form-data"):
        raise Rejection.unsupported_media_type(
            "expected Content-Type: multipart/form-data"
        )
    if semi < 0:
        raise Rejection.bad_request(
            "missing multipart boundary parameter",
            WebErrorCode.INVALID_MULTIPART,
        )

    var found_boundary = False
    var boundary_str = String()
    var pos = semi + 1
    while pos < n:
        while pos < n and (
            ct[pos] == 0x20 or ct[pos] == 0x09 or ct[pos] == UInt8(ord(";"))
        ):
            pos += 1
        if pos >= n:
            break
        var eq = -1
        var p_end = pos
        var in_quotes = False
        while p_end < n:
            var c = ct[p_end]
            if c == UInt8(ord('"')):
                in_quotes = not in_quotes
            elif c == UInt8(ord("\\")) and in_quotes and p_end + 1 < n:
                p_end += 2
                continue
            elif c == UInt8(ord(";")) and not in_quotes:
                break
            elif c == UInt8(ord("=")) and eq < 0 and not in_quotes:
                eq = p_end
            p_end += 1
        if eq > pos:
            var pname = _fm_trim_ows(
                ct.unsafe_subspan(offset=pos, length=eq - pos)
            )
            var pval = _fm_trim_ows(
                ct.unsafe_subspan(offset=eq + 1, length=p_end - (eq + 1))
            )
            if _eq_ascii_lower(pname, "boundary"):
                if found_boundary:
                    raise Rejection.bad_request(
                        "duplicate multipart boundary parameter",
                        WebErrorCode.INVALID_MULTIPART,
                    )
                if (
                    len(pval) >= 2
                    and pval[0] == UInt8(ord('"'))
                    and pval[len(pval) - 1] == UInt8(ord('"'))
                ):
                    var inner = pval.unsafe_subspan(
                        offset=1, length=len(pval) - 2
                    )
                    var unescaped = List[UInt8](capacity=len(inner))
                    var j = 0
                    while j < len(inner):
                        if inner[j] == UInt8(ord("\\")) and j + 1 < len(inner):
                            unescaped.append(inner[j + 1])
                            j += 2
                        else:
                            unescaped.append(inner[j])
                            j += 1
                    validate_multipart_boundary(Span(unescaped))
                    boundary_str = String(unsafe_from_utf8=Span(unescaped))
                else:
                    validate_multipart_boundary(pval)
                    boundary_str = String(unsafe_from_utf8=pval)
                found_boundary = True
        pos = p_end + 1

    if not found_boundary:
        raise Rejection.bad_request(
            "missing multipart boundary parameter",
            WebErrorCode.INVALID_MULTIPART,
        )
    return boundary_str^


# ===-----------------------------------------------------------------------===#
# Sans-I/O Streaming MultipartParser (Exposed in perno_web.spi)
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct PartHeader(Copyable, Defaultable, Deinitable, Equatable, Movable, Send):
    var name: String
    var value: String

    @inline(.always)
    def __init__(out self):
        self.name = String()
        self.value = String()

    def __eq__(self, other: Self) -> Bool:
        return self.name == other.name and self.value == other.value


struct MultipartPartMeta(Copyable, Defaultable, Deinitable, Movable, Send):
    """Parsed headers and `Content-Disposition` metadata for one multipart part.
    """

    var name: String
    var filename: Optional[String]
    var content_type: Optional[String]
    var headers: List[PartHeader]

    def __init__(out self):
        self.name = String()
        self.filename = None
        self.content_type = None
        self.headers = List[PartHeader]()

    def __init__(
        out self,
        var name: String,
        var filename: Optional[String],
        var content_type: Optional[String],
        var headers: List[PartHeader],
    ):
        self.name = name^
        self.filename = filename^
        self.content_type = content_type^
        self.headers = headers^

    def __init__(out self, *, copy: Self):
        self.name = copy.name
        self.filename = copy.filename.copy()
        self.content_type = copy.content_type.copy()
        self.headers = copy.headers.copy()


struct MultipartEvent(Deinitable, Movable):
    """Streaming event produced by `MultipartParser.next_event()`."""

    comptime KIND_NEED_MORE: UInt8 = 0
    comptime KIND_PART_HEADERS: UInt8 = 1
    comptime KIND_PART_DATA: UInt8 = 2
    comptime KIND_PART_END: UInt8 = 3
    comptime KIND_FINISHED: UInt8 = 4

    var kind: UInt8
    var meta: Optional[MultipartPartMeta]
    var data: Bytes

    @inline(.always)
    def __init__(out self, kind: UInt8):
        self.kind = kind
        self.meta = None
        self.data = Bytes()

    @inline(.always)
    def __init__(out self, var meta: MultipartPartMeta):
        self.kind = Self.KIND_PART_HEADERS
        self.meta = Optional(meta^)
        self.data = Bytes()

    @inline(.always)
    def __init__(out self, var data: Bytes):
        self.kind = Self.KIND_PART_DATA
        self.meta = None
        self.data = data^

    def __init__(out self, *, deinit move: Self):
        self.kind = move.kind
        self.meta = move.meta^
        self.data = move.data^

    @inline(.always)
    def take_data(deinit self) -> Bytes:
        return self.data^

    @inline(.always)
    def take_meta(deinit self) -> MultipartPartMeta:
        return self.meta.unsafe_take()


def _find_subslice(
    haystack: Span[UInt8, _], needle: Span[UInt8, _], start: Int = 0
) -> Int:
    var hlen = len(haystack)
    var nlen = len(needle)
    if nlen == 0:
        return start
    if hlen < start + nlen:
        return -1
    var limit = hlen - nlen
    var first = needle[0]
    var i = start
    while i <= limit:
        if haystack[i] == first:
            var ok = True
            for j in range(1, nlen):
                if haystack[i + j] != needle[j]:
                    ok = False
                    break
            if ok:
                return i
        i += 1
    return -1


def _parse_content_disposition(
    val: Span[UInt8, _],
    mut has_name: Bool,
    mut name_out: String,
    mut filename_out: Optional[String],
) raises Rejection:
    var n = len(val)
    var semi = -1
    for i in range(n):
        if val[i] == UInt8(ord(";")):
            semi = i
            break
    var disp_end = semi if semi >= 0 else n
    var disp = _fm_trim_ows(val.unsafe_subspan(offset=0, length=disp_end))
    if not _eq_ascii_lower(disp, "form-data"):
        raise Rejection.bad_request(
            "expected Content-Disposition: form-data",
            WebErrorCode.INVALID_MULTIPART,
        )
    if semi < 0:
        return

    var pos = semi + 1
    while pos < n:
        while pos < n and (
            val[pos] == 0x20 or val[pos] == 0x09 or val[pos] == UInt8(ord(";"))
        ):
            pos += 1
        if pos >= n:
            break
        var eq = -1
        var p_end = pos
        var in_quotes = False
        while p_end < n:
            var c = val[p_end]
            if c == UInt8(ord('"')):
                in_quotes = not in_quotes
            elif c == UInt8(ord("\\")) and in_quotes and p_end + 1 < n:
                p_end += 2
                continue
            elif c == UInt8(ord(";")) and not in_quotes:
                break
            elif c == UInt8(ord("=")) and eq < 0 and not in_quotes:
                eq = p_end
            p_end += 1
        if eq > pos:
            var pname = _fm_trim_ows(
                val.unsafe_subspan(offset=pos, length=eq - pos)
            )
            var pval = _fm_trim_ows(
                val.unsafe_subspan(offset=eq + 1, length=p_end - (eq + 1))
            )
            var decoded: String
            if (
                len(pval) >= 2
                and pval[0] == UInt8(ord('"'))
                and pval[len(pval) - 1] == UInt8(ord('"'))
            ):
                var inner = pval.unsafe_subspan(offset=1, length=len(pval) - 2)
                var unesc = List[UInt8](capacity=len(inner))
                var j = 0
                while j < len(inner):
                    if inner[j] == UInt8(ord("\\")) and j + 1 < len(inner):
                        unesc.append(inner[j + 1])
                        j += 2
                    else:
                        if inner[j] == 0x00:
                            raise Rejection.bad_request(
                                "NUL byte in Content-Disposition parameter",
                                WebErrorCode.INVALID_MULTIPART,
                            )
                        unesc.append(inner[j])
                        j += 1
                if not validate_utf8(Span(unesc)):
                    raise Rejection.bad_request(
                        "invalid UTF-8 in Content-Disposition parameter",
                        WebErrorCode.INVALID_MULTIPART,
                    )
                decoded = String(unsafe_from_utf8=Span(unesc))
            else:
                for j in range(len(pval)):
                    if pval[j] == 0x00:
                        raise Rejection.bad_request(
                            "NUL byte in Content-Disposition parameter",
                            WebErrorCode.INVALID_MULTIPART,
                        )
                if not validate_utf8(pval):
                    raise Rejection.bad_request(
                        "invalid UTF-8 in Content-Disposition parameter",
                        WebErrorCode.INVALID_MULTIPART,
                    )
                decoded = String(unsafe_from_utf8=pval)

            if _eq_ascii_lower(pname, "name"):
                has_name = True
                name_out = decoded^
            elif _eq_ascii_lower(pname, "filename"):
                filename_out = Optional(decoded^)
        pos = p_end + 1


def _parse_part_header_block(
    block: Span[UInt8, _], max_headers: Int
) raises Rejection -> MultipartPartMeta:
    var n = len(block)
    var headers = List[PartHeader]()
    var has_name = False
    var field_name = String()
    var filename: Optional[String] = None
    var content_type: Optional[String] = None

    var pos = 0
    while pos < n:
        var crlf = _find_subslice(block, "\r\n".as_bytes(), pos)
        var line_end = crlf if crlf >= 0 else n
        var line = block.unsafe_subspan(offset=pos, length=line_end - pos)
        pos = (crlf + 2) if crlf >= 0 else n
        if len(line) == 0:
            continue
        if len(headers) >= max_headers:
            raise Rejection.bad_request(
                "multipart part exceeds max_part_headers",
                WebErrorCode.INVALID_MULTIPART,
            )
        var colon = -1
        for i in range(len(line)):
            if line[i] == UInt8(ord(":")):
                colon = i
                break
        if colon <= 0:
            raise Rejection.bad_request(
                "malformed multipart part header",
                WebErrorCode.INVALID_MULTIPART,
            )
        var hname = line.unsafe_subspan(offset=0, length=colon)
        var hval = _fm_trim_ows(
            line.unsafe_subspan(
                offset=colon + 1, length=len(line) - (colon + 1)
            )
        )
        try:
            validate_header_name(hname)
            validate_header_value(hval)
        except:
            raise Rejection.bad_request(
                "invalid multipart part header",
                WebErrorCode.INVALID_MULTIPART,
            )
        if not validate_utf8(hval):
            raise Rejection.bad_request(
                "invalid UTF-8 in multipart part header",
                WebErrorCode.INVALID_MULTIPART,
            )

        var hn_str = String(unsafe_from_utf8=hname)
        var hv_str = String(unsafe_from_utf8=hval)
        if _eq_ascii_lower(hname, "content-disposition"):
            _parse_content_disposition(hval, has_name, field_name, filename)
        elif _eq_ascii_lower(hname, "content-type"):
            content_type = Optional(hv_str)
        headers.append(PartHeader(hn_str^, hv_str^))

    if not has_name:
        raise Rejection.bad_request(
            "multipart part missing Content-Disposition name",
            WebErrorCode.INVALID_MULTIPART,
        )
    return MultipartPartMeta(field_name^, filename^, content_type^, headers^)


comptime _MP_STATE_PREAMBLE: UInt8 = 0
comptime _MP_STATE_HEADERS: UInt8 = 1
comptime _MP_STATE_BODY: UInt8 = 2
comptime _MP_STATE_EPILOGUE: UInt8 = 3
comptime _MP_STATE_FINISHED: UInt8 = 4


struct MultipartParser(Deinitable, Movable):
    """Streaming incremental RFC 2046/7578 multipart/form-data parser (Sans-I/O, arbitrary chunk splits).
    """

    var config: MultipartConfig
    var _dash_boundary: Bytes  # "--" + boundary
    var _crlf_dash_boundary: Bytes  # "\r\n--" + boundary
    var _buf: BytesMut
    var _state: UInt8
    var _eof_seen: Bool
    var _total_bytes: Int
    var _preamble_bytes: Int
    var _part_count: Int
    var _current_part_bytes: Int
    var _current_part_is_file: Bool

    def __init__(
        out self,
        boundary: StringSpan,
        config: MultipartConfig = MultipartConfig(),
    ) raises Rejection:
        validate_multipart_boundary(boundary.as_bytes())
        self.config = config
        var db = BytesMut(capacity=2 + boundary.byte_length())
        db.extend("--".as_bytes())
        db.extend(boundary.as_bytes())
        self._dash_boundary = db^.freeze()

        var cdb = BytesMut(capacity=4 + boundary.byte_length())
        cdb.extend("\r\n--".as_bytes())
        cdb.extend(boundary.as_bytes())
        self._crlf_dash_boundary = cdb^.freeze()

        self._buf = BytesMut(capacity=8192)
        self._state = _MP_STATE_PREAMBLE
        self._eof_seen = False
        self._total_bytes = 0
        self._preamble_bytes = 0
        self._part_count = 0
        self._current_part_bytes = 0
        self._current_part_is_file = False

    def __init__(out self, *, deinit move: Self):
        self.config = move.config
        self._dash_boundary = move._dash_boundary^
        self._crlf_dash_boundary = move._crlf_dash_boundary^
        self._buf = move._buf^
        self._state = move._state
        self._eof_seen = move._eof_seen
        self._total_bytes = move._total_bytes
        self._preamble_bytes = move._preamble_bytes
        self._part_count = move._part_count
        self._current_part_bytes = move._current_part_bytes
        self._current_part_is_file = move._current_part_is_file

    @inline(.always)
    def is_finished(self) -> Bool:
        return self._state == _MP_STATE_FINISHED

    def feed(mut self, chunk: Span[UInt8, _]) raises Rejection:
        """Feeds an incoming body chunk, enforcing `max_body_bytes` incrementally.
        """
        var clen = len(chunk)
        if clen == 0:
            return
        if self._total_bytes + clen > self.config.max_body_bytes:
            raise Rejection.payload_too_large(
                "multipart body exceeds max_body_bytes",
                WebErrorCode.PAYLOAD_TOO_LARGE,
            )
        self._total_bytes += clen
        if (
            self._state != _MP_STATE_EPILOGUE
            and self._state != _MP_STATE_FINISHED
        ):
            self._buf.extend(chunk)

    @inline(.always)
    def finish_eof(mut self):
        self._eof_seen = True

    def _emit_part_data(
        mut self, var data: Bytes
    ) raises Rejection -> MultipartEvent:
        var dlen = len(data)
        self._current_part_bytes += dlen
        if (
            not self._current_part_is_file
            and self._current_part_bytes > self.config.max_field_bytes
        ):
            raise Rejection.payload_too_large(
                "multipart field exceeds max_field_bytes",
                WebErrorCode.PAYLOAD_TOO_LARGE,
            )
        return MultipartEvent(data^)

    def next_event(mut self) raises Rejection -> MultipartEvent:
        """Advances the state machine, returning the next `MultipartEvent` or `KIND_NEED_MORE`.
        """
        while True:
            if self._state == _MP_STATE_FINISHED:
                return MultipartEvent(MultipartEvent.KIND_FINISHED)

            if self._state == _MP_STATE_EPILOGUE:
                self._buf.clear()
                self._state = _MP_STATE_FINISHED
                return MultipartEvent(MultipartEvent.KIND_FINISHED)

            if self._state == _MP_STATE_PREAMBLE:
                var db = self._dash_boundary.as_span()
                var dblen = len(db)
                var sp = self._buf.as_span()
                var pos = _find_subslice(sp, db, 0)
                if pos < 0:
                    var keep = (dblen - 1) if len(sp) >= dblen else len(sp)
                    var drop_len = len(sp) - keep
                    if drop_len > 0:
                        self._preamble_bytes += drop_len
                        if (
                            self._preamble_bytes
                            > self.config.max_part_header_bytes * 8
                        ):
                            raise Rejection.bad_request(
                                "multipart preamble exceeds limit",
                                WebErrorCode.INVALID_MULTIPART,
                            )
                        self._buf.advance(drop_len)
                    if self._eof_seen:
                        raise Rejection.bad_request(
                            "unexpected EOF before multipart boundary",
                            WebErrorCode.INVALID_MULTIPART,
                        )
                    return MultipartEvent(MultipartEvent.KIND_NEED_MORE)

                # Must be at start of stream OR preceded by '\n'
                if pos > 0 and sp[pos - 1] != 0x0A:
                    self._preamble_bytes += pos + 1
                    self._buf.advance(pos + 1)
                    continue

                var after = pos + dblen
                if len(sp) < after + 2:
                    if pos > 0:
                        self._preamble_bytes += pos
                        self._buf.advance(pos)
                    if self._eof_seen:
                        raise Rejection.bad_request(
                            "truncated multipart boundary",
                            WebErrorCode.INVALID_MULTIPART,
                        )
                    return MultipartEvent(MultipartEvent.KIND_NEED_MORE)

                if sp[after] == UInt8(ord("-")) and sp[after + 1] == UInt8(
                    ord("-")
                ):
                    self._buf.advance(after + 2)
                    self._state = _MP_STATE_EPILOGUE
                    continue

                var k = after
                while k < len(sp) and (sp[k] == 0x20 or sp[k] == 0x09):
                    k += 1
                if k >= len(sp):
                    if pos > 0:
                        self._buf.advance(pos)
                    if self._eof_seen:
                        raise Rejection.bad_request(
                            "truncated multipart boundary line",
                            WebErrorCode.INVALID_MULTIPART,
                        )
                    return MultipartEvent(MultipartEvent.KIND_NEED_MORE)

                if sp[k] == 0x0D:
                    if k + 1 >= len(sp):
                        if pos > 0:
                            self._buf.advance(pos)
                        if self._eof_seen:
                            raise Rejection.bad_request(
                                "truncated multipart boundary CRLF",
                                WebErrorCode.INVALID_MULTIPART,
                            )
                        return MultipartEvent(MultipartEvent.KIND_NEED_MORE)
                    if sp[k + 1] == 0x0A:
                        self._part_count += 1
                        if self._part_count > self.config.max_parts:
                            raise Rejection.bad_request(
                                "multipart exceeds max_parts",
                                WebErrorCode.INVALID_MULTIPART,
                            )
                        self._buf.advance(k + 2)
                        self._state = _MP_STATE_HEADERS
                        continue

                # False match in preamble
                self._preamble_bytes += pos + 1
                self._buf.advance(pos + 1)
                continue

            if self._state == _MP_STATE_HEADERS:
                var sp = self._buf.as_span()
                var end_hdr = _find_subslice(sp, "\r\n\r\n".as_bytes(), 0)
                if end_hdr < 0:
                    if len(sp) > self.config.max_part_header_bytes:
                        raise Rejection.bad_request(
                            (
                                "multipart part headers exceed"
                                " max_part_header_bytes"
                            ),
                            WebErrorCode.INVALID_MULTIPART,
                        )
                    if self._eof_seen:
                        raise Rejection.bad_request(
                            "unexpected EOF in multipart part headers",
                            WebErrorCode.INVALID_MULTIPART,
                        )
                    return MultipartEvent(MultipartEvent.KIND_NEED_MORE)

                if end_hdr + 4 > self.config.max_part_header_bytes:
                    raise Rejection.bad_request(
                        "multipart part headers exceed max_part_header_bytes",
                        WebErrorCode.INVALID_MULTIPART,
                    )
                var meta = _parse_part_header_block(
                    sp.unsafe_subspan(offset=0, length=end_hdr),
                    self.config.max_part_headers,
                )
                self._buf.advance(end_hdr + 4)
                self._current_part_bytes = 0
                self._current_part_is_file = Bool(meta.filename)
                self._state = _MP_STATE_BODY
                return MultipartEvent(meta^)

            # _MP_STATE_BODY
            var cdb = self._crlf_dash_boundary.as_span()
            var cdblen = len(cdb)
            var sp = self._buf.as_span()
            var pos = _find_subslice(sp, cdb, 0)
            if pos < 0:
                var keep = (cdblen - 1) if len(sp) >= cdblen else len(sp)
                var safe_len = len(sp) - keep
                if safe_len > 0:
                    var chunk = self._buf.split_to(safe_len).freeze()
                    return self._emit_part_data(chunk^)
                if self._eof_seen:
                    raise Rejection.bad_request(
                        "unexpected EOF inside multipart part body",
                        WebErrorCode.INVALID_MULTIPART,
                    )
                return MultipartEvent(MultipartEvent.KIND_NEED_MORE)

            if pos > 0:
                var chunk = self._buf.split_to(pos).freeze()
                return self._emit_part_data(chunk^)

            # pos == 0: check suffix after "\r\n--" + boundary
            if len(sp) < cdblen + 2:
                if self._eof_seen:
                    raise Rejection.bad_request(
                        "unexpected EOF at multipart closing boundary",
                        WebErrorCode.INVALID_MULTIPART,
                    )
                return MultipartEvent(MultipartEvent.KIND_NEED_MORE)

            if sp[cdblen] == UInt8(ord("-")) and sp[cdblen + 1] == UInt8(
                ord("-")
            ):
                self._buf.advance(cdblen + 2)
                self._state = _MP_STATE_EPILOGUE
                return MultipartEvent(MultipartEvent.KIND_PART_END)

            var k = cdblen
            while k < len(sp) and (sp[k] == 0x20 or sp[k] == 0x09):
                k += 1
            if k >= len(sp):
                if self._eof_seen:
                    raise Rejection.bad_request(
                        "unexpected EOF after multipart boundary",
                        WebErrorCode.INVALID_MULTIPART,
                    )
                return MultipartEvent(MultipartEvent.KIND_NEED_MORE)

            if sp[k] == 0x0D:
                if k + 1 >= len(sp):
                    if self._eof_seen:
                        raise Rejection.bad_request(
                            "unexpected EOF after multipart boundary CR",
                            WebErrorCode.INVALID_MULTIPART,
                        )
                    return MultipartEvent(MultipartEvent.KIND_NEED_MORE)
                if sp[k + 1] == 0x0A:
                    self._part_count += 1
                    if self._part_count > self.config.max_parts:
                        raise Rejection.bad_request(
                            "multipart exceeds max_parts",
                            WebErrorCode.INVALID_MULTIPART,
                        )
                    self._buf.advance(k + 2)
                    self._state = _MP_STATE_HEADERS
                    return MultipartEvent(MultipartEvent.KIND_PART_END)

            # Not an actual boundary (binary body happened to contain "\r\n--boundary" + non-CRLF/non-"--")
            var false_chunk = self._buf.split_to(2).freeze()
            return self._emit_part_data(false_chunk^)


# ===-----------------------------------------------------------------------===#
# UploadedFile, MultipartField & Multipart (`FromRequest`)
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct UploadedFile(Copyable, Defaultable, Deinitable, Movable, Send):
    """Materialized uploaded file from a `Multipart` part."""

    var name: String
    var filename: Optional[String]
    var content_type: Optional[String]
    var data: Bytes

    @inline(.always)
    def __init__(out self):
        self.name = String()
        self.filename = None
        self.content_type = None
        self.data = Bytes()

    def __init__(out self, *, copy: Self):
        self.name = copy.name
        self.filename = copy.filename.copy()
        self.content_type = copy.content_type.copy()
        self.data = copy.data.copy()


struct MultipartField[origin: MutOrigin](Deinitable, Movable):
    """Streaming view over a single multipart part (`read_chunk()`, `bytes()`, `text()`, `into_uploaded_file()`).

    Bound to the owning `Multipart`'s mutable origin so the parent cannot be dropped
    or moved while a field view is active.
    """

    var _mp: MutPointer[Multipart, Self.origin]
    var meta: MultipartPartMeta
    var _eof: Bool

    @doc_hidden
    def __init__(
        out self,
        mp: MutPointer[Multipart, Self.origin],
        var meta: MultipartPartMeta,
    ):
        self._mp = mp
        self.meta = meta^
        self._eof = False

    def __init__(out self, *, deinit move: Self):
        self._mp = move._mp
        self.meta = move.meta^
        self._eof = move._eof

    @inline(.always)
    def name(ref self) -> ref[self] String:
        return self.meta.name

    @inline(.always)
    def filename(ref self) -> ref[self] Optional[String]:
        return self.meta.filename

    @inline(.always)
    def content_type(ref self) -> ref[self] Optional[String]:
        return self.meta.content_type

    @inline(.always)
    def headers(ref self) -> ref[self] List[PartHeader]:
        return self.meta.headers

    def read_chunk(mut self) raises Rejection -> Optional[Bytes]:
        """Streams the next data chunk of this part without buffering the whole payload.
        """
        if self._eof:
            return None
        var chunk = self._mp[]._read_active_part_chunk()
        if not chunk:
            self._eof = True
        return chunk^

    def bytes(mut self) raises Rejection -> Bytes:
        """Collects all remaining bytes of this part (bounded by `max_field_bytes` / `max_body_bytes`).
        """
        var first: Optional[Bytes] = None
        var bm = BytesMut()
        while True:
            var chunk_opt = self.read_chunk()
            if not chunk_opt:
                break
            var chunk = chunk_opt.unsafe_take()
            if not first and len(bm) == 0:
                first = Optional(chunk^)
            else:
                if case .some(f) = first:
                    bm.reserve(len(f) + len(chunk))
                    bm.extend(f)
                    first = None
                bm.extend(chunk)
        if case .some(ref f) = first:
            return f.copy()
        if len(bm) == 0:
            return Bytes()
        return bm^.freeze()

    def text(mut self) raises Rejection -> String:
        """Collects this part as strict UTF-8 `String`."""
        var b = self.bytes()
        if len(b) == 0:
            return String()
        if not validate_utf8(b.as_span()):
            raise Rejection.bad_request(
                "invalid UTF-8 in multipart text field",
                WebErrorCode.INVALID_MULTIPART,
            )
        return String(unsafe_from_utf8=b.as_span())

    def into_uploaded_file(deinit self) raises Rejection -> UploadedFile:
        var s = self^
        var data = s.bytes()
        return UploadedFile(
            name=s.meta.name,
            filename=s.meta.filename.copy(),
            content_type=s.meta.content_type.copy(),
            data=data^,
        )


struct Multipart(Deinitable, FromRequest, Movable):
    """Streaming `FromRequest` extractor for `multipart/form-data` bodies."""

    var _io: WebIo
    var _stream: BodyStream
    var _parser: MultipartParser
    var _in_part: Bool
    var _finished: Bool
    var _aborted: Bool

    @doc_hidden
    def __init__(
        out self,
        io: WebIo,
        var stream: BodyStream,
        var parser: MultipartParser,
    ):
        self._io = io.copy()
        self._stream = stream^
        self._parser = parser^
        self._in_part = False
        self._finished = False
        self._aborted = False

    def __init__(out self, *, deinit move: Self):
        self._io = move._io.copy()
        self._stream = move._stream^
        self._parser = move._parser^
        self._in_part = move._in_part
        self._finished = move._finished
        self._aborted = move._aborted

    def _pump_feed(mut self) raises Rejection:
        if self._parser._eof_seen:
            return
        var chunk_opt: Optional[Bytes]
        try:
            chunk_opt = self._stream.next_chunk(self._io)
        except err:
            self._aborted = True
            self._stream.abort()
            raise Rejection.from_http_error(err)
        if not chunk_opt:
            self._parser.finish_eof()
            return
        var chunk = chunk_opt.unsafe_take()
        try:
            self._parser.feed(chunk.as_span())
        except rej:
            self._aborted = True
            self._stream.abort()
            raise rej^

    def _read_active_part_chunk(mut self) raises Rejection -> Optional[Bytes]:
        if not self._in_part or self._finished:
            return None
        while True:
            var ev: MultipartEvent
            try:
                ev = self._parser.next_event()
            except rej:
                self._aborted = True
                self._stream.abort()
                raise rej^

            if ev.kind == MultipartEvent.KIND_PART_DATA:
                return Optional(ev^.take_data())
            if ev.kind == MultipartEvent.KIND_PART_END:
                self._in_part = False
                return None
            if ev.kind == MultipartEvent.KIND_FINISHED:
                self._in_part = False
                self._finished = True
                return None
            # KIND_NEED_MORE
            self._pump_feed()

    def next_field(
        mut self,
    ) raises Rejection -> Optional[MultipartField[origin_of(self)]]:
        """Advances to the next multipart field/file without buffering prior parts in memory.
        """
        if self._aborted or self._finished:
            return None
        # Drain any unread bytes of the previous part
        while self._in_part:
            _ = self._read_active_part_chunk()

        while True:
            var ev: MultipartEvent
            try:
                ev = self._parser.next_event()
            except rej:
                self._aborted = True
                self._stream.abort()
                raise rej^

            if ev.kind == MultipartEvent.KIND_PART_HEADERS:
                self._in_part = True
                var meta = ev^.take_meta()
                return Optional(MultipartField(Pointer(to=self), meta^))
            if ev.kind == MultipartEvent.KIND_FINISHED:
                self._finished = True
                return None
            if ev.kind == MultipartEvent.KIND_NEED_MORE:
                self._pump_feed()
                continue
            # Defensive: PART_END / PART_DATA outside active part
            self._in_part = False

    @staticmethod
    def from_request_with_config[
        I: Io
    ](
        mut io: I,
        mut parts: RequestParts,
        var body: Body,
        config: MultipartConfig,
    ) raises Rejection -> Self:
        var ct_opt = parts.headers.get_span(HeaderId.CONTENT_TYPE)
        if not ct_opt:
            body^.abort()
            raise Rejection.unsupported_media_type(
                "expected Content-Type: multipart/form-data"
            )
        var boundary: String
        try:
            boundary = parse_multipart_boundary(ct_opt.value())
        except rej:
            body^.abort()
            raise rej^

        var eff_max = parts.effective_multipart_limit(config.max_body_bytes)

        if case .some(cl_sp) = parts.headers.get_span(HeaderId.CONTENT_LENGTH):
            if case .some(cl) = parse_decimal_int(cl_sp):
                if cl > eff_max:
                    body^.abort()
                    raise Rejection.payload_too_large(
                        "multipart Content-Length exceeds limit"
                    )
            else:
                body^.abort()
                var all_digits = len(cl_sp) > 0
                for i in range(len(cl_sp)):
                    var b = cl_sp[i]
                    if b < UInt8(ord("0")) or b > UInt8(ord("9")):
                        all_digits = False
                        break
                if all_digits:
                    raise Rejection.payload_too_large(
                        "multipart Content-Length exceeds limit"
                    )
                raise Rejection.bad_request("invalid Content-Length")
        if case .some(klen) = body.known_len():
            if klen > eff_max:
                body^.abort()
                raise Rejection.payload_too_large(
                    "multipart body exceeds limit"
                )

        var eff_config = config
        eff_config.max_body_bytes = eff_max
        var parser: MultipartParser
        try:
            parser = MultipartParser(boundary, eff_config)
        except rej:
            body^.abort()
            raise rej^

        var b_mut = body^
        var bstream: BodyStream
        if b_mut.is_empty():
            _ = b_mut^
            bstream = BodyStream.from_chunks(List[Bytes]())
        elif b_mut.is_stream():
            var opt = b_mut.take_stream()
            bstream = opt.unsafe_take()
        else:
            var chunks = List[Bytes]()
            var ab = b_mut.as_bytes()
            chunks.append(ab.unsafe_take())
            _ = b_mut^
            bstream = BodyStream.from_chunks(chunks^)

        return Self(WebIo.from_io(io), bstream^, parser^)

    @staticmethod
    def from_request[
        I: Io
    ](
        mut io: I, mut parts: RequestParts, var body: Body
    ) raises Rejection -> Self:
        var cfg = MultipartConfig(
            max_body_bytes=parts.limits.multipart_max_bytes,
            max_parts=parts.limits.multipart_max_parts,
            max_part_headers=parts.limits.multipart_max_part_headers,
            max_part_header_bytes=parts.limits.multipart_max_part_header_bytes,
            max_field_bytes=parts.limits.multipart_max_field_bytes,
        )
        return Self.from_request_with_config(io, parts, body^, cfg)
