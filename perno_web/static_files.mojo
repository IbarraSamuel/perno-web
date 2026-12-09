"""Static file serving (`ServeDir`, `ServeFile`, `PathSecurity`, `MimeType`) with `Body.Stream`, `ETag`, `Range`, and traversal/symlink defense."""

from std.collections import Array, List, Span
from std.memory import (
    Allocation,
    ArcPointer,
    ImmPointer,
    Layout,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
)
from std.os.path import realpath as os_realpath
from std.sys import inlined_assembly

from perno.bytes import Bytes, BytesMut
from perno.core.error import IoError
from perno.core.header import WorkerHandle
from perno.core.stop import StopCallbackNode, StopSource, StopToken
from perno.core.traits import Send
from perno.core.waker import WaitNode
from perno.io.fs import File, FileMetadata, read_dir, symlink_metadata
from perno.io.traits import Io
from perno.service import Service
from perno_http.body import Body, BodyEvent, BodyStream, H2AbortFn, H2BodySlot
from perno_http.date_cache import IMF_FIXDATE_LEN, format_imf_fixdate
from perno_http.error import HttpError, HttpErrorCode
from perno_http.headers import HeaderId, HeaderMap
from perno_http.method import Method
from perno_http.request import Request
from perno_http.response import Response
from perno_http.status import StatusCode
from perno_http.uri import Uri
from perno_web.error import Rejection, WebError, WebErrorCode
from perno_web.extract import (
    ShardStreamTracker,
    WebIo,
    parse_decimal_int,
    validate_utf8,
)
from perno_web.router import MethodFilter, RouteMeta, Router, WebContext


# ===-----------------------------------------------------------------------===#
# ASCII & Byte Helpers
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _ascii_lower(b: UInt8) -> UInt8:
    if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
        return b + 32
    return b


@inline(.always)
def _eq_ascii_lower(sp: Span[UInt8, _], lower: StaticString) -> Bool:
    var lb = lower.as_bytes()
    if len(sp) != len(lb):
        return False
    for i in range(len(sp)):
        if _ascii_lower(sp[i]) != lb[i]:
            return False
    return True


@inline(.always)
def _trim_ows[origin: Origin](sp: Span[UInt8, origin]) -> Span[UInt8, origin]:
    var s = 0
    var e = len(sp)
    while s < e and (sp[s] == UInt8(ord(" ")) or sp[s] == UInt8(ord("\t"))):
        s += 1
    while e > s and (
        sp[e - 1] == UInt8(ord(" ")) or sp[e - 1] == UInt8(ord("\t"))
    ):
        e -= 1
    return sp.unsafe_subspan(offset=s, length=e - s)


@inline(.always)
def _hex_val(b: UInt8) -> Int:
    if b >= UInt8(ord("0")) and b <= UInt8(ord("9")):
        return Int(b - UInt8(ord("0")))
    if b >= UInt8(ord("a")) and b <= UInt8(ord("f")):
        return Int(b - UInt8(ord("a"))) + 10
    if b >= UInt8(ord("A")) and b <= UInt8(ord("F")):
        return Int(b - UInt8(ord("A"))) + 10
    return -1


def _u64_to_hex_bytes(val: UInt64, mut out: BytesMut):
    comptime HEX = "0123456789abcdef"
    var digits = HEX.as_bytes()
    if val == 0:
        out.push(UInt8(ord("0")))
        return
    var buf = Array[UInt8, 16](fill=UInt8(0))
    var n = 0
    var v = val
    while v > 0:
        buf[n] = digits[Int(v & UInt64(0xF))]
        v >>= UInt64(4)
        n += 1
    for i in range(n):
        out.push(buf[n - 1 - i])


# ===-----------------------------------------------------------------------===#
# MimeType
# ===-----------------------------------------------------------------------===#


struct MimeType:
    """Pure-Mojo extension-to-MIME lookup table."""

    @staticmethod
    def from_extension(ext: StringSpan) -> StaticString:
        var sp = ext.as_bytes()
        if len(sp) > 0 and sp[0] == UInt8(ord(".")):
            sp = sp.unsafe_subspan(offset=1, length=len(sp) - 1)
        if len(sp) == 0:
            return "application/octet-stream"
        if _eq_ascii_lower(sp, "html") or _eq_ascii_lower(sp, "htm"):
            return "text/html; charset=utf-8"
        if _eq_ascii_lower(sp, "css"):
            return "text/css; charset=utf-8"
        if _eq_ascii_lower(sp, "js") or _eq_ascii_lower(sp, "mjs"):
            return "application/javascript; charset=utf-8"
        if _eq_ascii_lower(sp, "json"):
            return "application/json; charset=utf-8"
        if _eq_ascii_lower(sp, "xml"):
            return "application/xml; charset=utf-8"
        if (
            _eq_ascii_lower(sp, "txt")
            or _eq_ascii_lower(sp, "log")
            or _eq_ascii_lower(sp, "md")
        ):
            return "text/plain; charset=utf-8"
        if _eq_ascii_lower(sp, "csv"):
            return "text/csv; charset=utf-8"
        if _eq_ascii_lower(sp, "svg"):
            return "image/svg+xml"
        if _eq_ascii_lower(sp, "png"):
            return "image/png"
        if _eq_ascii_lower(sp, "jpg") or _eq_ascii_lower(sp, "jpeg"):
            return "image/jpeg"
        if _eq_ascii_lower(sp, "gif"):
            return "image/gif"
        if _eq_ascii_lower(sp, "webp"):
            return "image/webp"
        if _eq_ascii_lower(sp, "avif"):
            return "image/avif"
        if _eq_ascii_lower(sp, "ico"):
            return "image/x-icon"
        if _eq_ascii_lower(sp, "wasm"):
            return "application/wasm"
        if _eq_ascii_lower(sp, "webmanifest"):
            return "application/manifest+json"
        if _eq_ascii_lower(sp, "woff"):
            return "font/woff"
        if _eq_ascii_lower(sp, "woff2"):
            return "font/woff2"
        if _eq_ascii_lower(sp, "ttf"):
            return "font/ttf"
        if _eq_ascii_lower(sp, "otf"):
            return "font/otf"
        if _eq_ascii_lower(sp, "mp3"):
            return "audio/mpeg"
        if _eq_ascii_lower(sp, "ogg"):
            return "audio/ogg"
        if _eq_ascii_lower(sp, "wav"):
            return "audio/wav"
        if _eq_ascii_lower(sp, "mp4"):
            return "video/mp4"
        if _eq_ascii_lower(sp, "webm"):
            return "video/webm"
        if _eq_ascii_lower(sp, "pdf"):
            return "application/pdf"
        if _eq_ascii_lower(sp, "zip"):
            return "application/zip"
        if _eq_ascii_lower(sp, "gz"):
            return "application/gzip"
        if _eq_ascii_lower(sp, "tar"):
            return "application/x-tar"
        if _eq_ascii_lower(sp, "zst"):
            return "application/zstd"
        return "application/octet-stream"

    @staticmethod
    def from_path(path: StringSpan) -> StaticString:
        var sp = path.as_bytes()
        var n = len(sp)
        var dot_idx = -1
        var i = n - 1
        while i >= 0:
            if sp[i] == UInt8(ord("/")):
                break
            if sp[i] == UInt8(ord(".")):
                dot_idx = i
                break
            i -= 1
        if dot_idx < 0 or dot_idx + 1 >= n:
            return "application/octet-stream"
        var ext_sp = sp.unsafe_subspan(
            offset=dot_idx + 1, length=n - dot_idx - 1
        )
        return Self.from_extension(StringSpan(unsafe_from_utf8=ext_sp))


# ===-----------------------------------------------------------------------===#
# PathSecurity (Traversal, Percent-Encoding, Symlink, & Case Sensitivity)
# ===-----------------------------------------------------------------------===#


def _contains_double_encoded_trick(decoded: Span[UInt8, _]) -> Bool:
    var n = len(decoded)
    var i = 0
    while i + 2 < n:
        if decoded[i] == UInt8(ord("%")):
            var hi = _hex_val(decoded[i + 1])
            var lo = _hex_val(decoded[i + 2])
            if hi >= 0 and lo >= 0:
                var val = (hi << 4) | lo
                if (
                    val == 0
                    or val == ord(".")
                    or val == ord("/")
                    or val == ord("\\")
                    or val == ord(":")
                    or val == ord("%")
                ):
                    return True
        i += 1
    return False


def _lexical_normalize_dir(path: StringSpan) -> String:
    var sp = path.as_bytes()
    var end = len(sp)
    while end > 1 and sp[end - 1] == UInt8(ord("/")):
        end -= 1
    if end == 0:
        return String(".")
    return String(unsafe_from_utf8=sp.unsafe_subspan(offset=0, length=end))


def _join_path(base: String, seg: String) -> String:
    if base == "/":
        return "/" + seg
    return base + "/" + seg


def _parent_and_base(path: String) -> Tuple[String, String]:
    var sp = path.as_bytes()
    var n = len(sp)
    var slash = -1
    var i = n - 1
    while i >= 0:
        if sp[i] == UInt8(ord("/")):
            slash = i
            break
        i -= 1
    if slash < 0:
        return (String("."), path)
    if slash == 0:
        return (
            String("/"),
            String(unsafe_from_utf8=sp.unsafe_subspan(offset=1, length=n - 1)),
        )
    return (
        String(unsafe_from_utf8=sp.unsafe_subspan(offset=0, length=slash)),
        String(
            unsafe_from_utf8=sp.unsafe_subspan(
                offset=slash + 1, length=n - slash - 1
            )
        ),
    )


def _is_within_root(resolved: String, root_real: String) -> Bool:
    if resolved == root_real:
        return True
    if root_real == "/":
        return resolved.startswith("/")
    return resolved.startswith(root_real + "/")


struct PathSecurity:
    """Canonical path traversal, percent-encoding, symlink-escape, and case-sensitivity defense.
    """

    @staticmethod
    def decode_and_validate_relative(
        raw_path: StringSpan,
        allow_dotfiles: Bool = False,
        hide_dotfiles: Bool = False,
    ) raises Rejection -> Tuple[List[String], Bool]:
        """Percent-decodes `raw_path` once and validates every segment against traversal/separators.
        """
        var sp = raw_path.as_bytes()
        var n = len(sp)
        for i in range(n):
            var b = sp[i]
            if b == 0 or b == UInt8(ord("\\")) or b == UInt8(ord(":")):
                raise Rejection.forbidden(
                    "forbidden path character", WebErrorCode.PATH_TRAVERSAL
                )
            if b < 0x20 or b == 0x7F:
                raise Rejection.forbidden(
                    "control character in path", WebErrorCode.PATH_TRAVERSAL
                )

        var trailing_slash = n > 0 and sp[n - 1] == UInt8(ord("/"))
        var segments = List[String]()
        var pos = 0
        while pos < n:
            while pos < n and sp[pos] == UInt8(ord("/")):
                pos += 1
            if pos >= n:
                break
            var end = pos
            while end < n and sp[end] != UInt8(ord("/")):
                end += 1
            var seg_raw = sp.unsafe_subspan(offset=pos, length=end - pos)
            var seg_len = len(seg_raw)

            var has_pct = False
            for i in range(seg_len):
                if seg_raw[i] == UInt8(ord("%")):
                    has_pct = True
                    break

            var seg_str: String
            if not has_pct:
                if not validate_utf8(seg_raw):
                    raise Rejection.bad_request("invalid utf-8 in path")
                seg_str = String(unsafe_from_utf8=seg_raw)
            else:
                var dec = List[UInt8](capacity=seg_len)
                var i = 0
                while i < seg_len:
                    var c = seg_raw[i]
                    if c == UInt8(ord("%")):
                        if i + 2 >= seg_len:
                            raise Rejection.bad_request(
                                "malformed percent-encoding in path"
                            )
                        var hi = _hex_val(seg_raw[i + 1])
                        var lo = _hex_val(seg_raw[i + 2])
                        if hi < 0 or lo < 0:
                            raise Rejection.bad_request(
                                "malformed percent-encoding in path"
                            )
                        var decoded_b = UInt8((hi << 4) | lo)
                        if (
                            decoded_b == 0
                            or decoded_b == UInt8(ord("/"))
                            or decoded_b == UInt8(ord("\\"))
                            or decoded_b == UInt8(ord(":"))
                            or decoded_b < 0x20
                            or decoded_b == 0x7F
                        ):
                            raise Rejection.forbidden(
                                "forbidden encoded character in path",
                                WebErrorCode.PATH_TRAVERSAL,
                            )
                        dec.append(decoded_b)
                        i += 3
                    else:
                        dec.append(c)
                        i += 1
                var dec_sp = Span(dec)
                if not validate_utf8(dec_sp):
                    raise Rejection.bad_request("invalid utf-8 in path")
                if _contains_double_encoded_trick(dec_sp):
                    raise Rejection.forbidden(
                        "double-encoded traversal rejected",
                        WebErrorCode.PATH_TRAVERSAL,
                    )
                seg_str = String(unsafe_from_utf8=dec_sp)

            if seg_str == "." or seg_str == "..":
                raise Rejection.forbidden(
                    "path traversal rejected", WebErrorCode.PATH_TRAVERSAL
                )
            if not allow_dotfiles and seg_str.as_bytes()[0] == UInt8(ord(".")):
                if hide_dotfiles:
                    raise Rejection.not_found()
                raise Rejection.forbidden(
                    "dotfiles are forbidden", WebErrorCode.FORBIDDEN
                )
            segments.append(seg_str^)
            pos = end + 1

        return (segments^, trailing_slash)

    @staticmethod
    def resolve_root[
        I: Io
    ](mut io: I, root: StringSpan) raises Rejection -> String:
        if io.io_is_simulated():
            return _lexical_normalize_dir(root)
        try:
            return os_realpath(String(root))
        except:
            raise Rejection.not_found("static root not found")

    @staticmethod
    def _verify_exact_case[
        I: Io
    ](mut io: I, parent_dir: String, entry_name: String) raises Rejection:
        var entries: List[String]
        try:
            entries = read_dir(io, parent_dir)
        except err:
            if err == IoError.ACCES:
                raise Rejection.forbidden()
            raise Rejection.not_found()
        for i in range(len(entries)):
            if entries[i] == entry_name:
                return
        raise Rejection.not_found()

    @staticmethod
    def _lstat_checked[
        I: Io
    ](mut io: I, path: String) raises Rejection -> FileMetadata:
        try:
            return symlink_metadata(io, path)
        except err:
            if err == IoError.ACCES:
                raise Rejection.forbidden()
            raise Rejection.not_found()

    @staticmethod
    def walk_and_validate[
        I: Io
    ](
        mut io: I,
        root_resolved: String,
        segments: List[String],
        index_file: Optional[String] = None,
        follow_symlinks: Bool = False,
        hide_symlinks: Bool = False,
        strict_case: Bool = True,
    ) raises Rejection -> Tuple[String, FileMetadata]:
        var cur_path = root_resolved
        var cur_meta = Self._lstat_checked(io, cur_path)

        for i in range(len(segments)):
            if not cur_meta.is_dir():
                raise Rejection.not_found()
            var seg = segments[i]
            if strict_case:
                Self._verify_exact_case(io, cur_path, seg)
            cur_path = _join_path(cur_path, seg)
            cur_meta = Self._lstat_checked(io, cur_path)
            if cur_meta.is_symlink():
                if not follow_symlinks:
                    if hide_symlinks:
                        raise Rejection.not_found()
                    raise Rejection.forbidden(
                        "symlinks are forbidden", WebErrorCode.PATH_TRAVERSAL
                    )
                if not io.io_is_simulated():
                    var target_real: String
                    try:
                        target_real = os_realpath(cur_path)
                    except:
                        raise Rejection.not_found()
                    if not _is_within_root(target_real, root_resolved):
                        if hide_symlinks:
                            raise Rejection.not_found()
                        raise Rejection.forbidden(
                            "symlink escapes static root",
                            WebErrorCode.PATH_TRAVERSAL,
                        )
                # Stat target metadata when following symlinks.
                try:
                    var target_st = io.io_statx(cur_path, follow_symlinks=True)
                    cur_meta = FileMetadata.from_proactor_stat(target_st)
                except:
                    raise Rejection.not_found()

        if cur_meta.is_dir():
            if case .some(ref idx_name) = index_file:
                if strict_case:
                    Self._verify_exact_case(io, cur_path, idx_name)
                cur_path = _join_path(cur_path, idx_name)
                cur_meta = Self._lstat_checked(io, cur_path)
                if cur_meta.is_symlink():
                    if not follow_symlinks:
                        if hide_symlinks:
                            raise Rejection.not_found()
                        raise Rejection.forbidden(
                            "symlinks are forbidden",
                            WebErrorCode.PATH_TRAVERSAL,
                        )
                    if not io.io_is_simulated():
                        var target_real: String
                        try:
                            target_real = os_realpath(cur_path)
                        except:
                            raise Rejection.not_found()
                        if not _is_within_root(target_real, root_resolved):
                            if hide_symlinks:
                                raise Rejection.not_found()
                            raise Rejection.forbidden(
                                "symlink escapes static root",
                                WebErrorCode.PATH_TRAVERSAL,
                            )
                    try:
                        var target_st = io.io_statx(
                            cur_path, follow_symlinks=True
                        )
                        cur_meta = FileMetadata.from_proactor_stat(target_st)
                    except:
                        raise Rejection.not_found()
            else:
                raise Rejection.not_found()

        if not cur_meta.is_file():
            raise Rejection.not_found()

        if follow_symlinks and not io.io_is_simulated():
            var final_real: String
            try:
                final_real = os_realpath(cur_path)
            except:
                raise Rejection.not_found()
            if not _is_within_root(final_real, root_resolved):
                if hide_symlinks:
                    raise Rejection.not_found()
                raise Rejection.forbidden(
                    "path escapes static root", WebErrorCode.PATH_TRAVERSAL
                )

        return (cur_path^, cur_meta)


# ===-----------------------------------------------------------------------===#
# ETag, IMF-Fixdate Parsing, Conditional Requests, & Range Parsing
# ===-----------------------------------------------------------------------===#


def _compute_etag(meta: FileMetadata) -> Bytes:
    var bm = BytesMut(capacity=40)
    bm.push(UInt8(ord('"')))
    _u64_to_hex_bytes(UInt64(meta.size if meta.size >= 0 else Int64(0)), bm)
    bm.push(UInt8(ord("-")))
    var mt = UInt64(meta.mtime_ns) if meta.mtime_ns >= 0 else UInt64(0)
    _u64_to_hex_bytes(mt, bm)
    bm.push(UInt8(ord('"')))
    return bm^.freeze()


def _format_last_modified(meta: FileMetadata) -> Bytes:
    var secs: UInt64 = 0
    if meta.mtime_ns > 0:
        secs = UInt64(meta.mtime_ns // Int64(1_000_000_000))
    var buf = Array[UInt8, IMF_FIXDATE_LEN](fill=UInt8(0))
    format_imf_fixdate(secs, buf)
    return Bytes.copy_from(Span(buf))


def _strip_weak_prefix[
    origin: Origin
](tag: Span[UInt8, origin]) -> Span[UInt8, origin]:
    if (
        len(tag) >= 2
        and (tag[0] == UInt8(ord("W")) or tag[0] == UInt8(ord("w")))
        and tag[1] == UInt8(ord("/"))
    ):
        return tag.unsafe_subspan(offset=2, length=len(tag) - 2)
    return tag


def _if_none_match_matches(headers: HeaderMap, server_etag: Bytes) -> Bool:
    var vals = List[Bytes]()
    headers.get_all_into(HeaderId.IF_NONE_MATCH, vals)
    if len(vals) == 0:
        return False
    var srv_strong = _strip_weak_prefix(server_etag.as_span())

    for vi in range(len(vals)):
        var sp = vals[vi].as_span()
        var n = len(sp)
        var pos = 0
        while pos < n:
            while pos < n and (
                sp[pos] == UInt8(ord(" "))
                or sp[pos] == UInt8(ord("\t"))
                or sp[pos] == UInt8(ord(","))
            ):
                pos += 1
            if pos >= n:
                break
            var start = pos
            var in_quote = False
            while pos < n:
                var c = sp[pos]
                if c == UInt8(ord('"')):
                    in_quote = not in_quote
                elif c == UInt8(ord(",")) and not in_quote:
                    break
                pos += 1
            var item = _trim_ows(
                sp.unsafe_subspan(offset=start, length=pos - start)
            )
            if item == "*".as_bytes():
                return True
            if _strip_weak_prefix(item) == srv_strong:
                return True
            pos += 1
    return False


def _parse_2digit(sp: Span[UInt8, _], off: Int) -> Int:
    if off + 2 > len(sp):
        return -1
    var a = sp[off]
    var b = sp[off + 1]
    if (
        a < UInt8(ord("0"))
        or a > UInt8(ord("9"))
        or b < UInt8(ord("0"))
        or b > UInt8(ord("9"))
    ):
        return -1
    return Int(a - UInt8(ord("0"))) * 10 + Int(b - UInt8(ord("0")))


def _parse_4digit(sp: Span[UInt8, _], off: Int) -> Int:
    if off + 4 > len(sp):
        return -1
    var hi = _parse_2digit(sp, off)
    var lo = _parse_2digit(sp, off + 2)
    if hi < 0 or lo < 0:
        return -1
    return hi * 100 + lo


def _parse_month(sp: Span[UInt8, _]) -> Int:
    if len(sp) != 3:
        return -1
    if _eq_ascii_lower(sp, "jan"):
        return 1
    if _eq_ascii_lower(sp, "feb"):
        return 2
    if _eq_ascii_lower(sp, "mar"):
        return 3
    if _eq_ascii_lower(sp, "apr"):
        return 4
    if _eq_ascii_lower(sp, "may"):
        return 5
    if _eq_ascii_lower(sp, "jun"):
        return 6
    if _eq_ascii_lower(sp, "jul"):
        return 7
    if _eq_ascii_lower(sp, "aug"):
        return 8
    if _eq_ascii_lower(sp, "sep"):
        return 9
    if _eq_ascii_lower(sp, "oct"):
        return 10
    if _eq_ascii_lower(sp, "nov"):
        return 11
    if _eq_ascii_lower(sp, "dec"):
        return 12
    return -1


def _days_from_civil(year: Int, month: Int, day: Int) -> Int64:
    var y = Int64(year) - Int64(1 if month <= 2 else 0)
    var era = (y if y >= 0 else y - 399) // 400
    var yoe = y - era * 400
    var m = Int64(month)
    var doy = (153 * (m + Int64(-3 if m > 2 else 9)) + 2) // 5 + Int64(day) - 1
    var doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def _parse_http_date(raw: Span[UInt8, _]) -> Optional[UInt64]:
    """Parses IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) into Unix epoch seconds.
    """
    var sp = _trim_ows(raw)
    var n = len(sp)
    # IMF-fixdate is strictly 29 bytes: "Day, DD Mon YYYY HH:MM:SS GMT"
    if n != 29 or sp[3] != UInt8(ord(",")) or sp[4] != UInt8(ord(" ")):
        return None
    if (
        sp[7] != UInt8(ord(" "))
        or sp[11] != UInt8(ord(" "))
        or sp[16] != UInt8(ord(" "))
        or sp[19] != UInt8(ord(":"))
        or sp[22] != UInt8(ord(":"))
        or sp[25] != UInt8(ord(" "))
    ):
        return None
    if not _eq_ascii_lower(sp.unsafe_subspan(offset=26, length=3), "gmt"):
        return None
    var day = _parse_2digit(sp, 5)
    var month = _parse_month(sp.unsafe_subspan(offset=8, length=3))
    var year = _parse_4digit(sp, 12)
    var hour = _parse_2digit(sp, 17)
    var minute = _parse_2digit(sp, 20)
    var sec = _parse_2digit(sp, 23)
    if (
        day < 1
        or day > 31
        or month < 1
        or year < 1970
        or hour < 0
        or hour > 23
        or minute < 0
        or minute > 59
        or sec < 0
        or sec > 59
    ):
        return None
    var days = _days_from_civil(year, month, day)
    if days < 0:
        return None
    return Optional(
        UInt64(days) * UInt64(86400) + UInt64(hour * 3600 + minute * 60 + sec)
    )


def _is_not_modified(headers: HeaderMap, etag: Bytes, mtime_ns: Int64) -> Bool:
    if headers.contains(HeaderId.IF_NONE_MATCH):
        return _if_none_match_matches(headers, etag)
    if case .some(ims_sp) = headers.get_span(HeaderId.IF_MODIFIED_SINCE):
        if case .some(ims_secs) = _parse_http_date(ims_sp):
            var file_secs = UInt64(
                mtime_ns // Int64(1_000_000_000)
            ) if mtime_ns > 0 else UInt64(0)
            return file_secs <= ims_secs
    return False


def _is_weak_etag_span(sp: Span[UInt8, _]) -> Bool:
    return (
        len(sp) >= 2
        and (sp[0] == UInt8(ord("W")) or sp[0] == UInt8(ord("w")))
        and sp[1] == UInt8(ord("/"))
    )


def _if_range_matches(headers: HeaderMap, etag: Bytes, mtime_ns: Int64) -> Bool:
    """Validates RFC 9110 §13.1.5 `If-Range` precondition (returns `True` if Range applies).
    """
    var ir_opt = headers.get_span(HeaderId.IF_RANGE)
    if not ir_opt:
        return True
    var ir_sp = _trim_ows(ir_opt.value())
    if len(ir_sp) == 0:
        return False
    # Entity-tag form: strong comparison ONLY; weak ETags MUST NOT match.
    if ir_sp[0] == UInt8(ord('"')) or _is_weak_etag_span(ir_sp):
        if _is_weak_etag_span(ir_sp):
            return False
        var srv_sp = etag.as_span()
        if _is_weak_etag_span(srv_sp):
            return False
        return ir_sp == srv_sp
    # HTTP-date form: exact match against Last-Modified timestamp (seconds).
    if case .some(ir_secs) = _parse_http_date(ir_sp):
        var file_secs = UInt64(
            mtime_ns // Int64(1_000_000_000)
        ) if mtime_ns > 0 else UInt64(0)
        return file_secs == ir_secs
    return False


comptime _RANGE_NONE: UInt8 = 0
comptime _RANGE_PARTIAL: UInt8 = 1
comptime _RANGE_UNSATISFIABLE: UInt8 = 2


@fieldwise_init
struct _RangeResult(Copyable, Movable, TrivialRegisterPassable):
    var kind: UInt8
    var start: Int64
    var end: Int64


def _parse_i64_digits(sp: Span[UInt8, _]) -> Optional[Int64]:
    if len(sp) == 0:
        return None
    var acc: Int64 = 0
    for i in range(len(sp)):
        var b = sp[i]
        if b < UInt8(ord("0")) or b > UInt8(ord("9")):
            return None
        var d = Int64(b - UInt8(ord("0")))
        if acc > (Int64.max - d) // Int64(10):
            return None
        acc = acc * Int64(10) + d
    return Optional(acc)


def _parse_byte_range(headers: HeaderMap, total_len: Int64) -> _RangeResult:
    var r_opt = headers.get_span(HeaderId.RANGE)
    if not r_opt:
        return _RangeResult(_RANGE_NONE, 0, 0)
    var r_sp = _trim_ows(r_opt.value())
    if len(r_sp) < 6:
        return _RangeResult(_RANGE_NONE, 0, 0)
    if not _eq_ascii_lower(r_sp.unsafe_subspan(offset=0, length=6), "bytes="):
        return _RangeResult(_RANGE_NONE, 0, 0)

    var spec = _trim_ows(r_sp.unsafe_subspan(offset=6, length=len(r_sp) - 6))
    if len(spec) == 0:
        return _RangeResult(_RANGE_UNSATISFIABLE, 0, 0)

    # Multi-range falls back to full 200 OK per RFC 9110 §14.2 / SPEC §4.3 J.
    for i in range(len(spec)):
        if spec[i] == UInt8(ord(",")):
            return _RangeResult(_RANGE_NONE, 0, 0)

    var dash = -1
    for i in range(len(spec)):
        if spec[i] == UInt8(ord("-")):
            dash = i
            break
    if dash < 0:
        return _RangeResult(_RANGE_UNSATISFIABLE, 0, 0)

    if total_len <= 0:
        return _RangeResult(_RANGE_UNSATISFIABLE, 0, 0)

    var start_sp = _trim_ows(spec.unsafe_subspan(offset=0, length=dash))
    var end_sp = _trim_ows(
        spec.unsafe_subspan(offset=dash + 1, length=len(spec) - (dash + 1))
    )

    if len(start_sp) == 0 and len(end_sp) == 0:
        return _RangeResult(_RANGE_UNSATISFIABLE, 0, 0)

    if len(start_sp) == 0:
        # Suffix range: -<suffix>
        var suf_opt = _parse_i64_digits(end_sp)
        if not suf_opt:
            return _RangeResult(_RANGE_UNSATISFIABLE, 0, 0)
        var suf = suf_opt.value()
        if suf <= 0:
            return _RangeResult(_RANGE_UNSATISFIABLE, 0, 0)
        var start = total_len - suf if suf < total_len else Int64(0)
        return _RangeResult(_RANGE_PARTIAL, start, total_len - 1)

    var s_opt = _parse_i64_digits(start_sp)
    if not s_opt:
        return _RangeResult(_RANGE_UNSATISFIABLE, 0, 0)
    var start = s_opt.value()
    if start >= total_len:
        return _RangeResult(_RANGE_UNSATISFIABLE, 0, 0)

    if len(end_sp) == 0:
        return _RangeResult(_RANGE_PARTIAL, start, total_len - 1)

    var e_opt = _parse_i64_digits(end_sp)
    if not e_opt:
        return _RangeResult(_RANGE_UNSATISFIABLE, 0, 0)
    var end = e_opt.value()
    if end < start:
        return _RangeResult(_RANGE_UNSATISFIABLE, 0, 0)
    if end >= total_len:
        end = total_len - 1
    return _RangeResult(_RANGE_PARTIAL, start, end)


# ===-----------------------------------------------------------------------===#
# Async `Body.Stream` File Producer (H2BodySlot + StopSource + Tracker)
# ===-----------------------------------------------------------------------===#


struct _FileStreamCtx(Deinitable, not Movable):
    var done_node: WaitNode
    var slot: MutPointer[H2BodySlot, MutUntrackedOrigin]
    var stop: StopSource
    var tracker_stop_node: StopCallbackNode
    var has_tracker_stop: Bool
    var tracker_tok: StopToken
    var worker: WorkerHandle
    var tracker: Optional[ShardStreamTracker]
    var file: File
    var start_offset: Int64
    var total_len: Int64
    var chunk_size: Int
    var aborted: Bool
    var refcount: Int

    def __init__(
        out self,
        slot: MutPointer[H2BodySlot, MutUntrackedOrigin],
        worker: WorkerHandle,
        var tracker: Optional[ShardStreamTracker],
        var file: File,
        start_offset: Int64,
        total_len: Int64,
        chunk_size: Int,
    ):
        self.done_node = WaitNode()
        self.slot = slot
        self.stop = StopSource()
        self.tracker_stop_node = StopCallbackNode()
        self.has_tracker_stop = False
        self.tracker_tok = StopToken()
        self.worker = worker
        self.tracker = tracker^
        self.file = file^
        self.start_offset = start_offset
        self.total_len = total_len
        self.chunk_size = chunk_size
        self.aborted = False
        self.refcount = 2  # 1 for H2BodySlot, 1 for producer fiber WaitNode

    def __init__(
        out self,
        slot: MutPointer[H2BodySlot, MutUntrackedOrigin],
        worker: WorkerHandle,
        var tracker: Optional[ShardStreamTracker],
        fd: Int32,
        start_offset: Int64,
        total_len: Int64,
        chunk_size: Int,
    ):
        self.done_node = WaitNode()
        self.slot = slot
        self.stop = StopSource()
        self.tracker_stop_node = StopCallbackNode()
        self.has_tracker_stop = False
        self.tracker_tok = StopToken()
        self.worker = worker
        self.tracker = tracker^
        self.file = File(fd)
        self.start_offset = start_offset
        self.total_len = total_len
        self.chunk_size = chunk_size
        self.aborted = False
        self.refcount = 2  # 1 for H2BodySlot, 1 for producer fiber WaitNode


def _release_file_ctx(ctx: MutPointer[_FileStreamCtx, MutUntrackedOrigin]):
    ctx[].refcount -= 1
    if ctx[].refcount <= 0:
        ctx.unsafe_deinit_pointee()
        dealloc(
            Allocation[_FileStreamCtx](
                unsafe_owned_ptr=ctx,
                layout=Layout[_FileStreamCtx].single(),
            )
        )


def _on_abort_file_stream(raw_ctx: MutOpaquePointer[MutUntrackedOrigin]):
    var ctx = raw_ctx.unsafe_bitcast[_FileStreamCtx]()
    ctx[].aborted = True
    _ = ctx[].stop.request_stop(ctx[].worker)
    ctx[].slot[].channel.close()


def _on_tracker_stop_file_stream(
    raw_ctx: MutOpaquePointer[MutUntrackedOrigin], mut worker: WorkerHandle
):
    var ctx = raw_ctx.unsafe_bitcast[_FileStreamCtx]()
    ctx[].aborted = True
    _ = ctx[].stop.request_stop(worker)
    ctx[].slot[].channel.close()


def _on_free_file_slot(raw_slot: MutOpaquePointer[MutUntrackedOrigin]):
    var slot = raw_slot.unsafe_bitcast[H2BodySlot]()
    var ctx = slot[].ctx.unsafe_bitcast[_FileStreamCtx]()
    slot.unsafe_deinit_pointee()
    dealloc(
        Allocation[H2BodySlot](
            unsafe_owned_ptr=slot,
            layout=Layout[H2BodySlot].single(),
        )
    )
    _release_file_ctx(ctx)


def _on_file_done_node(
    node_ptr: MutPointer[WaitNode, MutUntrackedOrigin],
    mut worker: WorkerHandle,
):
    _ = worker
    if case .some(raw_ctx) = node_ptr[].fiber_ctx:
        _release_file_ctx(raw_ctx.unsafe_bitcast[_FileStreamCtx]())


def _file_stream_producer(
    mut wio: WebIo, raw_ctx: MutOpaquePointer[MutUntrackedOrigin]
):
    var ctx = raw_ctx.unsafe_bitcast[_FileStreamCtx]()
    var sent: Int64 = 0
    var failed = False

    var chunk_sz = ctx[].chunk_size if ctx[].chunk_size >= 1024 else 65536
    var needed_chunks = Int(
        (ctx[].total_len + Int64(chunk_sz) - Int64(1)) // Int64(chunk_sz)
    )
    var ring_n = 4 if needed_chunks > 4 else needed_chunks
    if ring_n < 1:
        ring_n = 1
    var slabs = List[BytesMut](capacity=ring_n)
    for _ in range(ring_n):
        slabs.append(BytesMut(capacity=chunk_sz))
    var slab_idx = 0

    while sent < ctx[].total_len:
        if ctx[].aborted or ctx[].stop.stop_requested() or ctx[].slot[].aborted:
            break
        var rem = ctx[].total_len - sent
        var want = Int(rem) if rem < Int64(chunk_sz) else chunk_sz
        var bm_ptr = Pointer(to=slabs[slab_idx]).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()
        slab_idx += 1
        if slab_idx >= ring_n:
            slab_idx = 0
        bm_ptr[].clear()
        if bm_ptr[].spare_capacity() < want:
            bm_ptr[].reserve(want)
        bm_ptr[].set_len(want)
        var dst_ptr = (
            bm_ptr[].unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin]()
        )
        inlined_assembly[
            "", NoneType, constraints="r,~{memory}", has_side_effect=True
        ](dst_ptr)
        var n: Int
        try:
            n = ctx[].file.read_at(
                wio, ctx[].start_offset + sent, dst_ptr, want
            )
        except:
            failed = True
            break
        inlined_assembly[
            "", NoneType, constraints="r,~{memory}", has_side_effect=True
        ](dst_ptr)
        if n <= 0:
            if sent < ctx[].total_len:
                failed = True
            break
        bm_ptr[].truncate(n)
        var chunk = bm_ptr[].split_to(n).freeze()
        if ctx[].aborted or ctx[].stop.stop_requested() or ctx[].slot[].aborted:
            break
        try:
            wio.async_op(ctx[].slot[].channel.send(BodyEvent.data(chunk^)))
        except:
            break
        sent += Int64(n)

    if (
        not ctx[].aborted
        and not ctx[].stop.stop_requested()
        and not ctx[].slot[].aborted
    ):
        if failed:
            try:
                wio.async_op(
                    ctx[]
                    .slot[]
                    .channel.send(
                        BodyEvent.err(
                            HttpError.simple(
                                HttpErrorCode.INTERNAL_ERROR,
                                "static file read failed",
                            )
                        )
                    )
                )
            except:
                pass
        else:
            try:
                wio.async_op(ctx[].slot[].channel.send(BodyEvent.end()))
            except:
                pass

    if ctx[].has_tracker_stop:
        ctx[].has_tracker_stop = False
        ctx[].tracker_tok.unregister_callback(
            Pointer(to=ctx[].tracker_stop_node).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
        )
    if not ctx[].file._closed:
        var f = File(ctx[].file.fd)
        ctx[].file._closed = True
        try:
            f^.close(wio)
        except:
            pass
    if ctx[].tracker:
        ctx[].tracker.value().end_producer()
    H2BodySlot.release(ctx[].slot)


# ===-----------------------------------------------------------------------===#
# Shared File Serving Core
# ===-----------------------------------------------------------------------===#


def _serve_validated_file[
    I: Io
](
    mut io: I,
    ref method: Method,
    ref headers: HeaderMap,
    tok: StopToken,
    file_path: String,
    meta: FileMetadata,
    mime_override: Optional[String],
    stream_threshold: Int,
    chunk_size: Int,
    cache_control: Optional[String],
    tracker: Optional[
        MutPointer[ShardStreamTracker, MutUntrackedOrigin]
    ] = None,
) raises Rejection -> Response:
    if method != Method.GET and method != Method.HEAD:
        return Rejection.method_not_allowed(String("GET, HEAD")).into_response()

    var total_len = meta.size if meta.size >= 0 else Int64(0)
    var etag = _compute_etag(meta)
    var last_mod = _format_last_modified(meta)
    var ctype_str = mime_override.value() if mime_override else String(
        MimeType.from_path(file_path)
    )
    var ctype_bytes = Bytes.copy_from(ctype_str.as_bytes())

    # Conditional 304 Not Modified
    if _is_not_modified(headers, etag, meta.mtime_ns):
        var hdrs = HeaderMap()
        hdrs.append_validated(HeaderId.ETAG, Bytes(), etag^)
        hdrs.append_validated(HeaderId.LAST_MODIFIED, Bytes(), last_mod^)
        if case .some(ref cc) = cache_control:
            try:
                hdrs.append(HeaderId.CACHE_CONTROL, cc)
            except:
                pass
        return Response(
            status=StatusCode.NOT_MODIFIED, headers=hdrs^, body=Body.empty()
        )

    # RFC 9110 §13.1.5 If-Range precondition before Byte Range handling
    var range_res: _RangeResult
    if _if_range_matches(headers, etag, meta.mtime_ns):
        range_res = _parse_byte_range(headers, total_len)
    else:
        range_res = _RangeResult(_RANGE_NONE, 0, 0)
    if range_res.kind == _RANGE_UNSATISFIABLE:
        var rej = Rejection.range_not_satisfiable(total_len).into_response()
        rej.headers.append_validated(
            HeaderId.ACCEPT_RANGES, Bytes(), Bytes.from_static("bytes")
        )
        return rej^

    var is_partial = range_res.kind == _RANGE_PARTIAL
    var start_off = range_res.start if is_partial else Int64(0)
    var serve_len = (
        range_res.end - range_res.start + 1
    ) if is_partial else total_len
    var status = StatusCode.PARTIAL_CONTENT if is_partial else StatusCode.OK

    var hdrs = HeaderMap()
    hdrs.append_validated(HeaderId.CONTENT_TYPE, Bytes(), ctype_bytes^)
    hdrs.append_validated(HeaderId.ETAG, Bytes(), etag^)
    hdrs.append_validated(HeaderId.LAST_MODIFIED, Bytes(), last_mod^)
    hdrs.append_validated(
        HeaderId.ACCEPT_RANGES, Bytes(), Bytes.from_static("bytes")
    )
    # ALWAYS set explicit Content-Length on 200 (including Body.Stream) and 206!
    hdrs.append_validated(
        HeaderId.CONTENT_LENGTH,
        Bytes(),
        Bytes.copy_from(String(serve_len).as_bytes()),
    )
    if is_partial:
        var cr_str = (
            "bytes "
            + String(range_res.start)
            + "-"
            + String(range_res.end)
            + "/"
            + String(total_len)
        )
        hdrs.append_validated(
            HeaderId.CONTENT_RANGE,
            Bytes(),
            Bytes.copy_from(cr_str.as_bytes()),
        )
    if case .some(ref cc) = cache_control:
        try:
            hdrs.append(HeaderId.CACHE_CONTROL, cc)
        except:
            pass

    if method == Method.HEAD or serve_len == 0:
        return Response(status=status, headers=hdrs^, body=Body.empty())

    var opened: File
    try:
        opened = File.open_read(io, file_path)
    except err:
        if err == IoError.ACCES:
            raise Rejection.forbidden()
        raise Rejection.not_found()

    if serve_len <= Int64(stream_threshold):
        var bm = BytesMut(capacity=Int(serve_len))
        bm.set_len(Int(serve_len))
        var read_ok = True
        with opened^.closing(io) as f:
            try:
                f.read_exact_at(
                    io,
                    start_off,
                    bm.as_mut_span(),
                )
            except:
                read_ok = False
        if not read_ok:
            raise Rejection.internal("failed to read static file")
        return Response(
            status=status, headers=hdrs^, body=Body.full(bm^.freeze())
        )

    # Large file -> Body.Stream via H2BodySlot + 64 KiB async chunks
    if io.supports_concurrency():
        var slot = H2BodySlot.allocate(capacity=16)
        var ctx_alloc = alloc(Layout[_FileStreamCtx].single())
        var ctx_ptr = ctx_alloc^.unsafe_leak()
        var worker = io.worker()
        var opened_fd = opened.fd
        opened._closed = True
        _ = opened^

        def _mk_ctx() {
            slot, worker, opened_fd, start_off, serve_len, chunk_size
        } -> _FileStreamCtx:
            return _FileStreamCtx(
                slot,
                worker,
                None,
                opened_fd,
                start_off,
                serve_len,
                chunk_size,
            )

        ctx_ptr.unsafe_write(init_with=_mk_ctx)
        if case .some(tp) = tracker:
            ctx_ptr[].tracker = Optional(tp[].copy())
        ctx_ptr[].done_node.reset(
            _on_file_done_node,
            Optional(ctx_ptr.unsafe_bitcast[NoneType]()),
        )
        slot[].ctx = ctx_ptr.unsafe_bitcast[NoneType]()
        slot[].on_abort_fn = Optional[H2AbortFn](_on_abort_file_stream)
        slot[].free_slot_fn = Optional[H2AbortFn](_on_free_file_slot)
        # Retain 1 extra ref for the producer fiber (BodyStream takes initial refcount=1).
        H2BodySlot.retain(slot)

        if ctx_ptr[].tracker:
            ctx_ptr[].tracker.value().begin_producer()
            var tt = ctx_ptr[].tracker.value().stop_token()
            if tt.stop_possible():
                ctx_ptr[].tracker_tok = tt.copy()
                ctx_ptr[].tracker_stop_node.reset(
                    _on_tracker_stop_file_stream,
                    ctx_ptr.unsafe_bitcast[NoneType](),
                )
                if tt.register_callback(
                    Pointer(to=ctx_ptr[].tracker_stop_node).unsafe_origin_cast[
                        MutUntrackedOrigin
                    ](),
                    worker,
                ):
                    ctx_ptr[].has_tracker_stop = True
                else:
                    ctx_ptr[].aborted = True
        elif tok.stop_possible():
            ctx_ptr[].tracker_tok = tok.copy()
            ctx_ptr[].tracker_stop_node.reset(
                _on_tracker_stop_file_stream,
                ctx_ptr.unsafe_bitcast[NoneType](),
            )
            if tok.register_callback(
                Pointer(to=ctx_ptr[].tracker_stop_node).unsafe_origin_cast[
                    MutUntrackedOrigin
                ](),
                worker,
            ):
                ctx_ptr[].has_tracker_stop = True
            else:
                ctx_ptr[].aborted = True

        var wio = WebIo.from_io(io)
        var dn_ptr = Pointer(to=ctx_ptr[].done_node).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()
        try:
            wio.spawn_web_task(
                _file_stream_producer,
                ctx_ptr.unsafe_bitcast[NoneType](),
                dn_ptr,
            )
        except:
            if ctx_ptr[].has_tracker_stop:
                ctx_ptr[].has_tracker_stop = False
                ctx_ptr[].tracker_tok.unregister_callback(
                    Pointer(to=ctx_ptr[].tracker_stop_node).unsafe_origin_cast[
                        MutUntrackedOrigin
                    ]()
                )
            if not ctx_ptr[].file._closed:
                var f = File(ctx_ptr[].file.fd)
                ctx_ptr[].file._closed = True
                try:
                    f^.close(io)
                except:
                    pass
            if ctx_ptr[].tracker:
                ctx_ptr[].tracker.value().end_producer()
            # Release both consumer & producer slot refs -> triggers _on_free_file_slot -> -1 ctx ref
            H2BodySlot.release(slot)
            H2BodySlot.release(slot)
            # Release fiber's ctx ref
            _release_file_ctx(ctx_ptr)
            raise Rejection.internal("failed to spawn static file stream task")

        return Response(
            status=status,
            headers=hdrs^,
            body=Body.stream(BodyStream.from_h2_slot(slot, retain=False)),
        )

    # Synchronous `EagerIo` fallback: read chunked into `BodyStream.from_chunks`
    var chunks = List[Bytes]()
    var read_ok = True
    with opened^.closing(io) as f:
        var sent: Int64 = 0
        while sent < serve_len:
            var rem = serve_len - sent
            var want = Int(rem) if rem < Int64(chunk_size) else chunk_size
            var bm = BytesMut(capacity=want)
            bm.set_len(want)
            var n: Int
            try:
                n = f.read_at(
                    io,
                    start_off + sent,
                    bm.as_mut_span(),
                )
            except:
                read_ok = False
                break
            if n <= 0:
                read_ok = False
                break
            bm.truncate(n)
            chunks.append(bm^.freeze())
            sent += Int64(n)
    if not read_ok:
        raise Rejection.internal("failed to read static file")
    return Response(
        status=status,
        headers=hdrs^,
        body=Body.stream(BodyStream.from_chunks(chunks^)),
    )


# ===-----------------------------------------------------------------------===#
# ServeFile (Single-File Service & Router Helper)
# ===-----------------------------------------------------------------------===#


struct ServeFile(Copyable, Deinitable, Movable, Send, Service):
    """Static single-file HTTP `Service` with `ETag`, `Range`, `HEAD`, and `Body.Stream`.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var file_path: String
    var mime_type: Optional[String]
    var stream_threshold: Int
    var chunk_size: Int
    var follow_symlinks: Bool
    var hide_symlinks: Bool
    var strict_case: Bool
    var cache_control: Optional[String]

    def __init__(
        out self,
        file_path: StringSpan,
        *,
        mime_type: Optional[String] = None,
        stream_threshold: Int = 16384,
        chunk_size: Int = 65536,
        follow_symlinks: Bool = False,
        hide_symlinks: Bool = False,
        strict_case: Bool = True,
        cache_control: Optional[String] = None,
    ):
        self.file_path = String(file_path)
        self.mime_type = mime_type.copy()
        self.stream_threshold = stream_threshold if stream_threshold >= 0 else 0
        self.chunk_size = chunk_size if chunk_size >= 1024 else 65536
        self.follow_symlinks = follow_symlinks
        self.hide_symlinks = hide_symlinks
        self.strict_case = strict_case
        self.cache_control = cache_control.copy()

    def __init__(out self, *, copy: Self):
        self.file_path = copy.file_path
        self.mime_type = copy.mime_type.copy()
        self.stream_threshold = copy.stream_threshold
        self.chunk_size = copy.chunk_size
        self.follow_symlinks = copy.follow_symlinks
        self.hide_symlinks = copy.hide_symlinks
        self.strict_case = copy.strict_case
        self.cache_control = copy.cache_control.copy()

    def _serve[
        I: Io
    ](
        self,
        mut io: I,
        ref method: Method,
        ref headers: HeaderMap,
        tok: StopToken,
        tracker: Optional[
            MutPointer[ShardStreamTracker, MutUntrackedOrigin]
        ] = None,
    ) raises Rejection -> Response:
        var parent, base = _parent_and_base(self.file_path)
        if self.strict_case:
            var parent_resolved = PathSecurity.resolve_root(io, parent)
            PathSecurity._verify_exact_case(io, parent_resolved, base)
        var meta = PathSecurity._lstat_checked(io, self.file_path)
        if meta.is_symlink():
            if not self.follow_symlinks:
                if self.hide_symlinks:
                    raise Rejection.not_found()
                raise Rejection.forbidden(
                    "symlinks are forbidden", WebErrorCode.PATH_TRAVERSAL
                )
            try:
                var st = io.io_statx(self.file_path, follow_symlinks=True)
                meta = FileMetadata.from_proactor_stat(st)
            except:
                raise Rejection.not_found()
        if not meta.is_file():
            raise Rejection.not_found()
        return _serve_validated_file(
            io,
            method,
            headers,
            tok,
            self.file_path,
            meta,
            self.mime_type,
            self.stream_threshold,
            self.chunk_size,
            self.cache_control,
            tracker,
        )

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        req.take_body().abort()
        try:
            return self._serve(io, req.method, req.headers, tok, None)
        except rej:
            return rej^.into_response()

    def handle_context(self, mut ctx: WebContext[WebIo]) -> Response:
        var tracker = ctx.stream_tracker()
        var tok = ctx.stop_token.copy()
        _ = ctx.take_body().abort()
        var method_ptr = ImmPointer(to=ctx.parts.method).unsafe_origin_cast[
            ImmUntrackedOrigin
        ]()
        var hdrs_ptr = ImmPointer(to=ctx.parts.headers).unsafe_origin_cast[
            ImmUntrackedOrigin
        ]()
        try:
            return self._serve(
                ctx.io_ref(), method_ptr[], hdrs_ptr[], tok, tracker
            )
        except rej:
            return rej^.into_response()

    def mount(
        self,
        mut router: Router,
        pattern: StaticString,
        meta: RouteMeta = RouteMeta(),
    ) raises WebError:
        var sf_arc = ArcPointer(self.copy())

        def _handler(mut ctx: WebContext[WebIo]) {var sf_arc} -> Response:
            return sf_arc[].handle_context(ctx)

        router.route_ctx(
            MethodFilter.GET | MethodFilter.HEAD, pattern, _handler^, meta
        )


# ===-----------------------------------------------------------------------===#
# ServeDir (Directory Static File Service & Router Mounting)
# ===-----------------------------------------------------------------------===#


struct ServeDir(Copyable, Deinitable, Movable, Send, Service):
    """Directory static file `Service` with traversal/symlink defense, `ETag`, `Range`, and `Body.Stream`.
    """

    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var root: String
    var strip_prefix: String
    var index_file: Optional[String]
    var allow_dotfiles: Bool
    var hide_dotfiles: Bool
    var follow_symlinks: Bool
    var hide_symlinks: Bool
    var strict_case: Bool
    var stream_threshold: Int
    var chunk_size: Int
    var cache_control: Optional[String]

    def __init__(
        out self,
        root: StringSpan,
        *,
        strip_prefix: StringSpan = "",
        index_file: Optional[String] = Optional(String("index.html")),
        allow_dotfiles: Bool = False,
        hide_dotfiles: Bool = False,
        follow_symlinks: Bool = False,
        hide_symlinks: Bool = False,
        strict_case: Bool = True,
        stream_threshold: Int = 16384,
        chunk_size: Int = 65536,
        cache_control: Optional[String] = None,
    ):
        self.root = String(root)
        self.strip_prefix = String(strip_prefix)
        self.index_file = index_file.copy()
        self.allow_dotfiles = allow_dotfiles
        self.hide_dotfiles = hide_dotfiles
        self.follow_symlinks = follow_symlinks
        self.hide_symlinks = hide_symlinks
        self.strict_case = strict_case
        self.stream_threshold = stream_threshold if stream_threshold >= 0 else 0
        self.chunk_size = chunk_size if chunk_size >= 1024 else 65536
        self.cache_control = cache_control.copy()

    def __init__(out self, *, copy: Self):
        self.root = copy.root
        self.strip_prefix = copy.strip_prefix
        self.index_file = copy.index_file.copy()
        self.allow_dotfiles = copy.allow_dotfiles
        self.hide_dotfiles = copy.hide_dotfiles
        self.follow_symlinks = copy.follow_symlinks
        self.hide_symlinks = copy.hide_symlinks
        self.strict_case = copy.strict_case
        self.stream_threshold = copy.stream_threshold
        self.chunk_size = copy.chunk_size
        self.cache_control = copy.cache_control.copy()

    def with_strip_prefix(self, prefix: StringSpan) -> Self:
        var out = self.copy()
        out.strip_prefix = String(prefix)
        return out^

    def _effective_rel_path(
        self, raw_path: StringSpan
    ) raises Rejection -> String:
        var p = String(raw_path)
        var sp_len = self.strip_prefix.byte_length()
        if sp_len > 0 and self.strip_prefix != "/":
            var pref = self.strip_prefix
            var end = pref.byte_length()
            while end > 1 and pref.as_bytes()[end - 1] == UInt8(ord("/")):
                end -= 1
            if end < pref.byte_length():
                pref = String(
                    unsafe_from_utf8=self.strip_prefix.as_bytes().unsafe_subspan(
                        offset=0, length=end
                    )
                )
            if p == pref:
                return String("/")
            if p.startswith(pref + "/"):
                var pb = p.as_bytes()
                return String(
                    unsafe_from_utf8=pb.unsafe_subspan(
                        offset=pref.byte_length(),
                        length=len(pb) - pref.byte_length(),
                    )
                )
            raise Rejection.not_found()
        return p^

    def _serve[
        I: Io
    ](
        self,
        mut io: I,
        ref method: Method,
        ref headers: HeaderMap,
        ref uri: Uri,
        tok: StopToken,
        rel_override: Optional[String] = None,
        tracker: Optional[
            MutPointer[ShardStreamTracker, MutUntrackedOrigin]
        ] = None,
    ) raises Rejection -> Response:
        if method != Method.GET and method != Method.HEAD:
            return Rejection.method_not_allowed(
                String("GET, HEAD")
            ).into_response()

        var rel_str: String
        if case .some(ref ov) = rel_override:
            rel_str = ov
        else:
            var path_bytes = uri.path()
            rel_str = self._effective_rel_path(
                StringSpan(unsafe_from_utf8=path_bytes.as_span())
            )

        var segments, _ = PathSecurity.decode_and_validate_relative(
            rel_str,
            allow_dotfiles=self.allow_dotfiles,
            hide_dotfiles=self.hide_dotfiles,
        )
        var root_resolved = PathSecurity.resolve_root(io, self.root)
        var final_path, meta = PathSecurity.walk_and_validate(
            io,
            root_resolved,
            segments,
            index_file=self.index_file,
            follow_symlinks=self.follow_symlinks,
            hide_symlinks=self.hide_symlinks,
            strict_case=self.strict_case,
        )
        return _serve_validated_file(
            io,
            method,
            headers,
            tok,
            final_path,
            meta,
            None,
            self.stream_threshold,
            self.chunk_size,
            self.cache_control,
            tracker,
        )

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        req.take_body().abort()
        try:
            return self._serve(
                io, req.method, req.headers, req.uri, tok, None, None
            )
        except rej:
            return rej^.into_response()

    def handle_context(self, mut ctx: WebContext[WebIo]) -> Response:
        var tracker = ctx.stream_tracker()
        var tok = ctx.stop_token.copy()
        _ = ctx.take_body().abort()
        var path_bytes = ctx.parts.uri.path()
        var ov: Optional[String] = None
        if case .some(raw_sp) = ctx.parts.path_params.get_raw_span(
            "path", path_bytes
        ):
            ov = Optional(String(unsafe_from_utf8=raw_sp))
        var method_ptr = ImmPointer(to=ctx.parts.method).unsafe_origin_cast[
            ImmUntrackedOrigin
        ]()
        var hdrs_ptr = ImmPointer(to=ctx.parts.headers).unsafe_origin_cast[
            ImmUntrackedOrigin
        ]()
        var uri_ptr = ImmPointer(to=ctx.parts.uri).unsafe_origin_cast[
            ImmUntrackedOrigin
        ]()
        try:
            return self._serve(
                ctx.io_ref(),
                method_ptr[],
                hdrs_ptr[],
                uri_ptr[],
                tok,
                ov,
                tracker,
            )
        except rej:
            return rej^.into_response()

    def into_router(self) raises WebError -> Router:
        var sub = Router()
        var d1 = self.copy()
        d1.strip_prefix = String()
        var d_arc1 = ArcPointer(d1^)
        var d_arc2 = d_arc1

        def _h_root(mut ctx: WebContext[WebIo]) {var d_arc1} -> Response:
            var tracker = ctx.stream_tracker()
            var tok = ctx.stop_token.copy()
            _ = ctx.take_body().abort()
            var method_ptr = ImmPointer(to=ctx.parts.method).unsafe_origin_cast[
                ImmUntrackedOrigin
            ]()
            var hdrs_ptr = ImmPointer(to=ctx.parts.headers).unsafe_origin_cast[
                ImmUntrackedOrigin
            ]()
            var uri_ptr = ImmPointer(to=ctx.parts.uri).unsafe_origin_cast[
                ImmUntrackedOrigin
            ]()
            try:
                return d_arc1[]._serve(
                    ctx.io_ref(),
                    method_ptr[],
                    hdrs_ptr[],
                    uri_ptr[],
                    tok,
                    Optional(String("/")),
                    tracker,
                )
            except rej:
                return rej^.into_response()

        def _h_wild(mut ctx: WebContext[WebIo]) {var d_arc2} -> Response:
            return d_arc2[].handle_context(ctx)

        sub.route_ctx(MethodFilter.GET | MethodFilter.HEAD, "/", _h_root^)
        sub.route_ctx(
            MethodFilter.GET | MethodFilter.HEAD, "/{*path}", _h_wild^
        )
        return sub^

    def mount(self, mut router: Router, prefix: StaticString) raises WebError:
        """Mounts this `ServeDir` under `prefix` (e.g. `"/static"` or `"/"`)."""
        var sub = self.into_router()
        if prefix == "/":
            router.merge(sub^)
        else:
            router.nest(prefix, sub^)

    def mount_fallback(self, mut router: Router):
        """Mounts this `ServeDir` as the `Router.fallback` handler."""
        var d_arc = ArcPointer(self.copy())

        def _fb(mut ctx: WebContext[WebIo]) {var d_arc} -> Response:
            return d_arc[].handle_context(ctx)

        router.fallback(_fb^)
