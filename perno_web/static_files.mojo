"""Static file serving (`ServeDir`, `ServeFile`, `PathSecurity`, `MimeType`) with async `openat`/`fstat`/`canonicalize`, `BodyChannel`, `ETag`, `Range`, and traversal/symlink defense."""

from std.atomic import Atomic, Ordering
from std.collections import Array, List, Span
from std.memory import ArcPointer, ImmPointer, MutPointer, Pointer
from std.sys import CompilationTarget, inlined_assembly

from perno import Duration, File, IoError, OpenOptions, StopToken
from perno.bytes import Bytes, BytesMut, validate_utf8
from perno.service import Service
from perno.spi import (
    FileMetadata,
    Io,
    Send,
    canonicalize,
    cpu_relax as _cpu_relax,
    read_dir,
    sendfile_to as perno_sendfile_to,
    symlink_metadata,
)
from perno_http import (
    Body,
    BodyChannel,
    BodyStream,
    HeaderId,
    HeaderMap,
    HttpError,
    HttpErrorCode,
    Method,
    Request,
    Response,
    StatusCode,
    Uri,
)
from perno_http.spi import (
    BodySender,
    ByteRangeSpec,
    IMF_FIXDATE_LEN,
    ascii_eq_ignore_case,
    format_content_range,
    format_imf_fixdate,
    if_none_match_matches,
    if_range_matches,
    parse_byte_range_from_headers,
    parse_http_date,
)
from perno_web._fmt import append_hex_u64
from perno_web._task_box import spawn_tracked_task_with_cleanup
from perno_web.error import Rejection, WebError, WebErrorCode
from perno_web.extract import ShardStreamTracker, WebIo
from perno_web.metrics import MetricsRegistry
from perno_web.router import MethodFilter, RouteMeta, Router, WebContext


# ===-----------------------------------------------------------------------===#
# Byte & Hex Helpers
# ===-----------------------------------------------------------------------===#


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
    append_hex_u64(val, out)


@inline(.always)
def _close_file_quiet[I: Io](mut io: I, var f: File):
    try:
        f^.close(io)
    except:
        pass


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
        if ascii_eq_ignore_case(sp, "html") or ascii_eq_ignore_case(sp, "htm"):
            return "text/html; charset=utf-8"
        if ascii_eq_ignore_case(sp, "css"):
            return "text/css; charset=utf-8"
        if ascii_eq_ignore_case(sp, "js") or ascii_eq_ignore_case(sp, "mjs"):
            return "application/javascript; charset=utf-8"
        if ascii_eq_ignore_case(sp, "json"):
            return "application/json; charset=utf-8"
        if ascii_eq_ignore_case(sp, "xml"):
            return "application/xml; charset=utf-8"
        if (
            ascii_eq_ignore_case(sp, "txt")
            or ascii_eq_ignore_case(sp, "log")
            or ascii_eq_ignore_case(sp, "md")
        ):
            return "text/plain; charset=utf-8"
        if ascii_eq_ignore_case(sp, "csv"):
            return "text/csv; charset=utf-8"
        if ascii_eq_ignore_case(sp, "svg"):
            return "image/svg+xml"
        if ascii_eq_ignore_case(sp, "png"):
            return "image/png"
        if ascii_eq_ignore_case(sp, "jpg") or ascii_eq_ignore_case(sp, "jpeg"):
            return "image/jpeg"
        if ascii_eq_ignore_case(sp, "gif"):
            return "image/gif"
        if ascii_eq_ignore_case(sp, "webp"):
            return "image/webp"
        if ascii_eq_ignore_case(sp, "avif"):
            return "image/avif"
        if ascii_eq_ignore_case(sp, "ico"):
            return "image/x-icon"
        if ascii_eq_ignore_case(sp, "wasm"):
            return "application/wasm"
        if ascii_eq_ignore_case(sp, "webmanifest"):
            return "application/manifest+json"
        if ascii_eq_ignore_case(sp, "woff"):
            return "font/woff"
        if ascii_eq_ignore_case(sp, "woff2"):
            return "font/woff2"
        if ascii_eq_ignore_case(sp, "ttf"):
            return "font/ttf"
        if ascii_eq_ignore_case(sp, "otf"):
            return "font/otf"
        if ascii_eq_ignore_case(sp, "mp3"):
            return "audio/mpeg"
        if ascii_eq_ignore_case(sp, "ogg"):
            return "audio/ogg"
        if ascii_eq_ignore_case(sp, "wav"):
            return "audio/wav"
        if ascii_eq_ignore_case(sp, "mp4"):
            return "video/mp4"
        if ascii_eq_ignore_case(sp, "webm"):
            return "video/webm"
        if ascii_eq_ignore_case(sp, "pdf"):
            return "application/pdf"
        if ascii_eq_ignore_case(sp, "zip"):
            return "application/zip"
        if ascii_eq_ignore_case(sp, "gz"):
            return "application/gzip"
        if ascii_eq_ignore_case(sp, "tar"):
            return "application/x-tar"
        if ascii_eq_ignore_case(sp, "zst"):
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
# PathSecurity (Traversal, Percent-Encoding, TOCTOU-Free openat/fstat, Symlinks)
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


@inline(.always)
def _reject_symlink(hide_symlinks: Bool) -> Rejection:
    if hide_symlinks:
        return Rejection.not_found()
    return Rejection.forbidden(
        "symlinks are forbidden", WebErrorCode.PATH_TRAVERSAL
    )


@inline(.always)
def _reject_symlink_escape(hide_symlinks: Bool) -> Rejection:
    if hide_symlinks:
        return Rejection.not_found()
    return Rejection.forbidden(
        "symlink escapes static root", WebErrorCode.PATH_TRAVERSAL
    )


struct PathSecurity:
    """Canonical path traversal, percent-encoding, symlink-escape, TOCTOU, and case-sensitivity defense.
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
        """Resolves the canonical root directory asynchronously (live off-reactor + `SimProactor`).
        """
        try:
            return canonicalize(io, String(root))
        except err:
            if err == IoError.ACCES:
                raise Rejection.forbidden()
            raise Rejection.not_found("static root not found")

    @staticmethod
    def _verify_canonical_exact_case[
        I: Io
    ](mut io: I, expected_path: String) raises Rejection:
        """Verifies exact on-disk casing of an already-opened non-symlink path via a single O(1) `canonicalize` (zero `read_dir` scans).
        """
        comptime if CompilationTarget.is_macos():
            var real_path: String
            try:
                real_path = canonicalize(io, expected_path)
            except err:
                if err == IoError.ACCES:
                    raise Rejection.forbidden()
                raise Rejection.not_found()
            if real_path != expected_path:
                raise Rejection.not_found()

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
        """Validates path segments and symlink confinement asynchronously via `canonicalize(io, ...)`.
        """
        var cur_path = root_resolved
        var cur_meta = Self._lstat_checked(io, cur_path)
        var saw_symlink = False

        for i in range(len(segments)):
            if not cur_meta.is_dir():
                raise Rejection.not_found()
            var seg = segments[i]
            var next_path = _join_path(cur_path, seg)
            cur_meta = Self._lstat_checked(io, next_path)
            if cur_meta.is_symlink():
                if not follow_symlinks:
                    raise _reject_symlink(hide_symlinks)
                comptime if CompilationTarget.is_macos():
                    if strict_case:
                        if not saw_symlink:
                            Self._verify_canonical_exact_case(io, cur_path)
                        Self._verify_exact_case(io, cur_path, seg)
                saw_symlink = True
                var target_real: String
                try:
                    target_real = canonicalize(io, next_path)
                except:
                    raise Rejection.not_found()
                if not _is_within_root(target_real, root_resolved):
                    raise _reject_symlink_escape(hide_symlinks)
                try:
                    var target_st = io.io_statx(
                        target_real, follow_symlinks=True
                    )
                    cur_meta = FileMetadata.from_proactor_stat(target_st)
                except:
                    raise Rejection.not_found()
                cur_path = target_real^
            else:
                cur_path = next_path^

        if cur_meta.is_dir():
            if case .some(ref idx_name) = index_file:
                var next_path = _join_path(cur_path, idx_name)
                cur_meta = Self._lstat_checked(io, next_path)
                if cur_meta.is_symlink():
                    if not follow_symlinks:
                        raise _reject_symlink(hide_symlinks)
                    comptime if CompilationTarget.is_macos():
                        if strict_case:
                            if not saw_symlink:
                                Self._verify_canonical_exact_case(io, cur_path)
                            Self._verify_exact_case(io, cur_path, idx_name)
                    saw_symlink = True
                    var target_real: String
                    try:
                        target_real = canonicalize(io, next_path)
                    except:
                        raise Rejection.not_found()
                    if not _is_within_root(target_real, root_resolved):
                        raise _reject_symlink_escape(hide_symlinks)
                    try:
                        var target_st = io.io_statx(
                            target_real, follow_symlinks=True
                        )
                        cur_meta = FileMetadata.from_proactor_stat(target_st)
                    except:
                        raise Rejection.not_found()
                    cur_path = target_real^
                else:
                    cur_path = next_path^
            else:
                raise Rejection.not_found()

        if not cur_meta.is_file():
            raise Rejection.not_found()

        if follow_symlinks:
            var final_real: String
            try:
                final_real = canonicalize(io, cur_path)
            except:
                raise Rejection.not_found()
            if not _is_within_root(final_real, root_resolved):
                raise _reject_symlink_escape(hide_symlinks)
            comptime if CompilationTarget.is_macos():
                if strict_case and not saw_symlink and final_real != cur_path:
                    raise Rejection.not_found()
            return (final_real^, cur_meta)

        if strict_case:
            Self._verify_canonical_exact_case(io, cur_path)

        return (cur_path^, cur_meta)

    @staticmethod
    def _open_at_nofollow_checked[
        I: Io
    ](
        mut io: I,
        dirfd: Int32,
        rel_name: String,
        hide_symlinks: Bool,
    ) raises Rejection -> File:
        try:
            return File.open_at(
                io,
                dirfd,
                rel_name,
                OpenOptions.read_only().with_no_follow(True),
            )
        except err:
            if err == IoError.LOOP:
                raise _reject_symlink(hide_symlinks)
            if err == IoError.ACCES:
                raise Rejection.forbidden()
            raise Rejection.not_found()

    @staticmethod
    def open_and_validate[
        I: Io
    ](
        mut io: I,
        root_resolved: String,
        segments: List[String],
        index_file: Optional[String] = None,
        follow_symlinks: Bool = False,
        hide_symlinks: Bool = False,
        strict_case: Bool = True,
    ) raises Rejection -> Tuple[String, File, FileMetadata]:
        """TOCTOU-free async directory-anchored open (`openat` + `O_DIRECTORY`/`O_NOFOLLOW` + `io_fstat`).
        """
        if follow_symlinks:
            var final_path, _ = Self.walk_and_validate(
                io,
                root_resolved,
                segments,
                index_file=index_file,
                follow_symlinks=True,
                hide_symlinks=hide_symlinks,
                strict_case=strict_case,
            )
            var opened: File
            try:
                opened = File.open_async(
                    io, final_path, OpenOptions.read_only()
                )
            except err:
                if err == IoError.ACCES:
                    raise Rejection.forbidden()
                raise Rejection.not_found()
            var meta: FileMetadata
            try:
                meta = opened.metadata(io)
            except:
                _close_file_quiet(io, opened^)
                raise Rejection.not_found()
            if not meta.is_file():
                _close_file_quiet(io, opened^)
                raise Rejection.not_found()
            # Re-verify canonical containment after open.
            var post_real: String
            try:
                post_real = canonicalize(io, final_path)
            except:
                _close_file_quiet(io, opened^)
                raise Rejection.not_found()
            if not _is_within_root(post_real, root_resolved):
                _close_file_quiet(io, opened^)
                raise _reject_symlink_escape(hide_symlinks)
            return (final_path^, opened^, meta)

        # Default zero-TOCTOU mode (`follow_symlinks == False`):
        # Walk step-by-step via dirfd `openat(..., O_DIRECTORY | O_NOFOLLOW)`
        # and open the final file via `openat(..., O_NOFOLLOW)` + `io_fstat`.
        var cur_dir: File
        try:
            cur_dir = File.open_dir(io, root_resolved, no_follow=False)
        except err:
            if err == IoError.ACCES:
                raise Rejection.forbidden()
            raise Rejection.not_found()

        var cur_path = root_resolved
        var n_segs = len(segments)

        # Walk intermediate directory components (0 .. n_segs - 2).
        if n_segs > 1:
            for i in range(n_segs - 1):
                var seg = segments[i]
                var next_path = _join_path(cur_path, seg)
                var next_dir: File
                try:
                    next_dir = File.open_dir_at(
                        io, cur_dir.fd, seg, no_follow=True
                    )
                except err:
                    _close_file_quiet(io, cur_dir^)
                    if err == IoError.LOOP:
                        raise _reject_symlink(hide_symlinks)
                    if err == IoError.NOTDIR:
                        # Distinguish symlink-to-file (`ENOTDIR` on some macOS paths) vs regular file.
                        var is_sym = False
                        try:
                            var st = symlink_metadata(io, next_path)
                            is_sym = st.is_symlink()
                        except:
                            pass
                        if is_sym:
                            raise _reject_symlink(hide_symlinks)
                        raise Rejection.not_found()
                    if err == IoError.ACCES:
                        raise Rejection.forbidden()
                    raise Rejection.not_found()
                _close_file_quiet(io, cur_dir^)
                cur_dir = next_dir^
                cur_path = next_path^

        # Open final leaf component (or index_file when requesting the root directory).
        if n_segs == 0:
            guard case .some(ref idx_name) = index_file else:
                _close_file_quiet(io, cur_dir^)
                raise Rejection.not_found()
            var idx_file: File
            try:
                idx_file = Self._open_at_nofollow_checked(
                    io, cur_dir.fd, idx_name, hide_symlinks
                )
            except rej:
                _close_file_quiet(io, cur_dir^)
                raise rej^
            _close_file_quiet(io, cur_dir^)
            var meta: FileMetadata
            try:
                meta = idx_file.metadata(io)
            except:
                _close_file_quiet(io, idx_file^)
                raise Rejection.not_found()
            if not meta.is_file():
                _close_file_quiet(io, idx_file^)
                raise Rejection.not_found()
            var idx_path = _join_path(cur_path, idx_name)
            if strict_case:
                try:
                    Self._verify_canonical_exact_case(io, idx_path)
                except rej:
                    _close_file_quiet(io, idx_file^)
                    raise rej^
            return (idx_path^, idx_file^, meta)

        var last_seg = segments[n_segs - 1]
        var leaf_file: File
        try:
            leaf_file = Self._open_at_nofollow_checked(
                io, cur_dir.fd, last_seg, hide_symlinks
            )
        except rej:
            _close_file_quiet(io, cur_dir^)
            raise rej^
        _close_file_quiet(io, cur_dir^)
        cur_path = _join_path(cur_path, last_seg)

        var leaf_meta: FileMetadata
        try:
            leaf_meta = leaf_file.metadata(io)
        except:
            _close_file_quiet(io, leaf_file^)
            raise Rejection.not_found()

        if leaf_meta.is_dir():
            guard case .some(ref idx_name) = index_file else:
                _close_file_quiet(io, leaf_file^)
                raise Rejection.not_found()
            var idx_file: File
            try:
                idx_file = Self._open_at_nofollow_checked(
                    io, leaf_file.fd, idx_name, hide_symlinks
                )
            except rej:
                _close_file_quiet(io, leaf_file^)
                raise rej^
            _close_file_quiet(io, leaf_file^)
            var idx_meta: FileMetadata
            try:
                idx_meta = idx_file.metadata(io)
            except:
                _close_file_quiet(io, idx_file^)
                raise Rejection.not_found()
            if not idx_meta.is_file():
                _close_file_quiet(io, idx_file^)
                raise Rejection.not_found()
            var idx_path = _join_path(cur_path, idx_name)
            if strict_case:
                try:
                    Self._verify_canonical_exact_case(io, idx_path)
                except rej:
                    _close_file_quiet(io, idx_file^)
                    raise rej^
            return (idx_path^, idx_file^, idx_meta)

        if not leaf_meta.is_file():
            _close_file_quiet(io, leaf_file^)
            raise Rejection.not_found()

        if strict_case:
            try:
                Self._verify_canonical_exact_case(io, cur_path)
            except rej:
                _close_file_quiet(io, leaf_file^)
                raise rej^

        return (cur_path^, leaf_file^, leaf_meta)


# ===-----------------------------------------------------------------------===#
# ETag & Conditional Request Helpers (Backed by `perno_http.spi`)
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


def _is_not_modified(headers: HeaderMap, etag: Bytes, mtime_ns: Int64) -> Bool:
    if headers.contains(HeaderId.IF_NONE_MATCH):
        return if_none_match_matches(headers, etag.as_span())
    if case .some(ims_sp) = headers.get_span(HeaderId.IF_MODIFIED_SINCE):
        if case .some(ims_secs) = parse_http_date(ims_sp):
            var file_secs = UInt64(
                mtime_ns // Int64(1_000_000_000)
            ) if mtime_ns > 0 else UInt64(0)
            return file_secs <= ims_secs
    return False


# ===-----------------------------------------------------------------------===#
# Async `Body.Stream` File Producer (Tier-1 `BodyChannel` + Ring Slabs + Tracker)
# ===-----------------------------------------------------------------------===#


struct _FileStreamPayload(Deinitable, Movable):
    """Payload for async static file streaming over `BodyChannel`."""

    var sender: BodySender
    var file: File
    var extra_stop: StopToken
    var start_offset: Int64
    var total_len: Int64
    var chunk_size: Int

    def __init__(
        out self,
        var sender: BodySender,
        var file: File,
        extra_stop: StopToken,
        start_offset: Int64,
        total_len: Int64,
        chunk_size: Int,
    ):
        self.sender = sender^
        self.file = file^
        self.extra_stop = extra_stop.copy()
        self.start_offset = start_offset
        self.total_len = total_len
        self.chunk_size = chunk_size

    def close_on_fail(deinit self, mut wio: WebIo):
        self.sender.close()
        _close_file_quiet(wio, self.file^)

    def into_parts(
        deinit self,
    ) -> Tuple[BodySender, File, StopToken, Int64, Int64, Int]:
        return (
            self.sender^,
            self.file^,
            self.extra_stop^,
            self.start_offset,
            self.total_len,
            self.chunk_size,
        )


def _file_stream_on_spawn_fail(mut wio: WebIo, var payload: _FileStreamPayload):
    payload^.close_on_fail(wio)


def _file_stream_producer(mut wio: WebIo, var payload: _FileStreamPayload):
    var sender, file, extra_stop, start_offset, total_len, raw_chunk = (
        payload^.into_parts()
    )
    var chunk_sz = raw_chunk if raw_chunk >= 1024 else 65536

    var peer_stop = sender.peer_stop_token()
    var sent: Int64 = 0
    var failed = False

    var needed_chunks = Int(
        (total_len + Int64(chunk_sz) - Int64(1)) // Int64(chunk_sz)
    )
    var ring_n = 4 if needed_chunks > 4 else needed_chunks
    if ring_n < 1:
        ring_n = 1
    var slabs = List[BytesMut](capacity=ring_n)
    for _ in range(ring_n):
        slabs.append(BytesMut(capacity=chunk_sz))
    var slab_idx = 0

    while sent < total_len:
        if (
            sender.is_closed()
            or peer_stop.stop_requested()
            or extra_stop.stop_requested()
        ):
            break
        var rem = total_len - sent
        var want = Int(rem) if rem < Int64(chunk_sz) else chunk_sz
        var bm_ptr = Pointer(to=slabs[slab_idx]).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        slab_idx += 1
        if slab_idx >= ring_n:
            slab_idx = 0
        bm_ptr[].clear()
        _ = bm_ptr[].reclaim_if_unique()
        var spare = bm_ptr[].writable_spare_span(want)
        var dst_ptr = spare.unsafe_ptr().unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        inlined_assembly[
            "", NoneType, constraints="r,~{memory}", has_side_effect=True
        ](dst_ptr)
        var n: Int
        try:
            n = file.read_at(wio, start_offset + sent, dst_ptr, want)
        except:
            failed = True
            break
        inlined_assembly[
            "", NoneType, constraints="r,~{memory}", has_side_effect=True
        ](dst_ptr)
        if n <= 0:
            if sent < total_len:
                failed = True
            break
        bm_ptr[].commit_written(n)
        var chunk = bm_ptr[].split_to(n).freeze()
        if (
            sender.is_closed()
            or peer_stop.stop_requested()
            or extra_stop.stop_requested()
        ):
            break
        try:
            sender.send_data(wio, chunk^, stop_token=extra_stop)
        except:
            break
        sent += Int64(n)

    if (
        not sender.is_closed()
        and not peer_stop.stop_requested()
        and not extra_stop.stop_requested()
    ):
        if failed:
            sender.fail(
                HttpError.simple(
                    HttpErrorCode.INTERNAL_ERROR,
                    "static file read failed",
                )
            )
        else:
            sender.close()
    else:
        sender.close()

    _close_file_quiet(wio, file^)


# ===-----------------------------------------------------------------------===#
# Shared File Serving Core (Takes Already-Opened TOCTOU-Free `File` + `FileMetadata`)
# ===-----------------------------------------------------------------------===#


def _serve_opened_file[
    I: Io
](
    mut io: I,
    ref method: Method,
    ref headers: HeaderMap,
    tok: StopToken,
    file_path: String,
    var opened: File,
    meta: FileMetadata,
    mime_override: Optional[String],
    stream_threshold: Int,
    chunk_size: Int,
    cache_control: Optional[String],
    tracker: Optional[
        MutPointer[ShardStreamTracker, MutUnsafeUntrackedOrigin]
    ] = None,
) raises Rejection -> Response:
    if method != Method.GET and method != Method.HEAD:
        _close_file_quiet(io, opened^)
        return Rejection.method_not_allowed(String("GET, HEAD")).into_response()

    var total_len = meta.size if meta.size >= 0 else Int64(0)
    var etag = _compute_etag(meta)
    var last_mod = _format_last_modified(meta)
    var file_secs = UInt64(
        meta.mtime_ns // Int64(1_000_000_000)
    ) if meta.mtime_ns > 0 else UInt64(0)
    var ctype_str = mime_override.value() if mime_override else String(
        MimeType.from_path(file_path)
    )
    var ctype_bytes = Bytes.copy_from(ctype_str.as_bytes())

    # Conditional 304 Not Modified
    if _is_not_modified(headers, etag, meta.mtime_ns):
        _close_file_quiet(io, opened^)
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
    var range_res: ByteRangeSpec
    if if_range_matches(headers, etag.as_span(), file_secs):
        range_res = parse_byte_range_from_headers(headers, total_len)
    else:
        range_res = ByteRangeSpec(ByteRangeSpec.NONE, 0, 0)
    if range_res.is_unsatisfiable():
        _close_file_quiet(io, opened^)
        var rej = Rejection.range_not_satisfiable(total_len).into_response()
        rej.headers.append_validated(
            HeaderId.ACCEPT_RANGES, Bytes(), Bytes.from_static("bytes")
        )
        return rej^

    var is_partial = range_res.is_partial()
    var start_off = range_res.start if is_partial else Int64(0)
    var serve_len = range_res.content_length() if is_partial else total_len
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
        hdrs.append_validated(
            HeaderId.CONTENT_RANGE,
            Bytes(),
            format_content_range(range_res.start, range_res.end, total_len),
        )
    if case .some(ref cc) = cache_control:
        try:
            hdrs.append(HeaderId.CACHE_CONTROL, cc)
        except:
            pass

    if method == Method.HEAD or serve_len == 0:
        _close_file_quiet(io, opened^)
        return Response(status=status, headers=hdrs^, body=Body.empty())

    if serve_len <= Int64(stream_threshold):
        var need = Int(serve_len)
        var bm = BytesMut(capacity=need)
        var spare = bm.writable_spare_span(need)
        var read_ok = True
        with opened^.closing(io) as f:
            try:
                f.read_exact_at(io, start_off, spare)
            except:
                read_ok = False
        if not read_ok:
            raise Rejection.internal("failed to read static file")
        bm.commit_written(need)
        return Response(
            status=status, headers=hdrs^, body=Body.full(bm^.freeze())
        )

    # Large file -> Body.Stream via Tier-1 BodyChannel + pooled 64 KiB async chunks
    if io.supports_concurrency():
        if tok.stop_requested():
            _close_file_quiet(io, opened^)
            raise Rejection(
                status=StatusCode.REQUEST_TIMEOUT,
                code=WebErrorCode.TIMEOUT,
                message="request cancelled",
            )
        var retained_tracker: Optional[ShardStreamTracker] = None
        if case .some(tp) = tracker:
            retained_tracker = Optional(tp[].copy())

        var extra_stop = StopToken()
        if case .some(ref tr) = retained_tracker:
            var tr_tok = Pointer(to=tr).unsafe_mut_cast[True]()[].stop_token()
            if tr_tok.stop_possible():
                extra_stop = tr_tok^

        # Never bind request-scoped `tok` (e.g. stack-pinned TimeoutStopGuard)
        # into `BodyChannel` since `stream_body` outlives `Service.call()`.
        # Peer disconnect / connection close aborts `stream_body` (tripping
        # `peer_stop_token()`), and shard shutdown cancels via `extra_stop`.
        var tx, stream_body = BodyChannel.open(io, capacity=16)

        try:
            spawn_tracked_task_with_cleanup[
                _FileStreamPayload,
                _file_stream_producer,
                _file_stream_on_spawn_fail,
            ](
                io,
                _FileStreamPayload(
                    tx^, opened^, extra_stop, start_off, serve_len, chunk_size
                ),
                retained_tracker^,
            )
        except:
            stream_body^.abort()
            raise Rejection.internal("failed to spawn static file stream task")

        return Response(
            status=status,
            headers=hdrs^,
            body=stream_body^,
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
            var spare = bm.writable_spare_span(want)
            var n: Int
            try:
                n = f.read_at(io, start_off + sent, spare)
            except:
                read_ok = False
                break
            if n <= 0:
                read_ok = False
                break
            bm.commit_written(n)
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
# ServeFile (Single-File Service, TOCTOU-Free Open, & Zero-Copy `sendfile_to`)
# ===-----------------------------------------------------------------------===#


struct _ResolvedRootCache(Deinitable, not Movable):
    """Thread-safe one-time canonicalized path cache shared across `ServeDir`/`ServeFile` clones.
    """

    var lock: Atomic[UInt8]
    var raw_key: String
    var resolved: Optional[String]
    var resolve_count: Int

    def __init__(out self):
        self.lock = Atomic[UInt8](UInt8(0))
        self.raw_key = String()
        self.resolved = None
        self.resolve_count = 0

    @inline(.always)
    def _acquire(mut self):
        while True:
            var expected: UInt8 = 0
            if self.lock.compare_exchange[
                success_ordering=Ordering.acquire,
                failure_ordering=Ordering.relaxed,
            ](expected, UInt8(1)):
                return
            _cpu_relax()

    @inline(.always)
    def _release(mut self):
        self.lock.store[ordering=Ordering.release](UInt8(0))

    def get_or_resolve[
        I: Io
    ](mut self, mut io: I, raw: StringSpan) raises Rejection -> String:
        var raw_str = String(raw)
        self._acquire()
        if self.raw_key == raw_str:
            if case .some(ref cached) = self.resolved:
                var out = cached
                self._release()
                return out^
        self._release()

        var resolved_val = PathSecurity.resolve_root(io, raw)

        self._acquire()
        if self.raw_key == raw_str:
            if case .some(ref existing) = self.resolved:
                var out = existing
                self._release()
                return out^
        self.raw_key = raw_str^
        self.resolved = Optional(resolved_val)
        self.resolve_count += 1
        self._release()
        return resolved_val^

    def count(mut self) -> Int:
        self._acquire()
        var c = self.resolve_count
        self._release()
        return c


struct ServeFile(Copyable, Deinitable, Movable, Send, Service):
    """Static single-file HTTP `Service` with TOCTOU-free `openat`/`fstat`, `ETag`, `Range`, `HEAD`, `BodyChannel`, and `sendfile_to`.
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
    var _parent_cache: ArcPointer[_ResolvedRootCache]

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

        def _mk_cache() -> _ResolvedRootCache:
            return _ResolvedRootCache()

        self._parent_cache = ArcPointer(init_with=_mk_cache)

    def __init__(out self, *, copy: Self):
        self.file_path = copy.file_path
        self.mime_type = copy.mime_type.copy()
        self.stream_threshold = copy.stream_threshold
        self.chunk_size = copy.chunk_size
        self.follow_symlinks = copy.follow_symlinks
        self.hide_symlinks = copy.hide_symlinks
        self.strict_case = copy.strict_case
        self.cache_control = copy.cache_control.copy()
        self._parent_cache = copy._parent_cache

    def _open_validated[
        I: Io
    ](self, mut io: I) raises Rejection -> Tuple[File, FileMetadata]:
        var parent, base = _parent_and_base(self.file_path)
        var parent_resolved = self._parent_cache[].get_or_resolve(io, parent)

        var opened: File
        if not self.follow_symlinks:
            var dir_f: File
            try:
                dir_f = File.open_dir(io, parent_resolved, no_follow=False)
            except err:
                if err == IoError.ACCES:
                    raise Rejection.forbidden()
                raise Rejection.not_found()
            try:
                opened = PathSecurity._open_at_nofollow_checked(
                    io, dir_f.fd, base, self.hide_symlinks
                )
            except rej:
                _close_file_quiet(io, dir_f^)
                raise rej^
            _close_file_quiet(io, dir_f^)
            if self.strict_case:
                try:
                    PathSecurity._verify_canonical_exact_case(
                        io, _join_path(parent_resolved, base)
                    )
                except rej:
                    _close_file_quiet(io, opened^)
                    raise rej^
        else:
            comptime if CompilationTarget.is_macos():
                if self.strict_case:
                    var full_p = _join_path(parent_resolved, base)
                    var sym_m = PathSecurity._lstat_checked(io, full_p)
                    if sym_m.is_symlink():
                        PathSecurity._verify_exact_case(
                            io, parent_resolved, base
                        )
                    else:
                        PathSecurity._verify_canonical_exact_case(io, full_p)
            try:
                opened = File.open_async(
                    io, self.file_path, OpenOptions.read_only()
                )
            except err:
                if err == IoError.ACCES:
                    raise Rejection.forbidden()
                raise Rejection.not_found()

        var meta: FileMetadata
        try:
            meta = opened.metadata(io)
        except:
            _close_file_quiet(io, opened^)
            raise Rejection.not_found()
        if not meta.is_file():
            _close_file_quiet(io, opened^)
            raise Rejection.not_found()
        return (opened^, meta)

    def sendfile_to[
        I: Io
    ](
        self,
        mut io: I,
        out_fd: Int32,
        offset: Int64 = 0,
        count: Int = -1,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises WebError -> Int:
        """Zero-copy transfers validated file bytes to `out_fd` via `perno.spi.sendfile_to` with `timeout` & `stop_token`.
        """
        var opened: File
        var meta: FileMetadata
        try:
            opened, meta = self._open_validated(io)
        except rej:
            raise WebError(
                code=rej.code, status=Optional(rej.status), message=rej.message
            )
        var total = meta.size if meta.size >= 0 else Int64(0)
        if offset < 0 or offset > total:
            _close_file_quiet(io, opened^)
            raise WebError.simple(
                WebErrorCode.RANGE_NOT_SATISFIABLE,
                "sendfile offset out of range",
            )
        var rem = Int(total - offset)
        var to_send = rem if count < 0 or count > rem else count
        var sent: Int
        try:
            sent = perno_sendfile_to(
                io,
                opened,
                out_fd,
                offset,
                to_send,
                timeout=timeout,
                stop_token=stop_token,
            )
        except err:
            _close_file_quiet(io, opened^)
            raise WebError.from_io_error(err, "sendfile_to failed")
        _close_file_quiet(io, opened^)
        return sent

    def _serve[
        I: Io
    ](
        self,
        mut io: I,
        ref method: Method,
        ref headers: HeaderMap,
        tok: StopToken,
        tracker: Optional[
            MutPointer[ShardStreamTracker, MutUnsafeUntrackedOrigin]
        ] = None,
    ) raises Rejection -> Response:
        var opened, meta = self._open_validated(io)
        return _serve_opened_file(
            io,
            method,
            headers,
            tok,
            self.file_path,
            opened^,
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
            ImmUnsafeUntrackedOrigin
        ]()
        var hdrs_ptr = ImmPointer(to=ctx.parts.headers).unsafe_origin_cast[
            ImmUnsafeUntrackedOrigin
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
    """Directory static file `Service` with TOCTOU-free `openat`/`fstat`/`canonicalize`, `ETag`, `Range`, and `BodyChannel`.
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
    var _metrics: Optional[MetricsRegistry]
    var _root_cache: ArcPointer[_ResolvedRootCache]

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
        var metrics: Optional[MetricsRegistry] = None,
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
        self._metrics = metrics^

        def _mk_cache() -> _ResolvedRootCache:
            return _ResolvedRootCache()

        self._root_cache = ArcPointer(init_with=_mk_cache)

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
        self._metrics = copy._metrics.copy()
        self._root_cache = copy._root_cache

    @inline(.always)
    def root_resolve_count(self) -> Int:
        """Returns the number of times `canonicalize(root)` was invoked for this `ServeDir` (cached to 1 after first request).
        """
        return self._root_cache[].count()

    def with_metrics(self, metrics: MetricsRegistry) -> Self:
        var out = self.copy()
        out._metrics = Optional(metrics.copy())
        return out^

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
            MutPointer[ShardStreamTracker, MutUnsafeUntrackedOrigin]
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
            rel_str = self._effective_rel_path(
                StringSpan(unsafe_from_utf8=uri.path_span())
            )

        var segments, _ = PathSecurity.decode_and_validate_relative(
            rel_str,
            allow_dotfiles=self.allow_dotfiles,
            hide_dotfiles=self.hide_dotfiles,
        )
        var root_resolved = self._root_cache[].get_or_resolve(io, self.root)
        var final_path, opened, meta = PathSecurity.open_and_validate(
            io,
            root_resolved,
            segments,
            index_file=self.index_file,
            follow_symlinks=self.follow_symlinks,
            hide_symlinks=self.hide_symlinks,
            strict_case=self.strict_case,
        )
        var resp = _serve_opened_file(
            io,
            method,
            headers,
            tok,
            final_path,
            opened^,
            meta,
            None,
            self.stream_threshold,
            self.chunk_size,
            self.cache_control,
            tracker,
        )
        if case .some(ref met) = self._metrics:
            met.record_static_file(io.io_shard_id())
        return resp^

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
        var ov: Optional[String] = None
        if case .some(raw_sp) = ctx.parts.path_params.get_raw_span(
            "path", ctx.parts.uri.path_span()
        ):
            ov = Optional(String(unsafe_from_utf8=raw_sp))
        var method_ptr = ImmPointer(to=ctx.parts.method).unsafe_origin_cast[
            ImmUnsafeUntrackedOrigin
        ]()
        var hdrs_ptr = ImmPointer(to=ctx.parts.headers).unsafe_origin_cast[
            ImmUnsafeUntrackedOrigin
        ]()
        var uri_ptr = ImmPointer(to=ctx.parts.uri).unsafe_origin_cast[
            ImmUnsafeUntrackedOrigin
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
                ImmUnsafeUntrackedOrigin
            ]()
            var hdrs_ptr = ImmPointer(to=ctx.parts.headers).unsafe_origin_cast[
                ImmUnsafeUntrackedOrigin
            ]()
            var uri_ptr = ImmPointer(to=ctx.parts.uri).unsafe_origin_cast[
                ImmUnsafeUntrackedOrigin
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
